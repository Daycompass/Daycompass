//! `GET /` - the overview: the caller's own screen time for one day,
//! per category and per app, below a bar per day of that day's week.
//!
//! The query: `day` (`YYYY-MM-DD`; today without it). A bar links to
//! its day, and the day has previous/next links, so any past day can be
//! reached.
//!
//! A read into events, the same one `GET /api/v1/stats` makes:
//! [`aggregate::daily_totals`], plus [`aggregate::app_totals`] for the
//! per-app list, both with the caller's own id, resolved from the
//! session. No parameter can point it at anyone else, and an admin
//! sees their own numbers here like everyone else.
//!
//! Days are calendar days of the account's own time zone
//! (`crate::timezone`), weeks are ISO weeks there, and the page names
//! the zone it counted in.
//!
//! Above the screen time, an account with active missions also gets
//! its mission hours ([`service::mission_hours`]), linking to the
//! Missions tab.

use askama::Template;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use jiff::civil::Date;
use jiff::ToSpan;
use serde::Deserialize;

use super::plan::week_of;
use super::{format_duration, render, Shell};
use crate::auth::time::UnixTime;
use crate::categories::palette;
use crate::error::{ApiError, ErrorKind};
use crate::missions::service;
use crate::routes::SessionContext;
use crate::state::AppState;
use crate::stats::aggregate::{self, AppTotal, DailyCategoryTotal};
use crate::timezone;

/// The week chart's height in SVG units; a column is 100 wide.
const CHART_HEIGHT: i64 = 300;

/// Gridline steps, shortest first: the chart takes the first one that
/// fits the week's longest day in three.
const STEPS: [i64; 8] = [
    15 * 60,
    30 * 60,
    3600,
    2 * 3600,
    3 * 3600,
    4 * 3600,
    6 * 3600,
    8 * 3600,
];

#[derive(Template)]
#[template(path = "overview.html")]
struct OverviewPage {
    shell: Shell,
    /// `Today`, or `Monday 23 Nov`.
    day: String,
    is_today: bool,
    day_total: String,
    week_total: String,
    /// `?day=...` of the day before and after; no next past today.
    previous: Option<String>,
    next: Option<String>,
    bars: Vec<Bar>,
    /// The gridlines' labels, top first; the bottom one is `0`.
    scale: [String; 3],
    zone: String,
    categories: Vec<CategoryRow>,
    apps: Vec<AppRow>,
    mission_hours: Option<MissionHoursCard>,
}

/// One day of the week chart.
struct Bar {
    /// `Mon`.
    name: String,
    /// `?day=...`; `None` for a day still to come, which has no bar.
    href: Option<String>,
    /// `Monday 23 Nov: 2h 14m`.
    title: String,
    /// The column's left edge, and the bar's top and height.
    column: i64,
    y: i64,
    height: i64,
    picked: bool,
}

#[derive(Deserialize)]
pub struct View {
    day: Option<String>,
}

struct MissionHoursCard {
    today: String,
    week: String,
    week_secs: i64,
    goal: String,
    goal_secs: i64,
}

/// One app's week, as one bar.
struct AppRow {
    /// The label the client reported, or the `app_id` without one.
    name: String,
    /// `"<category> · <app_id>"`, so a row with a label still names
    /// the id a rule would match.
    caption: String,
    duration: String,
    value: i64,
    max: i64,
    uncategorized: bool,
    color: u32,
}

impl AppRow {
    fn rows(apps: &[AppTotal]) -> Vec<Self> {
        let max = apps
            .iter()
            .map(|app| app.total_duration_secs)
            .max()
            .unwrap_or(0)
            .max(1);
        apps.iter()
            .map(|app| Self {
                name: app.label.clone().unwrap_or_else(|| app.app_id.clone()),
                caption: format!(
                    "{} · {}",
                    app.category.as_deref().unwrap_or("Uncategorized"),
                    app.app_id
                ),
                duration: format_duration(app.total_duration_secs),
                value: app.total_duration_secs,
                max,
                uncategorized: app.category.is_none(),
                color: app.category.as_deref().map_or(0, palette::slot_for),
            })
            .collect()
    }
}

/// One category's week, as one bar.
struct CategoryRow {
    /// The category's own name, or "Uncategorized". Escaped by the
    /// template like every other value.
    name: String,
    duration: String,
    /// The bar's value and maximum, in seconds. `max` is the largest
    /// category's total, so the longest bar is full width.
    value: i64,
    max: i64,
    uncategorized: bool,
    /// The category's colour slot, see `categories::palette`.
    color: u32,
}

pub async fn page(
    State(state): State<AppState>,
    session: SessionContext,
    Query(view): Query<View>,
) -> Response {
    let auth = session.auth();
    let now = UnixTime::now().as_secs();
    let zone = match timezone::get_for_user(&state.pool, &auth.user.id).await {
        Ok(zone) => zone,
        Err(err) => {
            tracing::error!(error = %err, user_id = %auth.user.id, "reading the time zone failed");
            return ApiError::of(ErrorKind::InternalError).into_response();
        }
    };
    let Some(today) = zone.date(now) else {
        tracing::error!("working out today's date failed");
        return ApiError::of(ErrorKind::InternalError).into_response();
    };
    let picked: Date = match view.day.as_deref().map(str::parse).transpose() {
        Ok(day) => day.unwrap_or(today),
        Err(_) => return ApiError::of(ErrorKind::BadRequest).into_response(),
    };
    // `None` as the raw week: the week `picked` falls in. Noon is on the
    // day whatever the clocks do around midnight.
    let (Some(dates), Some(noon)) = (
        week_of(None, picked),
        zone.timestamp_of(picked.at(12, 0, 0, 0)),
    ) else {
        return ApiError::of(ErrorKind::BadRequest).into_response();
    };
    let week = zone.week_bounds(noon);
    let day = zone.day_bounds(noon);

    let totals = match aggregate::daily_totals(&state.pool, &auth.user.id, week.0, week.1, &zone)
        .await
    {
        Ok(totals) => totals,
        Err(err) => {
            tracing::error!(error = ?err, user_id = %auth.user.id, "aggregating the overview failed");
            return ApiError::of(ErrorKind::InternalError).into_response();
        }
    };

    let apps = match aggregate::app_totals(&state.pool, &auth.user.id, day.0, day.1).await {
        Ok(apps) => apps,
        Err(err) => {
            tracing::error!(error = ?err, user_id = %auth.user.id, "aggregating the app list failed");
            return ApiError::of(ErrorKind::InternalError).into_response();
        }
    };

    let hours = match service::mission_hours(
        &state.pool,
        &auth.user.id,
        zone.day_bounds(now),
        zone.week_bounds(now),
        UnixTime::from_secs(now),
    )
    .await
    {
        Ok(hours) => hours,
        Err(err) => {
            tracing::error!(error = %err, user_id = %auth.user.id, "reading mission hours failed");
            return ApiError::of(ErrorKind::InternalError).into_response();
        }
    };
    let mission_hours = (hours.active > 0).then(|| MissionHoursCard {
        today: format_duration(hours.today_secs),
        week: format_duration(hours.week_secs),
        week_secs: hours.week_secs,
        goal: format_duration(hours.week_goal_secs),
        goal_secs: hours.week_goal_secs,
    });

    // Each day's total, its edges found the way `missions/log` finds them.
    let mut start = week.0;
    let per_day: Vec<(Date, i64)> = dates
        .iter()
        .map(|&date| {
            let bounds = zone.day_bounds(start);
            start = bounds.1;
            let secs = totals
                .iter()
                .filter(|total| total.day_start_ts == bounds.0)
                .map(|total| total.total_duration_secs)
                .sum();
            (date, secs)
        })
        .collect();
    let step = step_for(per_day.iter().map(|(_, secs)| *secs).max().unwrap_or(0));
    let query = |date: Option<Date>| date.map(|date| format!("?day={date}"));

    let summary = Summary::of(&totals, day.0);
    render(&OverviewPage {
        shell: Shell::load(&state.pool, auth, "overview").await,
        day: if picked == today {
            "Today".to_owned()
        } else {
            long_date(picked)
        },
        is_today: picked == today,
        day_total: format_duration(summary.day_secs),
        week_total: format_duration(summary.week_secs),
        previous: query(picked.checked_sub(1.day()).ok()),
        next: query((picked < today).then(|| picked.tomorrow().ok()).flatten()),
        bars: per_day
            .iter()
            .zip(0..)
            .map(|(&(date, secs), n)| {
                let height = (secs * CHART_HEIGHT / (3 * step)).min(CHART_HEIGHT);
                Bar {
                    name: date.strftime("%a").to_string(),
                    href: query((date <= today).then_some(date)),
                    title: format!("{}: {}", long_date(date), format_duration(secs)),
                    column: n * 100,
                    y: CHART_HEIGHT - height,
                    height,
                    picked: date == picked,
                }
            })
            .collect(),
        scale: [3, 2, 1].map(|n| scale_label(n * step)),
        zone: zone.as_str().to_owned(),
        categories: summary.rows(),
        apps: AppRow::rows(&apps),
        mission_hours,
    })
}

/// `Monday 23 Nov`.
fn long_date(date: Date) -> String {
    date.strftime("%A %-d %b").to_string()
}

/// The chart's gridline step for a week whose longest day is
/// `max_secs`: the first of [`STEPS`] three of which reach it, or whole
/// hours past those (two devices' time is summed, so a day can pass 24
/// hours).
fn step_for(max_secs: i64) -> i64 {
    STEPS
        .into_iter()
        .find(|step| 3 * step >= max_secs)
        .unwrap_or_else(|| (max_secs + 3 * 3600 - 1) / (3 * 3600) * 3600)
}

/// `6h`, `45m` - a gridline label; steps are whole hours or minutes.
fn scale_label(secs: i64) -> String {
    if secs % 3600 == 0 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}m", secs / 60)
    }
}

/// The overview's numbers, folded from the sparse daily totals.
#[derive(Debug, PartialEq, Eq)]
struct Summary {
    day_secs: i64,
    week_secs: i64,
    /// Each category's total on the picked day, longest first, with the
    /// uncategorized total last whatever its size.
    per_category: Vec<(Option<String>, i64)>,
}

impl Summary {
    fn of(days: &[DailyCategoryTotal], day_start: i64) -> Self {
        let mut day_secs = 0;
        let mut week_secs = 0;
        let mut per_category: Vec<(Option<String>, i64)> = Vec::new();

        for day in days {
            week_secs += day.total_duration_secs;
            if day.day_start_ts != day_start {
                continue;
            }
            day_secs += day.total_duration_secs;
            match per_category
                .iter_mut()
                .find(|(name, _)| *name == day.category)
            {
                Some((_, total)) => *total += day.total_duration_secs,
                None => per_category.push((day.category.clone(), day.total_duration_secs)),
            }
        }

        per_category.sort_by(|(a_name, a), (b_name, b)| {
            a_name
                .is_none()
                .cmp(&b_name.is_none())
                .then(b.cmp(a))
                .then_with(|| a_name.cmp(b_name))
        });

        Self {
            day_secs,
            week_secs,
            per_category,
        }
    }

    fn rows(&self) -> Vec<CategoryRow> {
        let max = self
            .per_category
            .iter()
            .map(|(_, total)| *total)
            .max()
            .unwrap_or(0)
            .max(1);
        self.per_category
            .iter()
            .map(|(name, total)| CategoryRow {
                name: name.clone().unwrap_or_else(|| "Uncategorized".to_owned()),
                duration: format_duration(*total),
                value: *total,
                max,
                uncategorized: name.is_none(),
                color: name.as_deref().map_or(0, palette::slot_for),
            })
            .collect()
    }
}

/// `2h 14m`, `47m`, `0m` - the design system's time format. Whole
/// minutes, rounded down, so a total never reads as more than it was.
#[cfg(test)]
mod tests {
    use super::*;

    const DAY_SECS: i64 = 24 * 60 * 60;

    fn total(day: i64, category: Option<&str>, secs: i64) -> DailyCategoryTotal {
        DailyCategoryTotal {
            day_start_ts: day,
            category: category.map(str::to_owned),
            total_duration_secs: secs,
        }
    }

    #[test]
    fn durations_use_the_design_system_format() {
        assert_eq!(format_duration(0), "0m");
        assert_eq!(format_duration(59), "0m");
        assert_eq!(format_duration(47 * 60), "47m");
        assert_eq!(format_duration(2 * 3600 + 14 * 60 + 59), "2h 14m");
        assert_eq!(format_duration(3600), "1h 0m");
        assert_eq!(format_duration(-5), "0m");
    }

    #[test]
    fn the_summary_folds_the_picked_day_into_categories() {
        let picked = 10 * DAY_SECS;
        let days = [
            total(picked - DAY_SECS, Some("Games"), 9000),
            total(picked, Some("Games"), 1200),
            total(picked, Some("Study"), 300),
            total(picked, None, 1500),
            total(picked + DAY_SECS, Some("Study"), 600),
        ];
        let summary = Summary::of(&days, picked);

        assert_eq!(summary.day_secs, 3000);
        assert_eq!(summary.week_secs, 12_600);
        assert_eq!(
            summary.per_category,
            vec![
                // Only the picked day's time.
                (Some("Games".to_owned()), 1200),
                (Some("Study".to_owned()), 300),
                // Largest of all, and still last.
                (None, 1500),
            ]
        );
    }

    #[test]
    fn the_chart_fits_the_longest_day_in_three_steps() {
        assert_eq!(step_for(0), 15 * 60);
        assert_eq!(step_for(40 * 60), 15 * 60);
        assert_eq!(step_for(45 * 60 + 1), 30 * 60);
        // 5h 36m, as in a phone's week: gridlines at 2h, 4h, 6h.
        let step = step_for(5 * 3600 + 36 * 60);
        assert_eq!([3, 2, 1].map(|n| scale_label(n * step)), ["6h", "4h", "2h"]);
        assert_eq!(
            [3, 2, 1].map(|n| scale_label(n * step_for(1))),
            ["45m", "30m", "15m"]
        );
        // Past the steps: whole hours, still reaching the day.
        assert_eq!(step_for(30 * 3600), 10 * 3600);
        assert_eq!(step_for(30 * 3600 + 1), 11 * 3600);
    }

    #[test]
    fn the_longest_bar_is_full_and_an_empty_week_has_no_rows() {
        let today = 10 * DAY_SECS;
        let summary = Summary::of(&[total(today, Some("Study"), 120)], today);
        let rows = summary.rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].value, rows[0].max);

        assert!(Summary::of(&[], today).rows().is_empty());
    }
}
