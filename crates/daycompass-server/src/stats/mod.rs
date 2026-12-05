//! Aggregating an account's own events into daily category totals.
//!
//! M3's second read, built on top of the first
//! ([`crate::events::store::select_own_daily_group_totals`]) and on
//! [`crate::categories::resolve`]'s matching. Session-scoped only, no
//! admin variant, same reasoning as `GET /api/v1/events` - see
//! `tests/no_event_reads.rs`, which was deliberately extended to allow
//! this second read rather than having its scan widened.
//!
//! One exception to "session-scoped only": `GET /api/v1/device/stats`
//! hands a paired device the same totals for its own owner, so a client
//! with no session can show them. Still the owner's own, still no admin
//! variant and no id parameter; see `docs/design-decisions.md`.
//!
//! | Topic | Module |
//! | --- | --- |
//! | Range validation, the day/category folding and per-app totals | [`aggregate`] |

pub mod aggregate;
