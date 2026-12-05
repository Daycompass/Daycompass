# Design decisions

Not a reference for client implementations — that is `wire-format.md`.
This is the record of *why* a few things in this backend work the way
they do, for the decisions that are not obvious from reading the code
alone and that a future change should not casually undo.

## Why an admin no longer chooses a new account's password

Before M1d, `POST /api/v1/users` took a `password` field: an admin
creating an account picked its first password. That is the wrong shape
for software whose users include minors. An admin must be able to
*give* someone access without ever *having* it.

M1d replaces that with an invite token. An admin creates a pending
account and hands over the token once, in person or however the
instance's accounts are normally communicated. The person redeems it
and chooses their own password. The admin never sees the password,
because the admin never has a password to see — the account has none
until redemption.

## An admin can still reset a password — and that is not a contradiction

`POST /api/v1/users/{id}/password-reset` lets an admin reset any
account to pending, handing out a fresh invite in place of whatever
password it had. After the account redeems that invite, the admin
knows nothing about the new password either — but between the reset
and the redemption, an admin who is willing to intercept the invite
*could* redeem it themselves and then be logged in as that account.

That power cannot be removed without making a forgotten password
permanently unrecoverable, which is worse: an account with no admin
override and a forgotten password is an account nobody can ever get
back into. So the power stays, and the trade-off is made honest instead
of hidden: a reset is never silent. It writes a `password_reset_by_admin`
entry to the account's own log (`auth::account_log`, read back through
`GET /api/v1/account/log`), naming the acting admin's id and when it
happened. Only the account holder can read their own log — there is no
admin variant of that endpoint and no id parameter that could point it
at someone else's. If an admin resets an account and quietly logs in as
it, the account holder finds out the next time they look at their own
log, even though nothing stopped the admin from doing it.

This is the same shape of trade-off as "an admin can read the
database file directly": there is no technical control that can
prevent an operator with that level of access from impersonating an
account, short of removing their ability to administer at all. What
software *can* do is make the action visible after the fact rather
than pretending it cannot happen.

## A reset revokes every session and every device token

Resetting a password ends every session the account had and revokes
every device it had paired, in the same transaction as the reset
itself (`auth::store::reset_to_pending`). There is no window in which
the account is reachable by anything other than the invite just
issued.

The cost of this is real: a parent resetting a child's forgotten
password silently signs out every device the child was using, and each
one has to be paired again by hand afterwards. The response reports
how many sessions ended and how many devices were revoked, specifically
so the admin performing the reset is not surprised by it.

Events already reported by a revoked device are kept — revocation is
not deletion, here as everywhere else devices are revoked in this
backend.

## Why the invite TTL is 72 hours

The setup token that creates the very first admin lives for one hour,
which is far too short for an invite. A setup token is redeemed by the
same person who just read it off their own terminal; an invite is
handed over to someone else, often on a slip of paper, and commonly
redeemed at home that evening or the next day rather than on the spot.

A week would be a long life for a credential a minor is carrying
around on paper. 72 hours covers a weekend — handed out on a Friday,
still good on Monday — and nothing more. It is a default
(`DAYCOMPASS_INVITE_TTL_SECS`), not a fixed constant, so an instance
with different needs can change it.

## Why invite redemption keeps the `Origin` check

Every other route that authenticates by an unguessable secret in its
body rather than a cookie — setup, pairing — is exempt from the
`Origin` check, because the request carries no ambient cookie
authority in either direction. `POST /api/v1/invites/redeem` is the
same shape in that respect: it is `Access::BodySecret`, and it hands
back no cookie either.

It keeps the check anyway. Setup and pairing create something new —
the first admin, a device — where there is no existing state for a
cross-origin page to interfere with. Redeeming an invite changes the
password of an **account that already exists**, which is closer in
spirit to the login endpoint than to setup or pairing: both are the
moment ambient authority could be planted against a real account, even
though a redemption itself never sets a cookie. `RouteSpec::validate`
permits a `BodySecret` route to stay `Origin`-checked; only the
*exemption* is whitelisted, and this route deliberately does not claim
it.

## Why reading events back is a bounded window with a flag, not a cursor

`GET /api/v1/events` (`events::query::list_own`) requires both
`start_ts` and `end_ts`, caps how wide their span may be
(`MAX_RANGE_SECS`), and caps how many rows one response carries
(`MAX_ROWS`) independently of that span — a window across many devices
can still hold more rows than is reasonable to return at once. A
response that hit the row cap says so with `truncated: true` rather
than handing back a cursor to resume with.

Retention is off unless an operator configures it (M4), so an
account's history has no upper bound in rows or in age by default. Without *some* cap, one request could
ask the database to do an unbounded amount of work on a single SQLite
connection shared by the whole instance, which is a cost to everyone
else's requests, not just the caller's own. A cursor would let a client
walk an arbitrarily large result a page at a time, which is more
machinery than this first read needs: a client that sees `truncated:
true` narrows its own window and asks again, exactly as a client that
oversends to `POST /api/v1/events` splits its batch rather than being
handed a page token. Real pagination can be added later if a real use
ever needs it; until then, the extra state a cursor implies (what it
encodes, how long it stays valid, what happens if the underlying data
changes between pages) is complexity this endpoint does not have to
carry.

## Why the event read has no admin variant, and never gets one on this route

`GET /api/v1/events` takes no id parameter and resolves its caller from
the session alone (`crate::auth::extract::SessionContext`), the same
shape as `GET /api/v1/account/log`. An admin calling it sees their own
events, if they have any — never another account's, however many
accounts or devices that admin manages.

This is not an oversight waiting for an "admin view" to be added later.
"An admin manages accounts and devices but can never read another
user's events or stats" is a fixed design decision (see `CLAUDE.md`),
and the one case where an admin *can* end up seeing an account's data —
resetting its password and redeeming the invite themselves — is a
documented, logged trade-off (see "An admin can still reset a password"
above), not a second way to reach this endpoint. Any future admin-
facing view of usage would need its own explicit decision and its own
review, not a parameter bolted onto this route.

## Why the export streams keyset pages, and has no admin variant

`GET /api/v1/export` (`crate::export`) hands an account everything it
has, every event included, with no window and no row cap — unlike
`GET /api/v1/events` above, whose bounded window exists precisely so
one request cannot ask for unbounded work. The export cannot take that
way out: a download that a client has to stitch together from many
windowed requests is not an export, and unless an operator configures
retention (off by default) the history it has to cover is unbounded.

So the bound moves from *what* is read to *how*. The account, devices,
rules and log are small and read up front. Events follow in keyset
pages of 1,000 (`events::store::select_own_page_after`), and the next
page is read only when the client has taken the previous one, so:

- memory stays at roughly one page, however large the history — the
  whole document is never built, which `axum::Json` would have done;
- each page is a short query, and no pool connection is held while a
  slow client downloads — the same cost-to-everyone-else argument as
  above, answered by paging rather than by refusing;
- keyset rather than `OFFSET`, so the last page costs the same as the
  first.

The price is that the status line goes out before the events are read.
A database failure halfway through cannot become a 500 any more; it is
logged and the connection is cut, and the document's final field,
`"complete": true`, is never written. A client checks for it — that is
the whole error channel, and it is documented as such. The pages are
separate queries rather than one transaction, so the export is not a
snapshot either; events ingested while it runs may or may not appear,
but keyset order guarantees that none that existed beforehand is
repeated or lost. A snapshot would mean one read transaction held open
for the length of a download, which is the very cost paging avoids.

A per-session rate limit (3 per hour by default) bounds how often one
caller can ask for this most expensive of reads.

There is no admin variant for the same reason as the event read above:
the route takes no id, rejects every query parameter, and resolves its
account from the session alone. `tests/no_event_reads.rs` was
deliberately extended to allow it as the third owner read, not
widened. Events are exported without a category — categories are
assigned at query time, not stored — and the rules are exported
alongside so the file alone is enough to derive them again.

## Why retention is env-only, off by default, and never shorter than the ingest window

`DAYCOMPASS_RETENTION_DAYS` (`crate::events::retention`) deletes
events whose own `start_ts` is older than that many days, in the
existing hourly cleanup sweep. Four choices in it:

- **Env-only, not an admin setting.** Every other operational limit is
  env-only (`CLAUDE.md`), and a retention an admin could shorten
  through the API would be a way to destroy every account's history
  from a dashboard — a much bigger lever than anything else the admin
  role holds. An operator who can set environment variables can
  already do anything to the database.
- **Off by default.** Deleting a person's data is something an operator
  opts into, not a default they discover afterwards. The export
  (above) exists so an account can save its history whether or not
  retention is on.
- **Never shorter than `DAYCOMPASS_EVENT_MAX_AGE_SECS`.** A device may
  upload events up to that age; a shorter retention would accept an
  event and delete it at the next sweep. That combination is refused at
  startup rather than quietly honoured, the same way a session idle
  timeout longer than its absolute lifetime is.
- **Events only, by `start_ts`.** Retention is about how long a record
  of what somebody did is kept, so a backfilled event is as old as the
  moment it describes, not as the upload. Accounts, devices, category
  rules and the account log are not usage data and go only when the
  account does.

The delete is the one statement over `events` that is not scoped to an
account, because it is on nobody's behalf. That is why
`tests/no_event_reads.rs` allows exactly one such statement, selecting
by `start_ts` alone, and pins that it is reachable only from the
background sweep, never from a request. It runs in batches of 5,000 so
one sweep never holds SQLite's write lock long enough for ingest or a
login to notice, and migration `0006` adds an index on `start_ts` so a
sweep with nothing to delete costs an index probe, not a table scan.


## How the dashboard (M5) fits the existing protections

The dashboard is server-rendered HTML (askama) with htmx for writes.
It adds no new kind of protection and no second copy of an existing
one; every page route is an ordinary entry in `routes::INVENTORY`, and
the inventory walk in `tests/route_inventory.rs` covers it like any API
route.

- **A `surface` column, not a second router.** `Surface::Page` changes
  how a refusal is *shown* - an HTML page, an htmx fragment, or a 303 to
  `/login` for a plain page load without a session - and nothing about
  whether it happens. The status code survives the re-rendering. The
  surface follows the path (API under `/api/` plus `/healthz`, pages
  everywhere else) and `RouteSpec::validate` refuses an entry where it
  does not.
- **CSRF is the same header.** The layout puts the session's CSRF token
  into `hx-headers` on `<body>`, so every htmx request carries the same
  `X-CSRF-Token` the API checks, through the same `verify_csrf`. A
  hidden form field would have worked without JavaScript, but it would
  have meant a second CSRF path, and one that reads the request body in
  the access layer - which today runs, deliberately, before any body is
  read. The cost: writes on the dashboard need JavaScript. Reading
  does not, and the login form (no session, so no token) works as a
  plain form post, `Origin`-checked exactly like the API login.
- **One login budget.** `POST /login` and `POST /api/v1/auth/login`
  share one function (`routes::auth::attempt_login`) and the same two
  rate-limit buckets. A second set of buckets would have doubled what a
  password-guessing attack gets by alternating between the routes;
  `tests/dashboard.rs` pins that a refusal on one is a refusal on the
  other.
- **The dashboard's writes require an `Origin`.** The API allows a
  request with no `Origin` because native clients send none
  (`auth::origin`). Dashboard writes have no such caller - only
  browsers, which always send the header on a POST - so every one of
  them uses `OriginRule::Required`, which refuses an absent header too.
  Login CSRF then no longer rests on every browser sending `Origin`.
  `RouteSpec::validate` enforces both directions: a state-changing page
  route must claim the rule, and an API route may not, where it would
  lock out every native client.
- **Writes answer with the part of the page they changed.** Renaming or
  revoking a device answers with the re-rendered device list, a rule
  change with the rule list, a password change with a fresh, empty
  form. No write echoes a password back, not even as a field value.
- **The export is a link, not a route.** `GET /api/v1/export` is
  already a same-origin `GET` authenticated by the session cookie, with
  its own per-session limit and a download response, so the account
  page links to it. A page route of its own would be another read into
  events for nothing.
- **A strict CSP on every response.** `default-src 'none'`, then
  `'self'` for scripts, styles, fonts, images and requests; no inline
  script or style anywhere, no framing, no `<base>`, forms post only
  here. htmx is configured to match (no `eval`, no inline indicator
  `<style>`) and with its history cache off, because a history snapshot
  is the page's HTML - CSRF token included - copied into
  `localStorage`. Bars on the overview are `<progress>` elements for
  the same reason: a sized `<div>` would need an inline style. Its week
  chart is an inline SVG instead, whose bars are sized by `height`
  attributes, which the CSP does not govern.
- **Pages are never cached; assets are revalidated.** Pages carry the
  CSRF token and the account's own numbers, so they stay `no-store`
  like the API. The global `Cache-Control` layer now sets `no-store`
  only where a handler set nothing, and the one handler that does set
  something is the asset route: `no-cache` with an `ETag`, so a browser
  keeps its copy and asks with `If-None-Match`. Asset URLs carry no
  version, which is why revalidation rather than a long `max-age`.
- **Assets are a table, not a directory.** Stylesheet, fonts, htmx and
  favicon are compiled in with `include_bytes!` and looked up by exact
  name, so no request ever touches the filesystem. htmx is vendored as
  `assets/vendor/htmx-2.0.11.min.js` (0BSD), checked against the npm
  registry's SHA-512 when it was added. Fredoka and Nunito are under the
  OFL, whose text is served next to them.
- **Setup and invites have pages, and their secrets stay out of URLs.**
  `/setup` and `/invite` are the JSON routes' work behind a form, with
  the same rate-limit buckets. `GET /setup` answers 404 once an admin
  exists, like `POST /api/v1/setup`. An admin page shows a new invite
  code once, to be handed over; the account holder pastes it into
  `/invite`. There is deliberately no `/invite?token=...` link: a URL
  ends up in history, bookmarks and screenshots, a form body does not.
  Unlike `POST /api/v1/setup`, `POST /setup` is `Origin`-required, as
  every dashboard write is.
- **Admin pages manage, they do not read.** `/admin/users` and
  `/admin/devices` go through the same shared functions as the API
  (`routes::users::*_for_admin`, `routes::devices::revoke_any_for_admin`)
  and show account rows and device metadata only. The paths say
  `users`, not `accounts`, like the API: `tests/account_log.rs` refuses
  any id-parameterized route with "account" in its path, and that guard
  stays as strict as it was. The password-reset button is the known
  takeover limit from `CLAUDE.md`, one click instead of one API call;
  who can do it is unchanged.
- **Not in the wire format.** Dashboard routes answer browsers, not
  clients, so they are neither in `docs/wire-format.md` nor in the
  OpenAPI spec; both tests filter on `Surface::Api`.
- **Days follow the account's time zone.** The overview counts
  calendar days of the account's IANA time zone (`users.timezone`,
  `UTC` by default) and names the zone it used. `GET /api/v1/stats`
  stays on UTC days unless asked for `day_boundary=account`, so
  existing clients see no change. Events stay UTC; the zone is applied
  at query time only. The time zone database is compiled into the
  binary (jiff), not read from the host. Account log timestamps stay
  UTC.

## Why missions sync is last write wins, with tombstones and one counter

Missions, tasks and time entries are edited on several devices, often
offline, so every record carries a client-generated id and the
client's `updated_at`, and the server keeps whichever write has the
newer one. On a tie the write that reached the server last wins: no
extra writer-id column, and two quick edits on one device within the
same second come out in the right order. The server is authoritative:
a losing push is answered `stale` and handed the winner, so devices
converge without a field-level merge. Whole-record last write wins is
the deliberate trade-off: an edit to a task's title on one device and
to its notes on another, both offline, keeps only the newer one.

A delete is a tombstone, so other devices learn of it, but it keeps no
text. Deleting a mission should delete what the person wrote, not hide
it behind a flag; ids, numbers and references stay so the composite
foreign keys still hold.

Pulling uses one counter per account, `users.missions_rev`, shared by
all three tables. Every write takes the next value, and the whole sync
runs in one `BEGIN IMMEDIATE` transaction, so a device that saw rev N
has seen everything up to N and can never skip a record that commits
later with a smaller rev. A cursor ahead of the counter (a server
restored from a backup) is refused rather than silently returning
nothing, and the device starts over from 0.

One running timer per account is enforced twice: the sync service
ends whichever running entry started earlier, so the result does not
depend on arrival order, and a partial unique index makes a second
running entry impossible if that logic ever misses a path.

The sync route has its own per-device rate limit instead of sharing
the ingest bucket, so a client that syncs missions after every edit
cannot crowd out its own screen time reporting.

## How the Missions tab writes, and why it has a script of its own

The dashboard's missions pages (`/missions/manage` so far) do not write
to the missions tables directly. A form becomes a mission record, and
`missions::sync::apply_own` applies it under exactly the rules a
device's push gets: the same validation, last write wins, a new rev that
every device then pulls. An edit's `updated_at` is the server's clock,
or the stored one if that is later, so a device clock running ahead
within the allowed skew cannot make an edit made after it lose. If a
device does write in the instant between the page reading a mission and
saving it, the newer version wins as it would between two devices, and
the page shows the winner.

Weeks on the page are ISO weeks, Monday to Sunday, in the account's
time zone. Tracked time counts entries of live tasks only, and a
running timer counts up to now.

The North Star is `users.north_star`, one line of at most 200
characters, set from the dashboard only. It is in the export (under
`settings`, since format version 4) but not synced to devices: a device
that wants to show it would need a sync field with its own last write
wins, which nobody needs yet.

The Today page (`/missions/today`) works the same way. Starting a
timer writes a new running entry, and the sync rules end whatever ran
before, on any device - one timer per account, as for devices.
Stopping writes the end, at least a second after the start because
the sync rules refuse an end at the start. Marking a task done also
stops its timer. Tasks are never moved to a new day on their own: open
tasks left on yesterday are offered with one "Move to today" button.

New positions are fractional index keys of the `fractional-indexing`
scheme (`generateKeyBetween`, base 62), the same as the `a0` in the
wire-format examples, so a client using one of those packages can
insert between keys the dashboard made. The wire format still accepts
any `0-9A-Za-z` key; a key outside the scheme is never rewritten, but
the dashboard cannot place a task next to it and says so
(`task_order_conflict`), as it does for two tasks with the same key -
two devices that added a task at the same place offline.

The Plan page (`/missions/plan?week=`) shows the backlog (tasks with
no day) next to the seven days of one ISO week; `week` is any date of
that week, and without it the page shows this one. A move there sets
the task's day and its position in one write, through the same sync
rules. Drag and drop works within and across the columns; the buttons
reach the same places - up and down, and one column earlier or later,
to the bottom there. Neither reaches past the backlog or Sunday:
moving to another week goes through the backlog.

"Mission hours" count time on tasks under a live mission; the week's
goal is the sum of the weekly goals of the missions that are not
archived. The timeline shows tracked time only, of every task, in
the account's time zone.

`assets/daycompass.js` is the first script of the project's own. A
running timer is shown in the app layout on every page, and a clock
that stands still is wrong after a second, so something has to tick.
It is vanilla JavaScript served from the binary like htmx, so the CSP
did not change: still `'self'` only, no inline script. It counts on
from the elapsed seconds the server rendered, using only how much time
passed on the device, so a device clock that is off does not show a
wrong time. It also grows the timeline's running block, keeps a
`<details>` that was opened by hand open across htmx swaps, and does
drag and drop of tasks. A quick-add field (`data-dc-again`: a new task
on Today, or on a day of the plan) empties the moment its form is
sent and keeps the cursor across the swap that answers it, so the
next entry can be typed straight away; an Enter pressed while the form
is still being sent is queued, not lost. Those forms swap with
`settle:0ms`, which leaves no moment in which the old field is gone and
keys land nowhere. A drop makes no request of its own: it fills
in a form and submits it, and htmx sends that like any other write,
with the CSRF header. Every write it can make has a button too (up and
down), so nothing needs a mouse, and without JavaScript the pages
still show everything as of loading.

Categories moved from the main navigation to a link on the account
page, so the phone's bottom bar keeps four entries: Overview, Missions,
Devices, Account.

The Focus page (`/missions/focus`) shows one of today's tasks: the
open one whose timer runs, or else the first open one in the order
Today lists them (tasks under a mission, then "Other"). It has no write
routes of its own: it sends the Today page's writes with
`?view=focus`, which only changes which block the answer renders. Two
writes came with it, both usable from Today as well: notes, and "move
to tomorrow", which puts the task at the end of tomorrow and leaves a
running timer alone, as a move on the Plan page does. Notes are saved
on leaving the field without swapping the page, and the card queues
its requests (`hx-sync`), so notes typed just before "Complete" are
written before the completion reads the task - two whole-record
writes racing would otherwise drop the notes.

Keyboard shortcuts, the Ctrl/Cmd+K command menu and the completion
chime are `daycompass.js` again, still without a request of their own:
a shortcut presses a button the server rendered (marked `data-dc-key`),
a command is a link or a button. The menu's entries are rendered into
the layout, admin entries for admins only, like the sidebar. The chime
is synthesized with the Web Audio API, so there is no sound file to
serve. Whether it plays is kept in the browser's `localStorage`, not on
the account: it is about the device in front of you (a classroom, a
library), and keeping it client-side needs no column and no route. The
completion animation is skipped when the device asks for reduced
motion.

The Log page (`/missions/log?week=`) draws a week of tracked time, one
day's row per weekday, each laid out like Today's timeline. Every block
links to `?entry=<id>`, which opens an editor under the week: start,
end and task, entered as wall-clock times in the account's time zone
(`datetime-local`, to the second, so a correction that only changes the
task does not move the times). Time can also be added by hand, for
studying away from any device: as a number of minutes, at most a day,
ending just now or at an end typed in, so the usual case is one field;
an exact start and end are left to the editor. The writes go through the sync rules
like every other, plus two of the dashboard's own, in the service
(`missions::service`): time read off this server's clock may not lie in
the future at all, where a device gets some clock skew; and a running
entry can only be stopped, not corrected or deleted - its end is not
known yet, and a device may still be counting it. The tasks offered are
the week's, the backlog's, and any other task the week's entries are
on. Entries may overlap; nothing checks for it, as on a device.

## Why a weekly review is keyed by its week, and keeps a goal snapshot

A review (`reviews`, migration `0010_reviews.sql`) is synced like the
three missions tables: last write wins on `updated_at`, a tombstone
keeps no text, and every write takes the next `users.missions_rev`.
It differs in its key. A week has one review, so the key is
`(user_id, week_start)` - the week's Monday in the account's time zone
- rather than a client-generated id. Two devices that review the same
week offline write the same record, and last write wins between them;
with client ids they would leave two reviews of one week and every
client would have to pick one.

Weekly goals live on the missions and change over time, so a review
keeps the goals its week is measured against: a JSON array of
`{mission_id, weekly_goal_secs}` in `reviews.goals`, ids and numbers
only, so a deleted mission's title still goes with the mission. The
dashboard takes it from the active missions with a goal when the
review is first written, and keeps it on later edits. Setting next
week's goals from the review page writes the review first if there is
none yet, in the same push, so the snapshot holds the goals the week
had, not the new ones. A JSON column rather than a child table keeps a
review one record, one row, one upsert; the CHECK makes sure it is a
JSON array, and the application checks each entry (ids of this
account's missions, at most once, a goal in range, at most 100).

The page (`/missions/review?week=`) shows Mission Hours per day, each
mission against its goal (the snapshot once there is a review, today's
goals before), the share of Mission Hours in all tracked time, and the
tasks done that week. The same numbers download as Markdown
(`/missions/review/markdown`); a PNG would need image rendering for
little gain, so there is none.

The review day (`users.review_day`, ISO 1-7, Sunday by default) is a
dashboard setting, not synced: it only decides when Today shows a
reminder. On that day Today links to the review until the week has
one. On a Monday the week has only begun, so a Monday review day asks
about the week before. There is no push notification - there is no
outgoing channel to send one through.

## How screen time meets the Missions pages

Today, Log and Review set the account's own screen time against its
tracked time: the distraction during each time entry ("1h 0m · 15m
distraction"), a thin row of screen time by category under Today's
timeline, and the week's distraction next to its Mission Hours.

Distraction is whatever the account says it is: it marks categories
on the Account page (`distraction_categories`, migration
`0011_missions_screen_time.sql`), chosen from the categories its own
rules name and the built-in ones. With none marked there is no
distraction number at all, rather than one built on a guess. Events
still carry no category; each is resolved when a page is rendered,
with the same resolver as the overview, and a marked name that no rule
produces any more simply matches nothing. An entry's distraction is
the marked categories' screen time clipped to the entry, across every
device of the account; overlapping events count twice, as they do in
the stats.

This is a new place where events are read, so it follows the same
rules as the others: one query in `events/store.rs`
(`select_own_overlapping`), scoped by the caller's own user id; no
admin variant and no id parameter. Since a write's answer re-renders
its page, every route under `/missions/` may read events, and
`tests/no_event_reads.rs` holds every one of them to session access by
prefix rather than by a list someone has to remember to extend.

The integration can be turned off (`users.missions_screen_time`, on by
default), and off means the Missions pages read no event at all -
not that they read and hide it. Both settings are dashboard-only, like
the review day: not synced, but in the export's `settings`.

## Why a device may read its account's stats, and nothing else

`GET /api/v1/stats` was session-only, and the Android app has no
session: it is paired once and holds a device token, never a password.
So the app could not show the account's screen time at all.
`GET /api/v1/device/stats` closes that gap with the smallest read that
does: the same per-day, per-category totals for the device's own owner,
across all of the account's devices.

What a device token can reach grows by exactly that. Raw events
(`GET /api/v1/events`), per-app totals and the export stay session-only,
because they name apps, domains and labels; a total per category does
not. A device already pulls the account's missions, so "a device sees
nothing of its account" was not the rule before this either - "a device
sees nothing it does not need" is.

The cost is that a stolen device token can read the account's
per-category screen time until the device is revoked. Revocation takes
effect on the token's next request, and the read has no id parameter, so
a token never reaches another account. It shares the per-device budget
with ingest and `device/me` rather than adding a third number to tune.
`tests/no_event_reads.rs` names this route as the single device read,
so a second one would have to be added there on purpose.

