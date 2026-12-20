# your vision · 2027

A personal, offline-friendly vision binder built with Node.js, Express, SQLite, and a single static front end.

## run it locally

1. Install Node.js 20 or newer.
2. Open a terminal in this project folder.
3. Run `npm install`.
4. Run `npm start`.
5. Open [http://localhost:3000](http://localhost:3000).
6. Create an account with an email address and a password of at least 10 characters.

For local development, the SQLite database is created in `data/vision-binder.sqlite` using a WebAssembly SQLite runtime; no native compiler is needed. Set `SQLITE_PATH` to choose another local file. To use the hosted database locally, set both `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN`.

Run `npm test` for the HTTP/authentication/state smoke test and `npm run check` for the server syntax check.

## how it works

- The binder stores a local copy in browser IndexedDB first. You can keep using that copy if the server is unreachable; changes sync after the account connection returns.
- A small service worker caches the binder shell so it can reopen offline after its first successful load. Account sync still needs the server.
- Sign up and sign in use scrypt password hashes, HTTP-only session cookies, login rate limits, and Helmet security headers.
- Photos uploaded from the binder are resized to at most 800 pixels on the long side and saved with your binder data. Photo links are stored as links.
- Dates and day boundaries use the browser's local time zone. The app checks again at local midnight and when a hidden tab becomes visible.
- Exactly three cards are locked when a date is first opened. They rotate across the five goals, prioritizing the goal with the oldest completed action. Three cards are at most 90 minutes.
- A selected goal missed on three days in the previous seven gets five-minute versions. Those versions remain until that goal is completed on three consecutive days.
- Completing all three distinct actions in a monthly milestone advances that goal early. Dates outside 2027 use the nearest end of the 12-month plan.
- Editing a goal keeps its history, rebuilds its remaining plan from the current month, and records the change in the log.

## deploy on Render

The included `render.yaml` configures a free Render web service and asks for the two managed database credentials during Blueprint setup. Render's free filesystem is temporary, so the app uses a hosted SQLite-compatible Turso database instead of a disk.

1. Create a free database at [Turso](https://turso.tech/), using its dashboard or CLI.
2. Copy the database URL (usually starts with `libsql://`) and create a database auth token. Keep the token private.
3. In Render, choose **New → Blueprint**, select this repository, and apply `render.yaml`.
4. When prompted, enter `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN`. If the service already exists, add both under **Environment** instead.
5. Redeploy. The service should log `connected to the managed SQLite database`; `/api/health` is its health check.

Do not put the database token in source control or share it publicly. The production session cookie is marked Secure and requires HTTPS.

If Render logs a permission error for `/var/data`, it is likely running an older commit or is missing the Turso environment variables. Push the latest project files, confirm both variables are present on the Render service, and redeploy. Production now fails with a clear missing-database-settings message rather than trying to write SQLite to Render's temporary filesystem.

### TiDB schema

`schema.sql` creates the equivalent users, sessions, and binder-state tables in TiDB's MySQL-compatible SQL dialect. Run it in TiDB's SQL editor to create the schema. This file only creates tables; the current server backend connects to Turso or local SQLite and does not connect to TiDB yet.

## project files

- `server.js` — Express API, authentication, sessions, local SQLite / hosted Turso database, and static hosting.
- `test/smoke.test.js` — local HTTP, security-header, authentication, and state-persistence smoke test.
- `package.json` — runtime requirements and commands.
- `public/index.html` — responsive binder interface and browser-side planning/sync logic.
- `public/sw.js` — offline cache for the static binder shell; API data is never cached there.
- `render.yaml` — Render free web service and managed database environment variables.
- `schema.sql` — optional TiDB-compatible table schema; not used by the current server backend.
