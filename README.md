# your vision · 2027

A personal, offline-friendly vision binder built with Node.js, Express, SQLite, and a single static front end.

## run it locally

1. Install Node.js 20 or newer.
2. Open a terminal in this project folder.
3. Run `npm install`.
4. Run `npm start`.
5. Open [http://localhost:3000](http://localhost:3000).
6. Create an account with an email address and a password of at least 10 characters.

The SQLite database is created in `data/vision-binder.sqlite` the first time the server starts. It uses a WebAssembly SQLite runtime, so it does not need a native compiler. Writes are saved to the `.sqlite` file. Set `SQLITE_PATH` to choose another location. Keep the database file private and back it up if you self-host.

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

The included `render.yaml` configures a Node web service and a persistent disk mounted at `/var/data`. Create a new Blueprint from this repository in Render. The database is stored at `/var/data/vision-binder.sqlite`; the production cookie is marked Secure and requires HTTPS.

## project files

- `server.js` — Express API, authentication, sessions, SQLite schema, and static hosting.
- `test/smoke.test.js` — local HTTP, security-header, authentication, and state-persistence smoke test.
- `package.json` — runtime requirements and commands.
- `public/index.html` — responsive binder interface and browser-side planning/sync logic.
- `public/sw.js` — offline cache for the static binder shell; API data is never cached there.
- `render.yaml` — Render web service and persistent disk configuration.
