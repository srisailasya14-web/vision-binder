"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { promisify } = require("node:util");
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const initSqlJs = require("sql.js");

const scrypt = promisify(crypto.scrypt);
const PORT = Number(process.env.PORT) || 3000;
const DATA_FILE = process.env.SQLITE_PATH || path.join(__dirname, "data", "vision-binder.sqlite");
const SESSION_DAYS = 30;

fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
let sqlite;
function persistSqlite() {
  const temporaryFile = `${DATA_FILE}.tmp`;
  fs.writeFileSync(temporaryFile, Buffer.from(sqlite.export()));
  fs.renameSync(temporaryFile, DATA_FILE);
}
const db = {
  exec(sql) {
    sqlite.exec(sql);
    persistSqlite();
  },
  pragma(value) {
    sqlite.run(`PRAGMA ${value}`);
  },
  prepare(sql) {
    return {
      get(...parameters) {
        const statement = sqlite.prepare(sql);
        try {
          statement.bind(parameters);
          return statement.step() ? statement.getAsObject() : undefined;
        } finally {
          statement.free();
        }
      },
      run(...parameters) {
        sqlite.run(sql, parameters);
        const changes = sqlite.getRowsModified();
        persistSqlite();
        return { changes };
      },
    };
  },
};

async function initializeDatabase() {
  const SQL = await initSqlJs({ locateFile: (file) => path.join(path.dirname(require.resolve("sql.js")), file) });
  sqlite = fs.existsSync(DATA_FILE)
    ? new SQL.Database(new Uint8Array(fs.readFileSync(DATA_FILE)))
    : new SQL.Database();
  sqlite.run("PRAGMA foreign_keys = ON");
  sqlite.run("PRAGMA journal_mode = DELETE");
  db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS sessions_user_id ON sessions(user_id);
  CREATE TABLE IF NOT EXISTS user_state (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    state_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
`);
}

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", process.env.NODE_ENV === "production" ? 1 : false);
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
        fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
        imgSrc: ["'self'", "data:", "https:"],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        frameAncestors: ["'none'"],
      },
    },
    crossOriginEmbedderPolicy: false,
  }),
);
app.use(express.json({ limit: "12mb", strict: true }));
app.use(express.static(path.join(__dirname, "public"), { etag: true, maxAge: "1h" }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "too many sign-in attempts; try again in 15 minutes" },
});

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function cookieOptions(maxAge) {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge,
  };
}

function readCookie(header, key) {
  if (!header) return "";
  const found = header.split(";").map((part) => part.trim()).find((part) => part.startsWith(`${key}=`));
  if (!found) return "";
  try {
    return decodeURIComponent(found.slice(key.length + 1));
  } catch {
    return "";
  }
}

function requireUser(req, res, next) {
  const token = readCookie(req.headers.cookie, "vb_session");
  if (!token) return res.status(401).json({ error: "sign in to sync your binder" });
  const session = db
    .prepare("SELECT user_id, expires_at FROM sessions WHERE token_hash = ?")
    .get(hashToken(token));
  if (!session || session.expires_at <= Date.now()) {
    if (session) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(hashToken(token));
    res.clearCookie("vb_session", cookieOptions(0));
    return res.status(401).json({ error: "your session expired; please sign in again" });
  }
  req.userId = session.user_id;
  next();
}

function validEmail(value) {
  return typeof value === "string" && value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function mergeById(first, second, dateKey = "updatedAt") {
  const merged = new Map();
  for (const item of [...(Array.isArray(first) ? first : []), ...(Array.isArray(second) ? second : [])]) {
    if (!isRecord(item) || typeof item.id !== "string") continue;
    const previous = merged.get(item.id);
    if (!previous || String(item[dateKey] || "") >= String(previous[dateKey] || "")) {
      merged.set(item.id, item);
    }
  }
  return [...merged.values()];
}

function progressFromDays(days) {
  const progress = {};
  for (const day of Object.values(isRecord(days) ? days : {})) {
    for (const action of isRecord(day) && Array.isArray(day.actions) ? day.actions : []) {
      if (!isRecord(action) || !action.done || typeof action.goalId !== "string") continue;
      const month = String(action.monthIndex);
      if (!progress[action.goalId]) progress[action.goalId] = {};
      if (!progress[action.goalId][month]) progress[action.goalId][month] = [];
      if (!progress[action.goalId][month].includes(action.actionIndex)) {
        progress[action.goalId][month].push(action.actionIndex);
      }
    }
  }
  return progress;
}

function mergeStates(existing, incoming) {
  if (!isRecord(existing)) return incoming;
  const merged = { ...existing, ...incoming };
  merged.goals = mergeById(existing.goals, incoming.goals);
  merged.logs = mergeById(existing.logs, incoming.logs, "at");
  merged.days = { ...(isRecord(existing.days) ? existing.days : {}) };
  for (const [date, nextDay] of Object.entries(isRecord(incoming.days) ? incoming.days : {})) {
    const oldDay = merged.days[date];
    if (!isRecord(nextDay)) continue;
    if (!isRecord(oldDay)) {
      merged.days[date] = nextDay;
      continue;
    }
    const earlier = String(oldDay.createdAt || "") <= String(nextDay.createdAt || "") ? oldDay : nextDay;
    const later = earlier === oldDay ? nextDay : oldDay;
    const actions = new Map();
    for (const action of [...(earlier.actions || []), ...(later.actions || [])]) {
      if (!isRecord(action) || typeof action.id !== "string") continue;
      const previous = actions.get(action.id);
      if (!previous) {
        actions.set(action.id, action);
      } else {
        const latest = String(action.updatedAt || "") >= String(previous.updatedAt || "") ? action : previous;
        actions.set(action.id, { ...previous, ...action, ...latest, done: Boolean(latest.done) });
      }
    }
    merged.days[date] = {
      ...earlier,
      actions: [...actions.values()].slice(0, 3),
      closed: Boolean(oldDay.closed || nextDay.closed),
    };
  }
  merged.progress = progressFromDays(merged.days);
  merged.updatedAt = [existing.updatedAt, incoming.updatedAt].filter(Boolean).sort().pop() || new Date().toISOString();
  return merged;
}

async function createSession(userId, res) {
  const token = crypto.randomBytes(32).toString("base64url");
  const expiresAt = Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000;
  db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)").run(
    hashToken(token),
    userId,
    expiresAt,
  );
  res.cookie("vb_session", token, cookieOptions(SESSION_DAYS * 24 * 60 * 60 * 1000));
}

app.get("/api/health", (_req, res) => res.json({ ok: true }));

app.post("/api/signup", authLimiter, async (req, res, next) => {
  try {
    const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
    const password = req.body.password;
    if (!validEmail(email)) return res.status(400).json({ error: "enter a valid email address" });
    if (typeof password !== "string" || password.length < 10 || password.length > 256) {
      return res.status(400).json({ error: "use a password between 10 and 256 characters" });
    }
    const salt = crypto.randomBytes(16);
    const passwordHash = await scrypt(password, salt, 64);
    const userId = crypto.randomUUID();
    try {
      db.prepare("INSERT INTO users (id, email, salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?)").run(
        userId,
        email,
        salt.toString("base64"),
        Buffer.from(passwordHash).toString("base64"),
        new Date().toISOString(),
      );
    } catch (error) {
      if (error.code === "SQLITE_CONSTRAINT_UNIQUE") {
        return res.status(409).json({ error: "an account already exists for that email" });
      }
      throw error;
    }
    await createSession(userId, res);
    res.status(201).json({ email });
  } catch (error) {
    next(error);
  }
});

app.post("/api/login", authLimiter, async (req, res, next) => {
  try {
    const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
    const password = req.body.password;
    if (!validEmail(email) || typeof password !== "string" || password.length > 256) {
      return res.status(400).json({ error: "enter your email and password" });
    }
    const user = db.prepare("SELECT id, salt, password_hash FROM users WHERE email = ?").get(email);
    if (!user) return res.status(401).json({ error: "email or password is not correct" });
    const candidate = Buffer.from(await scrypt(password, Buffer.from(user.salt, "base64"), 64));
    const expected = Buffer.from(user.password_hash, "base64");
    if (candidate.length !== expected.length || !crypto.timingSafeEqual(candidate, expected)) {
      return res.status(401).json({ error: "email or password is not correct" });
    }
    await createSession(user.id, res);
    res.json({ email });
  } catch (error) {
    next(error);
  }
});

app.post("/api/logout", (req, res) => {
  const token = readCookie(req.headers.cookie, "vb_session");
  if (token) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(hashToken(token));
  res.clearCookie("vb_session", cookieOptions(0));
  res.status(204).end();
});

app.get("/api/session", (req, res) => {
  const token = readCookie(req.headers.cookie, "vb_session");
  if (!token) return res.json({ authenticated: false });
  const tokenHash = hashToken(token);
  const session = db.prepare("SELECT user_id, expires_at FROM sessions WHERE token_hash = ?").get(tokenHash);
  if (!session || session.expires_at <= Date.now()) {
    if (session) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash);
    res.clearCookie("vb_session", cookieOptions(0));
    return res.json({ authenticated: false });
  }
  const user = db.prepare("SELECT email FROM users WHERE id = ?").get(session.user_id);
  if (!user) return res.json({ authenticated: false });
  res.json({ authenticated: true, email: user.email });
});

app.get("/api/state", requireUser, (req, res) => {
  const row = db.prepare("SELECT state_json FROM user_state WHERE user_id = ?").get(req.userId);
  if (!row) return res.json({ state: null });
  try {
    return res.json({ state: JSON.parse(row.state_json) });
  } catch (error) {
    console.error("Could not read saved account state:", error);
    return res.status(500).json({ error: "saved binder data could not be read" });
  }
});

app.put("/api/state", requireUser, (req, res) => {
  if (!isRecord(req.body.state)) return res.status(400).json({ error: "binder state must be an object" });
  const stateText = JSON.stringify(req.body.state);
  if (Buffer.byteLength(stateText, "utf8") > 10 * 1024 * 1024) {
    return res.status(413).json({ error: "binder data is too large to sync" });
  }
  const row = db.prepare("SELECT state_json FROM user_state WHERE user_id = ?").get(req.userId);
  let state = req.body.state;
  if (row) {
    try {
      state = mergeStates(JSON.parse(row.state_json), state);
    } catch (error) {
      console.error("Could not merge saved account state:", error);
      return res.status(500).json({ error: "saved binder data could not be merged" });
    }
  }
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO user_state (user_id, state_json, updated_at) VALUES (?, ?, ?)
    ON CONFLICT(user_id) DO UPDATE SET state_json = excluded.state_json, updated_at = excluded.updated_at
  `).run(req.userId, JSON.stringify(state), now);
  res.json({ state });
});

app.get("*", (req, res, next) => {
  if (req.path.startsWith("/api/")) return res.status(404).json({ error: "not found" });
  res.sendFile(path.join(__dirname, "public", "index.html"), (error) => {
    if (error) next(error);
  });
});

app.use((error, _req, res, _next) => {
  if (error instanceof SyntaxError && Object.prototype.hasOwnProperty.call(error, "body")) {
    return res.status(400).json({ error: "request body contains invalid JSON" });
  }
  console.error("Request failed:", error);
  res.status(500).json({ error: "something went wrong; your local binder is still saved" });
});

initializeDatabase().then(() => {
  app.listen(PORT, () => {
    console.log(`vision binder listening on http://localhost:${PORT}`);
  });
}).catch((error) => {
  console.error("Could not initialise the SQLite database:", error);
  process.exitCode = 1;
});
