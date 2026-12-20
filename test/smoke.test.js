"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");
const { after, before, test } = require("node:test");

const projectRoot = path.join(__dirname, "..");
let server;
let baseUrl;
let tempDirectory;
let serverOutput = "";

function wait(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function unusedPort() {
  const listener = net.createServer();
  await new Promise((resolve, reject) => {
    listener.once("error", reject);
    listener.listen(0, "127.0.0.1", resolve);
  });
  const { port } = listener.address();
  await new Promise((resolve, reject) => listener.close((error) => error ? reject(error) : resolve()));
  return port;
}

before(async () => {
  tempDirectory = fs.mkdtempSync(path.join(os.tmpdir(), "vision-binder-test-"));
  const port = await unusedPort();
  baseUrl = `http://127.0.0.1:${port}`;
  server = spawn(process.execPath, [path.join(projectRoot, "server.js")], {
    cwd: projectRoot,
    env: { ...process.env, PORT: String(port), SQLITE_PATH: path.join(tempDirectory, "test.sqlite") },
    stdio: ["ignore", "pipe", "pipe"],
  });
  server.stdout.on("data", (chunk) => { serverOutput += chunk.toString(); });
  server.stderr.on("data", (chunk) => { serverOutput += chunk.toString(); });

  let ready = false;
  for (let attempt = 0; attempt < 80; attempt++) {
    if (server.exitCode !== null) break;
    try {
      const response = await fetch(`${baseUrl}/api/health`);
      if (response.ok) {
        ready = true;
        break;
      }
    } catch {}
    await wait(100);
  }
  assert.ok(ready, `server did not become ready:\n${serverOutput}`);
});

after(async () => {
  if (server && server.exitCode === null) {
    const exited = new Promise((resolve) => server.once("exit", resolve));
    server.kill();
    await Promise.race([exited, wait(2000)]);
  }
  if (tempDirectory) fs.rmSync(tempDirectory, { recursive: true, force: true });
});

test("serves the binder securely and persists authenticated account state", async () => {
  const health = await fetch(`${baseUrl}/api/health`);
  assert.equal(health.status, 200);
  assert.equal(health.headers.get("x-content-type-options"), "nosniff");
  assert.match(health.headers.get("content-security-policy"), /default-src 'self'/);
  assert.equal(health.headers.get("x-powered-by"), null);
  const anonymousSession = await fetch(`${baseUrl}/api/session`);
  assert.equal(anonymousSession.status, 200);
  assert.deepEqual(await anonymousSession.json(), { authenticated: false });

  const html = await fetch(`${baseUrl}/`);
  assert.equal(html.status, 200);
  const htmlText = await html.text();
  assert.match(htmlText, /today's/);
  const inlineScript = htmlText.match(/<script>([\s\S]*?)<\/script>/i);
  assert.ok(inlineScript, "binder inline script is present");
  assert.doesNotThrow(() => new vm.Script(inlineScript[1], { filename: "public/index.html" }));
  const serviceWorker = await fetch(`${baseUrl}/sw.js`);
  assert.equal(serviceWorker.status, 200);

  const email = `binder-${Date.now()}@example.test`;
  const password = "local-test-password";
  const signup = await fetch(`${baseUrl}/api/signup`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  assert.equal(signup.status, 201);
  const setCookie = signup.headers.get("set-cookie");
  assert.match(setCookie, /HttpOnly/i);
  assert.match(setCookie, /SameSite=Lax/i);
  const cookie = setCookie.split(";")[0];

  const emptyState = await fetch(`${baseUrl}/api/state`, { headers: { cookie } });
  assert.equal(emptyState.status, 200);
  assert.equal((await emptyState.json()).state, null);

  const sampleState = {
    version: 1,
    goals: [{ id: "walking", name: "walk a little daily", updatedAt: new Date().toISOString() }],
    days: {
      "2027-01-01": {
        createdAt: new Date().toISOString(),
        actions: [{
          id: "walking-0-0",
          goalId: "walking",
          monthIndex: 0,
          actionIndex: 1,
          done: true,
          updatedAt: new Date().toISOString(),
        }],
        closed: false,
      },
    },
    logs: [],
    progress: { walking: { "0": [1] } },
  };
  const saved = await fetch(`${baseUrl}/api/state`, {
    method: "PUT",
    headers: { cookie, "content-type": "application/json" },
    body: JSON.stringify({ state: sampleState }),
  });
  assert.equal(saved.status, 200);
  assert.deepEqual((await saved.json()).state.progress, sampleState.progress);
  assert.ok(fs.existsSync(path.join(tempDirectory, "test.sqlite")));

  const undoneState = structuredClone(sampleState);
  undoneState.days["2027-01-01"].actions[0].done = false;
  undoneState.days["2027-01-01"].actions[0].updatedAt = new Date(Date.now() + 1000).toISOString();
  const undone = await fetch(`${baseUrl}/api/state`, {
    method: "PUT",
    headers: { cookie, "content-type": "application/json" },
    body: JSON.stringify({ state: undoneState }),
  });
  assert.equal(undone.status, 200);
  assert.equal((await undone.json()).state.days["2027-01-01"].actions[0].done, false);
  assert.deepEqual((await (await fetch(`${baseUrl}/api/state`, { headers: { cookie } })).json()).state.progress, {});

  const logout = await fetch(`${baseUrl}/api/logout`, { method: "POST", headers: { cookie } });
  assert.equal(logout.status, 204);
  const unauthenticated = await fetch(`${baseUrl}/api/state`, { headers: { cookie } });
  assert.equal(unauthenticated.status, 401);

  const rejected = await fetch(`${baseUrl}/api/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password: "incorrect-password" }),
  });
  assert.equal(rejected.status, 401);
  const login = await fetch(`${baseUrl}/api/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  assert.equal(login.status, 200);
  const loginCookie = login.headers.get("set-cookie").split(";")[0];
  const session = await fetch(`${baseUrl}/api/session`, { headers: { cookie: loginCookie } });
  assert.deepEqual(await session.json(), { authenticated: true, email });
  const restored = await fetch(`${baseUrl}/api/state`, { headers: { cookie: loginCookie } });
  assert.deepEqual((await restored.json()).state.progress, {});
});

test("supports the managed SQLite client adapter", async () => {
  const port = await unusedPort();
  const remoteUrl = `file:${path.join(tempDirectory, "managed.sqlite").replace(/\\/g, "/")}`;
  const remoteServer = spawn(process.execPath, [path.join(projectRoot, "server.js")], {
    cwd: projectRoot,
    env: {
      ...process.env,
      PORT: String(port),
      SQLITE_PATH: path.join(tempDirectory, "unused-local.sqlite"),
      TURSO_DATABASE_URL: remoteUrl,
      TURSO_AUTH_TOKEN: "",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  remoteServer.stdout.on("data", (chunk) => { output += chunk.toString(); });
  remoteServer.stderr.on("data", (chunk) => { output += chunk.toString(); });
  const remoteUrlBase = `http://127.0.0.1:${port}`;

  try {
    let ready = false;
    for (let attempt = 0; attempt < 80; attempt++) {
      if (remoteServer.exitCode !== null) break;
      try {
        const response = await fetch(`${remoteUrlBase}/api/health`);
        if (response.ok) {
          ready = true;
          break;
        }
      } catch {}
      await wait(100);
    }
    assert.ok(ready, `managed SQLite adapter did not start:\n${output}`);

    const signup = await fetch(`${remoteUrlBase}/api/signup`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: `managed-${Date.now()}@example.test`, password: "managed-test-password" }),
    });
    assert.equal(signup.status, 201, output);
    const duplicateEmail = `managed-duplicate-${Date.now()}@example.test`;
    const firstDuplicate = await fetch(`${remoteUrlBase}/api/signup`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: duplicateEmail, password: "managed-test-password" }),
    });
    assert.equal(firstDuplicate.status, 201, output);
    const actualDuplicate = await fetch(`${remoteUrlBase}/api/signup`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: duplicateEmail, password: "managed-test-password" }),
    });
    assert.equal(actualDuplicate.status, 409, output);
    const cookie = signup.headers.get("set-cookie").split(";")[0];
    const saved = await fetch(`${remoteUrlBase}/api/state`, {
      method: "PUT",
      headers: { cookie, "content-type": "application/json" },
      body: JSON.stringify({ state: { goals: [], days: {}, logs: [], progress: {} } }),
    });
    assert.equal(saved.status, 200, output);
    assert.deepEqual((await saved.json()).state.days, {});
    assert.ok(fs.existsSync(path.join(tempDirectory, "managed.sqlite")));
  } finally {
    if (remoteServer.exitCode === null) {
      const exited = new Promise((resolve) => remoteServer.once("exit", resolve));
      remoteServer.kill();
      await Promise.race([exited, wait(2000)]);
    }
  }
});

test("refuses local-disk fallback in production without managed database settings", async () => {
  const databaseFile = path.join(tempDirectory, "production-fallback.sqlite");
  const result = await new Promise((resolve, reject) => {
    const process = spawn(global.process.execPath, [path.join(projectRoot, "server.js")], {
      cwd: projectRoot,
      env: {
        ...global.process.env,
        NODE_ENV: "production",
        PORT: String(0),
        SQLITE_PATH: databaseFile,
        TURSO_DATABASE_URL: "",
        TURSO_AUTH_TOKEN: "",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let output = "";
    process.stdout.on("data", (chunk) => { output += chunk.toString(); });
    process.stderr.on("data", (chunk) => { output += chunk.toString(); });
    process.once("error", reject);
    process.once("exit", (code) => resolve({ code, output }));
  });
  assert.equal(result.code, 1);
  assert.match(result.output, /Render production requires TURSO_DATABASE_URL and TURSO_AUTH_TOKEN/);
  assert.equal(fs.existsSync(databaseFile), false);
});
