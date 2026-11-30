import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import fs from "node:fs"
import http from "node:http"
import os from "node:os"
import path from "node:path"
import { after, before, describe, test } from "node:test"
import { fileURLToPath } from "node:url"

const SKILL = path.resolve(fileURLToPath(import.meta.url), "../../../backend/app/agent_access/skill_files")
const win = process.platform === "win32"
const IMPLS = (process.env.SKILL_TEST_IMPLS || (win ? "node,ps,pwsh" : "node,sh")).split(",")
const TMP = fs.mkdtempSync(path.join(process.env.SKILL_TEST_TMP || os.tmpdir(), "mailcow-logs-skill-"))
const token = () => randomBytes(24).toString("base64url")

function fakeServer() {
  const state = { base: "", skillHeaders: [], tokens: new Set(), devices: new Map() }
  const server = http.createServer((req, res) => {
    let body = ""
    req.on("data", (c) => {
      body += c
    })
    req.on("end", () => {
      const send = (status, value) => {
        res.writeHead(status, { "content-type": "application/json" })
        res.end(JSON.stringify(value))
      }
      const form = new URLSearchParams(body)
      const url = new URL(req.url, state.base)
      if (url.pathname === "/.well-known/oauth-authorization-server") return send(200, { issuer: state.base })
      if (url.pathname === "/oauth/device") {
        const device = token()
        const code = randomBytes(4).toString("hex").toUpperCase().replace(/^(.{4})/, "$1-")
        state.devices.set(device, form.get("client_label"))
        return send(200, {
          device_code: device,
          user_code: code,
          verification_uri_complete: `${state.base}/device?code=${code}`,
          expires_in: 600,
          interval: 1,
        })
      }
      if (url.pathname === "/oauth/token") {
        const grant = form.get("grant_type")
        if (grant.endsWith("device_code") && !state.devices.has(form.get("device_code")))
          return send(400, { error: "invalid_grant" })
        if (grant === "refresh_token" && !state.tokens.has(form.get("refresh_token")))
          return send(400, { error: "invalid_grant" })
        const access = token()
        const refresh = token()
        state.tokens.add(access)
        state.tokens.add(refresh)
        return send(200, { access_token: access, refresh_token: refresh, expires_in: 900, scope: "messages:read" })
      }
      if (url.pathname === "/oauth/revoke") return send(200, {})
      const bearer = (req.headers.authorization || "").replace(/^Bearer /, "")
      if (!state.tokens.has(bearer)) {
        res.writeHead(401, { "www-authenticate": 'Bearer error="invalid_token"' })
        return res.end()
      }
      state.skillHeaders.push(req.headers["x-mailcow-logs-skill"])
      if (url.pathname === "/api/agent/access") return send(200, { areas: { messages: "view" } })
      if (url.pathname === "/api/agent/endpoints")
        return send(200, { endpoints: [{ method: "GET", path: "/api/messages", kind: "read", area: "messages" }] })
      if (url.pathname === "/api/messages") return send(200, { items: [] })
      send(404, { error: "not_found", message: "No such route." })
    })
  })
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      state.base = `http://127.0.0.1:${server.address().port}`
      resolve({ server, state })
    })
  })
}

function copySkill(name, fill) {
  const dir = path.join(TMP, name, "mailcow-logs")
  fs.cpSync(SKILL, dir, { recursive: true })
  if (fill)
    for (const file of ["scripts/mailcow-logs.mjs", "scripts/mailcow-logs.ps1", "scripts/mailcow-logs.sh"]) {
      const p = path.join(dir, file)
      fs.writeFileSync(p, fs.readFileSync(p, "utf8").replaceAll("__MAILCOW_LOGS_URL__", fill.url).replaceAll(
        "__MAILCOW_LOGS_SKILL_VERSION__",
        fill.version,
      ))
    }
  return dir
}

function snapshot(dir) {
  const out = {}
  for (const entry of fs.readdirSync(dir, { recursive: true, withFileTypes: true })) {
    const full = path.join(entry.parentPath ?? entry.path, entry.name)
    out[path.relative(dir, full)] = entry.isFile() ? createHash("sha256").update(fs.readFileSync(full)).digest("hex") : "dir"
  }
  return out
}

function lockDown(dir) {
  if (win) return
  for (const entry of fs.readdirSync(dir, { recursive: true, withFileTypes: true }))
    if (entry.isDirectory()) fs.chmodSync(path.join(entry.parentPath ?? entry.path, entry.name), 0o555)
  fs.chmodSync(dir, 0o555)
}

function home(name) {
  const dir = path.join(TMP, name, "home")
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  return dir
}

function run(impl, skillDir, homeDir, args, extra = {}) {
  const scripts = path.join(skillDir, "scripts")
  const env = {
    ...process.env,
    MAILCOW_LOGS_URL: "",
    MAILCOW_LOGS_AGENT_NAME: "",
    MAILCOW_LOGS_TEST_POLL_SECONDS: "1",
    MAILCOW_LOGS_WAIT_SECONDS: "20",
    ...(win
      ? { USERPROFILE: homeDir, APPDATA: path.join(homeDir, "AppData", "Roaming") }
      : { HOME: homeDir, XDG_CONFIG_HOME: path.join(homeDir, ".config") }),
    ...extra,
  }
  delete env.MAILCOW_LOGS_CREDENTIALS
  let file
  let argv
  if (impl === "node") [file, argv] = [process.execPath, [path.join(scripts, "mailcow-logs.mjs"), ...args]]
  else if (impl === "sh") [file, argv] = ["sh", [path.join(scripts, "mailcow-logs.sh"), ...args]]
  else {
    env.MAILCOW_LOGS_NO_NODE = "1"
    const exe = impl === "ps" ? "powershell.exe" : "pwsh"
    ;[file, argv] = [exe, ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path.join(scripts, "mailcow-logs.ps1"), ...args]]
  }
  return new Promise((resolve) => {
    execFile(file, argv, { env, timeout: 60_000 }, (error, stdout, stderr) => {
      const line = stdout.trim().split("\n").pop() || ""
      let json = null
      try {
        json = JSON.parse(line)
      } catch {
        json = null
      }
      resolve({ code: error ? (error.code ?? 1) : 0, json, stdout, stderr })
    })
  })
}

const credentials = (homeDir) =>
  win ? path.join(homeDir, "AppData", "Roaming", "mailcow-logs") : path.join(homeDir, ".config", "mailcow-logs")
const keyOf = (text) => createHash("sha256").update(text).digest("hex").slice(0, 32)

let fake
before(async () => {
  fake = await fakeServer()
})
after(() => {
  fake.server.close()
  if (!win)
    for (const entry of fs.readdirSync(TMP, { recursive: true, withFileTypes: true }))
      if (entry.isDirectory()) fs.chmodSync(path.join(entry.parentPath ?? entry.path, entry.name), 0o755)
  fs.rmSync(TMP, { recursive: true, force: true, maxRetries: 3 })
})

for (const impl of IMPLS) {
  describe(`mailcow-logs skill from Git (${impl})`, () => {
    test("connects from an unchanged folder, keeps the address and sends its revision", async () => {
      const skill = copySkill(`${impl}-git`)
      const user = home(`${impl}-git`)
      const before = snapshot(skill)
      lockDown(skill)

      const none = await run(impl, skill, user, ["status"])
      assert.equal(none.json?.error, "no_url", none.stdout + none.stderr)
      assert.match(none.json.message, /connect --url "<address>"/)

      const pending = await run(impl, skill, user, ["connect", "--url", fake.state.base])
      assert.equal(pending.json?.status, "pending", pending.stdout + pending.stderr)
      assert.ok(pending.json.next.endsWith(`mailcow-logs connect --wait --url "${fake.state.base}"`), pending.json.next)
      assert.equal([...fake.state.devices.values()].pop(), `Agents on ${win ? process.env.COMPUTERNAME || os.hostname() : os.hostname()}`)

      const connected = await run(impl, skill, user, ["connect", "--wait", "--url", fake.state.base])
      assert.equal(connected.json?.status, "connected", connected.stdout + connected.stderr)
      const dir = credentials(user)
      assert.equal(fs.readFileSync(path.join(dir, "address"), "utf8"), `${fake.state.base}\n`)
      assert.ok(fs.existsSync(path.join(dir, `${keyOf(fake.state.base)}.json`)))

      fake.state.skillHeaders.length = 0
      const access = await run(impl, skill, user, ["access"])
      assert.equal(access.json?.status, 200, access.stdout + access.stderr)
      const read = await run(impl, skill, user, ["get", "messages?limit=1"])
      assert.equal(read.json?.status, 200, read.stdout + read.stderr)
      assert.ok(fake.state.skillHeaders.length >= 2)
      assert.deepEqual([...new Set(fake.state.skillHeaders)], ["r1"])

      assert.deepEqual(snapshot(skill), before)
      assert.ok(!fs.existsSync(path.join(skill, ".install-id")))
    })

    test("a served copy sends the version it was given", async () => {
      const skill = copySkill(`${impl}-served`, { url: fake.state.base, version: "0123456789ab" })
      const user = home(`${impl}-served`)
      assert.equal((await run(impl, skill, user, ["connect"])).json?.status, "pending")
      assert.equal((await run(impl, skill, user, ["connect", "--wait"])).json?.status, "connected")
      fake.state.skillHeaders.length = 0
      assert.equal((await run(impl, skill, user, ["access"])).json?.status, 200)
      assert.deepEqual(fake.state.skillHeaders, ["0123456789ab"])
    })

    test("an older copy's id and connection file are left alone", async () => {
      const skill = copySkill(`${impl}-old`)
      const user = home(`${impl}-old`)
      const id = randomBytes(16).toString("hex")
      fs.writeFileSync(path.join(skill, ".install-id"), `${id}\n`)
      const dir = credentials(user)
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
      const old = path.join(dir, `${keyOf(`${fake.state.base}\n${id}`)}.json`)
      const record = `{"v":1,"issuer":"${fake.state.base}","refreshToken":"${token()}"}\n`
      fs.writeFileSync(old, record, { mode: 0o600 })
      const status = await run(impl, skill, user, ["status", "--url", fake.state.base])
      assert.equal(status.json?.status, "not_connected", status.stdout + status.stderr)
      assert.equal(fs.readFileSync(old, "utf8"), record)
      assert.equal(fs.readFileSync(path.join(skill, ".install-id"), "utf8"), `${id}\n`)
    })

    test("an address that is not a plain origin is refused", async () => {
      const skill = copySkill(`${impl}-unsafe`)
      const user = home(`${impl}-unsafe`)
      for (const address of [
        "https://a$(id).example.com",
        "https://logs.example.com:8a",
        "https://logs.example.com/x",
      ]) {
        const r = await run(impl, skill, user, ["status", "--url", address])
        assert.equal(r.json?.error, "insecure_url", `${address}: ${r.stdout}${r.stderr}`)
      }
    })
  })
}

test("every version shares one connection per address", async () => {
  const user = home("shared")
  const skills = IMPLS.map((impl) => copySkill(`shared-${impl}`))
  assert.equal((await run(IMPLS[0], skills[0], user, ["connect", "--url", fake.state.base])).json?.status, "pending")
  assert.equal((await run(IMPLS[0], skills[0], user, ["connect", "--wait", "--url", fake.state.base])).json?.status, "connected")
  for (const [i, impl] of IMPLS.entries()) {
    const r = await run(impl, skills[i], user, ["status"])
    assert.equal(r.json?.status, "connected", `${impl}: ${r.stdout}${r.stderr}`)
  }
})
