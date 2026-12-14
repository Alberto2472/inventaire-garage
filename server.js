"use strict";
/*
 * Serveur de l'inventaire. Aucune dépendance : Node.js 18 ou plus suffit.
 *
 * Variables d'environnement
 *   PORT          port d'écoute (3000 par défaut)
 *   HOST          adresse d'écoute (0.0.0.0 par défaut)
 *   DATA_DIR      dossier des données (./data par défaut)
 *   APP_USER      nom d'utilisateur (garage par défaut)
 *   APP_PASSWORD  mot de passe (facultatif). Sans lui, n'importe qui qui connaît l'adresse peut tout modifier.
 *
 * Mises à jour depuis le site (facultatif)
 *   UPDATE_KEY    clé secrète (12 caractères ou plus). Sans elle, les mises à jour sont désactivées.
 *   UPDATE_REPO   dépôt GitHub public, par exemple  pseudo/inventaire-garage
 *   UPDATE_BRANCH branche (main par défaut)
 *   UPDATE_PATH   sous-dossier du dépôt qui contient les fichiers (vide par défaut)
 *   SUPERVISED    mettre 1 si un script relance le serveur quand il s'arrête (demarrer.bat le fait)
 */
const http = require("http");
const os = require("os");
const { execFile } = require("child_process");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const SELFTEST = process.argv.includes("--selftest");
const PORT = SELFTEST ? 0 : Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || "0.0.0.0";
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, "data"));
const BACKUP_DIR = path.join(DATA_DIR, "backups");
const USER = process.env.APP_USER || "garage";
const PASS = process.env.APP_PASSWORD || "";
const UPDATE_KEY = process.env.UPDATE_KEY || "";
const UPDATE_REPO = process.env.UPDATE_REPO || "";
const UPDATE_BRANCH = process.env.UPDATE_BRANCH || "main";
const UPDATE_PATH = (process.env.UPDATE_PATH || "").replace(/^\/+|\/+$/g, "");
const SUPERVISED = process.env.SUPERVISED === "1";
const REPO_OK = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(UPDATE_REPO) && /^[A-Za-z0-9_./-]+$/.test(UPDATE_BRANCH);
const UPDATE_BASE = process.env.UPDATE_BASE_URL || (REPO_OK ? "https://raw.githubusercontent.com/" + UPDATE_REPO + "/" + UPDATE_BRANCH + "/" + (UPDATE_PATH ? UPDATE_PATH + "/" : "") : "");
const UPDATE_ON = UPDATE_KEY.length >= 12 && !!UPDATE_BASE;
const APP_DIR = __dirname;
const FILE = path.join(DATA_DIR, "data.json");
const MAX_BODY = 1024 * 1024;
const MAX_DOCS = 20000;
const COLLECTIONS = ["parts", "cars", "races", "setups", "moves", "maint", "config"];
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const BAD_KEYS = new Set(["__proto__", "constructor", "prototype"]);

fs.mkdirSync(BACKUP_DIR, { recursive: true });

/* ---------- données ---------- */
const nul = (o) => Object.assign(Object.create(null), o || {});
let store = { rev: 0, cars: nul(), parts: nul(), races: nul(), setups: nul(), moves: nul(), maint: nul(), config: nul() };
try {
  const j = JSON.parse(fs.readFileSync(FILE, "utf8"));
  store = { rev: Number(j.rev) || 0, cars: nul(j.cars), parts: nul(j.parts), races: nul(j.races), setups: nul(j.setups), moves: nul(j.moves), maint: nul(j.maint), config: nul(j.config) };
} catch (e) {
  if (e.code !== "ENOENT") {
    console.error("Impossible de lire " + FILE + " : " + e.message);
    process.exit(1);
  }
}

let writing = Promise.resolve();
function persist() {
  writing = writing
    .then(() => {
      const tmp = FILE + ".tmp";
      fs.writeFileSync(tmp, JSON.stringify(store));
      fs.renameSync(tmp, FILE);
    })
    .catch((e) => console.error("Écriture impossible : " + e.message));
  return writing;
}

function backup() {
  try {
    if (!fs.existsSync(FILE)) return;
    const day = new Date().toISOString().slice(0, 10);
    const dest = path.join(BACKUP_DIR, "data-" + day + ".json");
    fs.copyFileSync(FILE, dest);
    const old = fs.readdirSync(BACKUP_DIR).filter((f) => /^data-\d{4}-\d{2}-\d{2}\.json$/.test(f)).sort();
    old.slice(0, Math.max(0, old.length - 14)).forEach((f) => fs.unlinkSync(path.join(BACKUP_DIR, f)));
  } catch (e) {
    console.error("Copie de sauvegarde impossible : " + e.message);
  }
}
backup();
setInterval(backup, 24 * 3600 * 1000).unref();

function clean(body) {
  const out = {};
  for (const k of Object.keys(body)) if (!BAD_KEYS.has(k)) out[k] = body[k];
  return out;
}
const isObj = (b) => b && typeof b === "object" && !Array.isArray(b);

/* ---------- authentification ---------- */
function safeEq(a, b) {
  const A = crypto.createHash("sha256").update(String(a)).digest();
  const B = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(A, B);
}
function authOk(req) {
  if (!PASS) return true;
  const h = req.headers.authorization || "";
  if (!h.startsWith("Basic ")) return false;
  const raw = Buffer.from(h.slice(6), "base64").toString("utf8");
  const i = raw.indexOf(":");
  if (i < 0) return false;
  return safeEq(raw.slice(0, i), USER) && safeEq(raw.slice(i + 1), PASS);
}

/* Freine les essais de mot de passe : 8 échecs en 15 minutes depuis la même adresse, puis blocage de 15 minutes.
   Derrière un proxy local (Tailscale Funnel, Caddy), l'adresse du visiteur vient de X-Forwarded-For. */
const FAILS = new Map();
const LOCK_MS = 15 * 60 * 1000, MAX_FAILS = 8;
function clientIp(req) {
  const sock = req.socket.remoteAddress || "";
  if (/^(::1|127\.|::ffff:127\.)/.test(sock)) {
    const xf = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
    if (xf) return xf;
  }
  return sock;
}
function locked(ip) {
  const f = FAILS.get(ip);
  if (!f) return 0;
  if (Date.now() - f.t > LOCK_MS) { FAILS.delete(ip); return 0; }
  return f.n >= MAX_FAILS ? Math.ceil((LOCK_MS - (Date.now() - f.t)) / 1000) : 0;
}
function noteFail(ip) {
  const f = FAILS.get(ip);
  if (!f || Date.now() - f.t > LOCK_MS) FAILS.set(ip, { n: 1, t: Date.now() });
  else { f.n++; if (f.n === MAX_FAILS) f.t = Date.now(); }
  if (FAILS.size > 5000) FAILS.clear();
}

/* ---------- réponses ---------- */
const HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
};
function send(res, code, type, body, extra) {
  res.writeHead(code, Object.assign({ "Content-Type": type, "Cache-Control": "no-store" }, HEADERS, extra));
  res.end(body);
}
const noContent = (res) => { res.writeHead(204, Object.assign({ "Cache-Control": "no-store" }, HEADERS)); res.end(); };
const json = (res, code, obj) => send(res, code, "application/json; charset=utf-8", JSON.stringify(obj));
function sendFile(res, name, type) {
  fs.readFile(path.join(__dirname, name), (err, buf) => {
    if (err) return send(res, 404, "text/plain; charset=utf-8", "Fichier introuvable");
    send(res, 200, type, buf);
  });
}
function readBody(req) {
  return new Promise((ok, ko) => {
    let n = 0;
    const chunks = [];
    req.on("data", (c) => {
      n += c.length;
      if (n > MAX_BODY) {
        ko(Object.assign(new Error("trop gros"), { status: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => {
      try {
        ok(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch (e) {
        ko(Object.assign(new Error("JSON invalide"), { status: 400 }));
      }
    });
    req.on("error", ko);
  });
}

/* ---------- mises à jour ---------- */
const UPD_FILES = ["server.js", "index.html", "qrcode.js"];
const UPD_DIR = path.join(DATA_DIR, "update");
const MAX_FILE = 5 * 1024 * 1024;
let updating = false;
const fail = (msg, status) => Object.assign(new Error(msg), { status: status || 502 });
const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
function localVersion() {
  try {
    return String(JSON.parse(fs.readFileSync(path.join(APP_DIR, "manifest.json"), "utf8")).version || "inconnue");
  } catch (e) {
    return "inconnue";
  }
}
async function getRemote(name) {
  let r;
  try {
    r = await fetch(UPDATE_BASE + name + "?t=" + Date.now(), { signal: AbortSignal.timeout(20000), headers: { "Cache-Control": "no-cache" } });
  } catch (e) {
    throw fail("Impossible de joindre le dépôt de mises à jour (" + (e.name === "TimeoutError" ? "délai dépassé" : "réseau") + ").");
  }
  if (!r.ok) throw fail("Fichier introuvable sur le dépôt : " + name + " (code " + r.status + ").");
  const buf = Buffer.from(await r.arrayBuffer());
  if (buf.length > MAX_FILE) throw fail("Fichier trop gros : " + name + ".");
  return buf;
}
async function getManifest() {
  const buf = await getRemote("manifest.json");
  let m;
  try {
    m = JSON.parse(buf.toString("utf8"));
  } catch (e) {
    throw fail("Le manifeste du dépôt est illisible.");
  }
  if (!isObj(m) || typeof m.version !== "string" || !m.version || m.version.length > 60 || !isObj(m.files)) throw fail("Le manifeste du dépôt est invalide.");
  for (const k of Object.keys(m.files)) {
    if (!UPD_FILES.includes(k) || !/^[0-9a-f]{64}$/.test(String(m.files[k]))) throw fail("Manifeste refusé : fichier non autorisé (" + k + ").");
  }
  if (!m.files["server.js"] || !m.files["index.html"]) throw fail("Manifeste incomplet : server.js et index.html sont obligatoires.");
  return m;
}
function selftest(stage) {
  return new Promise((ok, ko) => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "inventaire-selftest-"));
    const env = Object.assign({}, process.env, { DATA_DIR: tmp, HOST: "127.0.0.1", APP_PASSWORD: "", UPDATE_KEY: "", UPDATE_REPO: "", UPDATE_BASE_URL: "" });
    execFile(process.execPath, [path.join(stage, "server.js"), "--selftest"], { env, timeout: 20000 }, (err, out, errout) => {
      fs.rmSync(tmp, { recursive: true, force: true });
      if (err || !String(out).includes("SELFTEST OK")) ko(fail("La nouvelle version ne démarre pas correctement. Rien n'a été changé. " + String(errout || err && err.message || "").slice(0, 300)));
      else ok();
    });
  });
}
const stamp = () => new Date().toISOString().replace(/[:.]/g, "-");
function backups() {
  try {
    return fs.readdirSync(UPD_DIR).filter((d) => /^backup-/.test(d)).sort().reverse();
  } catch (e) {
    return [];
  }
}
function snapshot() {
  const bk = path.join(UPD_DIR, "backup-" + stamp());
  fs.mkdirSync(bk, { recursive: true });
  for (const name of UPD_FILES.concat("manifest.json")) {
    const src = path.join(APP_DIR, name);
    if (fs.existsSync(src)) fs.copyFileSync(src, path.join(bk, name));
  }
  backups().slice(6).forEach((d) => fs.rmSync(path.join(UPD_DIR, d), { recursive: true, force: true }));
  return bk;
}
function install(fromDir) {
  for (const name of fs.readdirSync(fromDir)) {
    if (!UPD_FILES.concat("manifest.json").includes(name)) continue;
    const dest = path.join(APP_DIR, name);
    fs.copyFileSync(path.join(fromDir, name), dest + ".new");
    fs.renameSync(dest + ".new", dest);
  }
}
function restartSoon() {
  if (SUPERVISED) setTimeout(() => writing.then(() => process.exit(0)), 800);
}
async function applyUpdate() {
  const m = await getManifest();
  const stage = path.join(UPD_DIR, "staging");
  fs.rmSync(stage, { recursive: true, force: true });
  fs.mkdirSync(stage, { recursive: true });
  for (const name of Object.keys(m.files)) {
    const buf = await getRemote(name);
    if (sha256(buf) !== m.files[name]) throw fail("Le fichier " + name + " ne correspond pas à son empreinte. Réessaie dans 5 minutes.");
    fs.writeFileSync(path.join(stage, name), buf);
  }
  fs.writeFileSync(path.join(stage, "manifest.json"), JSON.stringify({ version: m.version, notes: String(m.notes || "").slice(0, 1000), files: m.files }, null, 2));
  await selftest(stage);
  const bk = snapshot();
  try {
    install(stage);
  } catch (e) {
    try { install(bk); } catch (e2) { /* rien de plus à faire */ }
    throw fail("Remplacement impossible, l'ancienne version a été remise : " + e.message, 500);
  }
  fs.rmSync(stage, { recursive: true, force: true });
  return { version: m.version, restarting: SUPERVISED };
}
function rollback() {
  const prev = backups()[0];
  if (!prev) throw fail("Aucune version précédente n'est disponible.", 404);
  const dir = path.join(UPD_DIR, prev);
  snapshot();
  try {
    install(dir);
  } catch (e) {
    throw fail("Retour en arrière impossible : " + e.message, 500);
  }
  return { version: localVersion(), restarting: SUPERVISED };
}
async function handleUpdate(req, res, p, ip) {
  if (req.method !== "POST") return json(res, 405, { error: "POST requis" });
  if (!UPDATE_ON) return json(res, 404, { error: "Les mises à jour ne sont pas activées sur ce serveur." });
  const wait = locked(ip);
  if (wait) return send(res, 429, "application/json; charset=utf-8", JSON.stringify({ error: "Trop d'essais. Réessaie plus tard." }), { "Retry-After": String(wait) });
  if (!safeEq(String(req.headers["x-update-key"] || ""), UPDATE_KEY)) {
    noteFail(ip);
    return json(res, 401, { error: "Clé de mise à jour incorrecte." });
  }
  if (updating) return json(res, 409, { error: "Une mise à jour est déjà en cours." });
  updating = true;
  try {
    if (p === "/api/update/check") {
      const m = await getManifest();
      const current = localVersion();
      return json(res, 200, { current, latest: m.version, notes: String(m.notes || "").slice(0, 1000), hasUpdate: m.version !== current });
    }
    if (p === "/api/update/apply") {
      const r = await applyUpdate();
      json(res, 200, r);
      return restartSoon();
    }
    if (p === "/api/update/rollback") {
      const r = rollback();
      json(res, 200, r);
      return restartSoon();
    }
    return json(res, 404, { error: "Introuvable" });
  } finally {
    updating = false;
  }
}

/* ---------- serveur ---------- */
const server = http.createServer(async (req, res) => {
  try {
    if (req.method === "GET" && /^\/healthz\/?$/.test(req.url.split("?")[0])) return json(res, 200, { ok: true });
    const ip = clientIp(req);
    const wait = locked(ip);
    if (wait) return send(res, 429, "text/plain; charset=utf-8", "Trop d'essais. Réessaie dans quelques minutes.", { "Retry-After": String(wait) });
    if (!authOk(req)) {
      if (req.headers.authorization) noteFail(ip);
      return send(res, 401, "text/plain; charset=utf-8", "Authentification requise", {
        "WWW-Authenticate": 'Basic realm="Inventaire", charset="UTF-8"',
      });
    }
    const url = new URL(req.url, "http://localhost");
    const p = url.pathname.replace(/\/{2,}/g, "/");
    const method = req.method;

    if (method === "GET" && (p === "/" || p === "/index.html")) return sendFile(res, "index.html", "text/html; charset=utf-8");
    if (method === "GET" && p === "/qrcode.js") return sendFile(res, "qrcode.js", "text/javascript; charset=utf-8");

    if (method === "GET" && p === "/api/data") {
      const since = Number(url.searchParams.get("rev"));
      if (since === store.rev) return json(res, 200, { rev: store.rev, unchanged: true });
      return json(res, 200, { rev: store.rev, cars: store.cars, parts: store.parts, races: store.races, setups: store.setups, moves: store.moves, maint: store.maint, config: store.config });
    }

    if (method === "GET" && p === "/api/version") return json(res, 200, { version: localVersion(), updates: UPDATE_ON });
    if (p.startsWith("/api/update/")) return await handleUpdate(req, res, p, ip);

    const m = /^\/api\/([a-z]+)(?:\/([A-Za-z0-9_-]+))?$/.exec(p);
    if (m && COLLECTIONS.includes(m[1])) {
      if ((method === "POST" || method === "PUT" || method === "PATCH") && !/^application\/json/i.test(String(req.headers["content-type"] || ""))) {
        return json(res, 415, { error: "JSON requis" });
      }
      const coll = m[1];
      const id = m[2];
      const bucket = store[coll];
      const count = Object.keys(bucket).length;

      if (method === "POST" && !id && coll !== "config") {
        const body = await readBody(req);
        if (!isObj(body)) return json(res, 400, { error: "objet attendu" });
        if (count >= MAX_DOCS) return json(res, 413, { error: "limite atteinte" });
        let nid;
        do nid = crypto.randomBytes(9).toString("base64url");
        while (bucket[nid]);
        bucket[nid] = clean(body);
        store.rev++;
        await persist();
        return json(res, 201, { id: nid });
      }
      if (id && !ID_RE.test(id)) return json(res, 400, { error: "identifiant invalide" });
      if (coll === "config" && id !== "app") return json(res, 400, { error: "config/app seulement" });

      if (id && method === "PUT") {
        const body = await readBody(req);
        if (!isObj(body)) return json(res, 400, { error: "objet attendu" });
        if (!bucket[id] && count >= MAX_DOCS) return json(res, 413, { error: "limite atteinte" });
        bucket[id] = clean(body);
        store.rev++;
        await persist();
        return noContent(res);
      }
      if (id && method === "PATCH") {
        const body = await readBody(req);
        if (!isObj(body)) return json(res, 400, { error: "objet attendu" });
        if (!bucket[id]) return json(res, 404, { error: "introuvable" });
        bucket[id] = Object.assign({}, bucket[id], clean(body));
        store.rev++;
        await persist();
        return noContent(res);
      }
      if (id && method === "DELETE") {
        if (bucket[id]) {
          delete bucket[id];
          store.rev++;
          await persist();
        }
        return noContent(res);
      }
    }
    return send(res, 404, "text/plain; charset=utf-8", "Introuvable");
  } catch (e) {
    const status = e.status || 500;
    if (status === 500) console.error(e);
    if (!res.headersSent) json(res, status, { error: e.message });
  }
});

server.listen(PORT, HOST, () => {
  if (SELFTEST) {
    const base = "http://127.0.0.1:" + server.address().port;
    (async () => {
      try {
        for (const u of ["/healthz", "/", "/api/data", "/api/version"]) {
          const r = await fetch(base + u);
          if (!r.ok) throw new Error(u + " : code " + r.status);
        }
        console.log("SELFTEST OK");
        process.exit(0);
      } catch (e) {
        console.error("SELFTEST ECHEC " + e.message);
        process.exit(1);
      }
    })();
    return;
  }
  console.log("Inventaire " + localVersion() + " : http://" + (HOST === "0.0.0.0" ? "localhost" : HOST) + ":" + PORT + "  (données : " + DATA_DIR + ")");
  if (!PASS) console.log("Accès sans mot de passe : toute personne qui connaît l'adresse peut voir et modifier l'inventaire.");
  console.log(UPDATE_ON ? "Mises à jour depuis le site : activées (" + UPDATE_BASE + ")" : "Mises à jour depuis le site : désactivées" + (UPDATE_KEY && UPDATE_KEY.length < 12 ? " (la clé doit avoir 12 caractères ou plus)" : ""));
});
process.on("SIGTERM", () => writing.then(() => process.exit(0)));
process.on("SIGINT", () => writing.then(() => process.exit(0)));
