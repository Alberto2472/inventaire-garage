"use strict";
/*
 * Serveur de l'inventaire. Aucune dépendance : Node.js 18 ou plus suffit.
 *
 * Variables d'environnement
 *   PORT          port d'écoute (3000 par défaut)
 *   HOST          adresse d'écoute (0.0.0.0 par défaut)
 *   DATA_DIR      dossier des données (./data par défaut)
 *   APP_USER      nom d'utilisateur (garage par défaut)
 *   APP_PASSWORD  mot de passe général (facultatif), demandé avant même la page de connexion des équipes.
 *
 * Équipes : chaque équipe a son nom et son mot de passe, et ses propres données (dossier teams/<équipe>/).
 * Les équipes sont créées par l'administrateur depuis la page de connexion, avec UPDATE_KEY.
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

/* ---------- équipes et données ---------- */
const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
const nul = (o) => Object.assign(Object.create(null), o || {});
const LEGACY_FILE = path.join(DATA_DIR, "data.json");
const TEAMS_FILE = path.join(DATA_DIR, "teams.json");
const TEAMS_DIR = path.join(DATA_DIR, "teams");
const GONE_DIR = path.join(DATA_DIR, "equipes-supprimees");
const SESS_FILE = path.join(DATA_DIR, "sessions.json");
const SESS_MS = 60 * 24 * 3600 * 1000;
const MAX_TEAMS = 100;
const RESERVED = new Set(["admin", "api", "null", "undefined", "teams"]);
fs.mkdirSync(TEAMS_DIR, { recursive: true });

const slugify = (s) =>
  String(s || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40).replace(/-+$/, "");
function saveJson(file, obj) {
  const tmp = file + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(obj));
  fs.renameSync(tmp, file);
}
const teamDir = (slug) => path.join(TEAMS_DIR, slug);

let teams = nul(); // slug -> { name, salt, hash, share, created }
const saveTeams = () => saveJson(TEAMS_FILE, { teams });
try {
  const j = JSON.parse(fs.readFileSync(TEAMS_FILE, "utf8"));
  for (const k of Object.keys(j.teams || {})) {
    const x = j.teams[k] || {};
    if (!/^[a-z0-9-]{1,40}$/.test(k)) continue;
    teams[k] = { name: String(x.name || k).slice(0, 60), salt: String(x.salt || ""), hash: String(x.hash || ""), share: !!x.share, created: String(x.created || "") };
    if (x.invite && /^[0-9a-f]{64}$/.test(String(x.invite.h)) && Number(x.invite.exp) > 0) teams[k].invite = { h: String(x.invite.h), exp: Number(x.invite.exp) };
  }
} catch (e) {
  if (e.code !== "ENOENT") {
    console.error("Impossible de lire " + TEAMS_FILE + " : " + e.message);
    process.exit(1);
  }
  /* Première fois : l'ancien inventaire à une seule équipe devient l'équipe « Loliche Racing ». L'ancien fichier reste intact. */
  if (fs.existsSync(LEGACY_FILE)) {
    fs.mkdirSync(path.join(teamDir("loliche-racing"), "backups"), { recursive: true });
    fs.copyFileSync(LEGACY_FILE, path.join(teamDir("loliche-racing"), "data.json"));
    teams["loliche-racing"] = { name: "Loliche Racing", salt: "", hash: "", share: false, created: new Date().toISOString() };
    console.log("Migration : les données existantes sont devenues l'équipe « Loliche Racing » (aucun mot de passe : à définir dans Administration).");
  }
  saveTeams();
}

/* mots de passe : scrypt avec sel propre à chaque équipe */
const hashPw = (pw, salt) => crypto.scryptSync(String(pw), salt, 32, { N: 16384, r: 8, p: 1 }).toString("hex");
function setPw(t, pw) {
  t.salt = crypto.randomBytes(16).toString("hex");
  t.hash = hashPw(pw, t.salt);
}
function pwOk(t, pw) {
  const salt = t && t.salt ? t.salt : "00000000000000000000000000000000";
  const h = Buffer.from(hashPw(pw, salt), "hex");
  if (!t || !t.hash) return false;
  const g = Buffer.from(t.hash, "hex");
  return g.length === h.length && crypto.timingSafeEqual(h, g);
}
/* code d'activation : l'administrateur le donne à l'équipe, qui choisit alors son propre mot de passe */
const INVITE_MS = 14 * 24 * 3600 * 1000;
const INVITE_CHARS = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const normCode = (s) => String(s || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
function newInvite(t) {
  let c = "";
  for (let i = 0; i < 8; i++) c += INVITE_CHARS[crypto.randomInt(INVITE_CHARS.length)];
  t.invite = { h: sha256(c), exp: Date.now() + INVITE_MS };
  return c.slice(0, 4) + "-" + c.slice(4);
}
const inviteOk = (t, code) => !!(t && !t.hash && t.invite && t.invite.exp > Date.now() && safeEq(sha256(normCode(code)), t.invite.h));
const pwValid = (pw) => typeof pw === "string" && pw.length >= 8 && pw.length <= 200;

/* sessions : on ne garde que l'empreinte du jeton, sur disque, pour survivre aux redémarrages */
let sessions = nul();
try {
  const j = JSON.parse(fs.readFileSync(SESS_FILE, "utf8"));
  for (const k of Object.keys(j)) if (/^[0-9a-f]{64}$/.test(k) && j[k] && j[k].exp > Date.now() && teams[j[k].team]) sessions[k] = { team: j[k].team, exp: Number(j[k].exp) };
} catch (e) { /* aucune session */ }
function saveSessions() {
  try {
    const ks = Object.keys(sessions);
    if (ks.length > 3000) ks.sort((a, b) => sessions[a].exp - sessions[b].exp).slice(0, ks.length - 3000).forEach((k) => delete sessions[k]);
    saveJson(SESS_FILE, sessions);
  } catch (e) { console.error("Sessions non enregistrées : " + e.message); }
}
function dropSessions(slug, keep) {
  for (const k of Object.keys(sessions)) if (sessions[k].team === slug && k !== keep) delete sessions[k];
  saveSessions();
}
function cookieTok(req) {
  const m = /(?:^|;\s*)lr_sess=([A-Za-z0-9_-]{20,80})/.exec(req.headers.cookie || "");
  return m ? m[1] : "";
}
function sessionOf(req) {
  const tok = cookieTok(req);
  if (!tok) return null;
  const k = sha256(tok), s = sessions[k];
  if (!s) return null;
  if (s.exp < Date.now() || !teams[s.team]) { delete sessions[k]; saveSessions(); return null; }
  if (s.exp - Date.now() < SESS_MS - 24 * 3600 * 1000) { s.exp = Date.now() + SESS_MS; saveSessions(); }
  return { team: s.team, key: k };
}
function startSession(slug) {
  const tok = crypto.randomBytes(32).toString("base64url");
  sessions[sha256(tok)] = { team: slug, exp: Date.now() + SESS_MS };
  saveSessions();
  return tok;
}
function cookieHeader(req, tok, maxAge) {
  const https = req.socket.encrypted || String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https";
  return "lr_sess=" + tok + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + maxAge + (https ? "; Secure" : "");
}

/* données de chaque équipe */
const stores = new Map();
const newStore = () => ({ rev: 0, cars: nul(), parts: nul(), races: nul(), setups: nul(), moves: nul(), maint: nul(), config: nul() });
function teamStore(slug) {
  let st = stores.get(slug);
  if (st) return st;
  const dir = teamDir(slug);
  fs.mkdirSync(path.join(dir, "backups"), { recursive: true });
  st = newStore();
  const file = path.join(dir, "data.json");
  try {
    const j = JSON.parse(fs.readFileSync(file, "utf8"));
    st = { rev: Number(j.rev) || 0, cars: nul(j.cars), parts: nul(j.parts), races: nul(j.races), setups: nul(j.setups), moves: nul(j.moves), maint: nul(j.maint), config: nul(j.config) };
  } catch (e) {
    if (e.code !== "ENOENT") {
      console.error("Impossible de lire " + file + " : " + e.message);
      process.exit(1);
    }
  }
  Object.defineProperties(st, { file: { value: file }, dir: { value: dir }, writing: { value: Promise.resolve(), writable: true } });
  stores.set(slug, st);
  return st;
}
Object.keys(teams).forEach(teamStore);

function persist(st) {
  st.writing = st.writing
    .then(() => saveJson(st.file, st))
    .catch((e) => console.error("Écriture impossible : " + e.message));
  return st.writing;
}
const allWriting = () => Promise.all([...stores.values()].map((s) => s.writing));

function backup() {
  for (const [slug, st] of stores) {
    try {
      if (!fs.existsSync(st.file)) continue;
      const bdir = path.join(st.dir, "backups");
      const day = new Date().toISOString().slice(0, 10);
      fs.copyFileSync(st.file, path.join(bdir, "data-" + day + ".json"));
      const old = fs.readdirSync(bdir).filter((f) => /^data-\d{4}-\d{2}-\d{2}\.json$/.test(f)).sort();
      old.slice(0, Math.max(0, old.length - 14)).forEach((f) => fs.unlinkSync(path.join(bdir, f)));
    } catch (e) {
      console.error("Copie de sauvegarde impossible (" + slug + ") : " + e.message);
    }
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
/* l'équipe propriétaire du site = la première créée : elle seule voit les réglages de mise à jour */
const ownerSlug = () => Object.keys(teams).sort((a, b) => String(teams[a].created).localeCompare(String(teams[b].created)) || (a < b ? -1 : 1))[0];
const teamInfo = (slug) => ({ slug, name: teams[slug].name, share: !!teams[slug].share, owner: slug === ownerSlug() });

/* ---------- données partagées pour la pression des pneus (anonymes) ---------- */
/* On ne garde que : température de l'air, température de la piste, pressions à froid et à chaud.
   Jamais le nom de l'équipe, de la voiture, du circuit, ni la date. */
const nz = (v) => {
  if (v == null || v === "") return null;
  const n = parseFloat(String(v).replace(",", "."));
  return isFinite(n) ? n : null;
};
function pairOk(c, h, air) {
  if (c == null || h == null || !(air >= -30 && air <= 55) || !(c >= 5 && c <= 70) || !(h >= 5 && h <= 90) || !(h > c)) return false;
  const d = ((h + 14.7) / (c + 14.7) - 1) * (air + 273.15);
  return d >= 5 && d <= 120;
}
let poolCache = { sig: "", items: [] };
function poolItems() {
  const shared = Object.keys(teams).filter((s) => teams[s].share).sort();
  const sig = shared.map((s) => s + ":" + teamStore(s).rev).join(";");
  if (sig === poolCache.sig) return poolCache.items;
  const items = [];
  for (const slug of shared) {
    const rs = Object.values(teamStore(slug).races).filter(isObj).sort((a, b) => String(b.date || "").localeCompare(String(a.date || ""))).slice(0, 300);
    for (const r of rs) {
      const air = nz(r.airT);
      if (air == null || !(air >= -30 && air <= 55)) continue;
      const c = {};
      let n = 0;
      for (const k of ["fl", "fr", "rl", "rr"]) {
        const cv = nz(r.cold && r.cold[k]), hv = nz(r.hotp && r.hotp[k]);
        if (pairOk(cv, hv, air)) { c[k] = [cv, hv]; n++; }
      }
      if (!n) continue;
      const tt = nz(r.trackT);
      items.push({ team: slug, a: air, t: tt != null && tt >= -20 && tt <= 90 ? tt : null, c });
    }
  }
  poolCache = { sig, items };
  return items;
}
function poolFor(slug) {
  if (!teams[slug].share) return { enabled: false };
  const mine = poolItems().filter((x) => x.team !== slug);
  const others = new Set(mine.map((x) => x.team));
  return { enabled: true, teams: others.size, sessions: mine.slice(0, 3000).map((x) => ({ a: x.a, t: x.t, c: x.c })) };
}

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
  if (SUPERVISED) setTimeout(() => allWriting().then(() => process.exit(0)), 800);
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
function keyOk(req, res, ip) {
  const wait = locked(ip);
  if (wait) { send(res, 429, "application/json; charset=utf-8", JSON.stringify({ error: "Trop d'essais. Réessaie plus tard." }), { "Retry-After": String(wait) }); return false; }
  if (!safeEq(String(req.headers["x-update-key"] || ""), UPDATE_KEY)) {
    noteFail(ip);
    json(res, 401, { error: "Clé secrète incorrecte." });
    return false;
  }
  return true;
}
const ADMIN_ON = UPDATE_KEY.length >= 12;
const teamRow = (slug) => {
  const st = teamStore(slug), t = teams[slug];
  const n = (o) => Object.keys(o).length;
  return { slug, name: t.name, share: !!t.share, hasPassword: !!t.hash, invite: !t.hash && t.invite && t.invite.exp > Date.now() ? t.invite.exp : 0, created: t.created, parts: n(st.parts), cars: n(st.cars), races: n(st.races), moves: n(st.moves) };
};
const teamList = () => Object.keys(teams).sort((a, b) => teams[a].name.localeCompare(teams[b].name, "fr")).map(teamRow);
async function handleAdmin(req, res, p, ip) {
  if (req.method !== "POST") return json(res, 405, { error: "POST requis" });
  if (!ADMIN_ON) return json(res, 404, { error: "L'administration est désactivée : le serveur n'a pas de clé secrète (UPDATE_KEY, 12 caractères ou plus)." });
  if (!keyOk(req, res, ip)) return;
  const body = await readBody(req);
  if (!isObj(body)) return json(res, 400, { error: "objet attendu" });
  if (p === "/api/admin/teams") return json(res, 200, { teams: teamList() });
  if (p === "/api/admin/create") {
    const name = String(body.name || "").replace(/\s+/g, " ").trim();
    const slug = slugify(name);
    if (name.length < 2 || name.length > 40 || !slug) return json(res, 400, { error: "Le nom de l'équipe doit avoir de 2 à 40 caractères (lettres ou chiffres)." });
    if (RESERVED.has(slug) || teams[slug]) return json(res, 409, { error: "Une équipe porte déjà ce nom (ou un nom très proche)." });
    const given = body.password != null && body.password !== "";
    if (given && !pwValid(body.password)) return json(res, 400, { error: "Le mot de passe doit avoir au moins 8 caractères." });
    if (Object.keys(teams).length >= MAX_TEAMS) return json(res, 413, { error: "Limite d'équipes atteinte." });
    teams[slug] = { name, salt: "", hash: "", share: false, created: new Date().toISOString() };
    let code = "";
    if (given) setPw(teams[slug], body.password);
    else code = newInvite(teams[slug]);
    teamStore(slug);
    saveTeams();
    return json(res, 200, { teams: teamList(), invite: code ? { slug, name, code, until: teams[slug].invite.exp } : null });
  }
  const slug = String(body.slug || "");
  if (!teams[slug]) return json(res, 404, { error: "Équipe introuvable." });
  if (p === "/api/admin/password") {
    if (!pwValid(body.password)) return json(res, 400, { error: "Le mot de passe doit avoir au moins 8 caractères." });
    setPw(teams[slug], body.password);
    delete teams[slug].invite;
    saveTeams();
    dropSessions(slug);
    return json(res, 200, { teams: teamList() });
  }
  if (p === "/api/admin/invite") {
    const t = teams[slug];
    if (t.hash && body.reset !== true) return json(res, 400, { error: "Cette équipe a déjà un mot de passe. Confirme la réinitialisation." });
    t.hash = "";
    t.salt = "";
    const code = newInvite(t);
    saveTeams();
    dropSessions(slug);
    return json(res, 200, { teams: teamList(), invite: { slug, name: t.name, code, until: t.invite.exp } });
  }
  if (p === "/api/admin/delete") {
    if (String(body.confirm || "") !== slug) return json(res, 400, { error: "Confirmation manquante." });
    const st = teamStore(slug);
    await st.writing;
    fs.mkdirSync(GONE_DIR, { recursive: true });
    fs.renameSync(st.dir, path.join(GONE_DIR, slug + "-" + stamp()));
    stores.delete(slug);
    delete teams[slug];
    saveTeams();
    dropSessions(slug);
    poolCache = { sig: "", items: [] };
    return json(res, 200, { teams: teamList() });
  }
  return json(res, 404, { error: "Introuvable" });
}
async function handleUpdate(req, res, p, ip) {
  if (req.method !== "POST") return json(res, 405, { error: "POST requis" });
  if (!UPDATE_ON) return json(res, 404, { error: "Les mises à jour ne sont pas activées sur ce serveur." });
  if (!keyOk(req, res, ip)) return;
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
    if (method === "GET" && p === "/api/version") return json(res, 200, { version: localVersion(), updates: UPDATE_ON });
    if (p.startsWith("/api/update/")) return await handleUpdate(req, res, p, ip);
    if (p.startsWith("/api/admin/")) return await handleAdmin(req, res, p, ip);
    if (/^\/api\//.test(p) && (method === "POST" || method === "PUT" || method === "PATCH") && !/^application\/json/i.test(String(req.headers["content-type"] || ""))) {
      return json(res, 415, { error: "JSON requis" });
    }

    /* connexion */
    if (method === "POST" && p === "/api/login") {
      const body = await readBody(req);
      if (!isObj(body)) return json(res, 400, { error: "objet attendu" });
      const slug = slugify(body.team), t = teams[slug];
      const ok = !!t && pwOk(t, body.password);
      if (!ok) {
        noteFail(ip);
        if (t && !t.hash) return json(res, 403, { error: "Cette équipe n'est pas encore activée. Entre le code d'activation donné par l'administrateur.", activate: true });
        return json(res, 401, { error: "Équipe ou mot de passe incorrect." });
      }
      const tok = startSession(slug);
      return send(res, 200, "application/json; charset=utf-8", JSON.stringify({ team: teamInfo(slug) }), { "Set-Cookie": cookieHeader(req, tok, SESS_MS / 1000) });
    }
    if (method === "POST" && p === "/api/activate") {
      const body = await readBody(req);
      if (!isObj(body)) return json(res, 400, { error: "objet attendu" });
      const slug = slugify(body.team), t = teams[slug];
      if (!pwValid(body.password)) return json(res, 400, { error: "Le mot de passe doit avoir au moins 8 caractères." });
      if (!inviteOk(t, body.code)) {
        noteFail(ip);
        return json(res, 401, { error: "Code d'activation incorrect ou expiré. Demande-en un nouveau à l'administrateur." });
      }
      setPw(t, body.password);
      delete t.invite;
      saveTeams();
      const tok = startSession(slug);
      return send(res, 200, "application/json; charset=utf-8", JSON.stringify({ team: teamInfo(slug) }), { "Set-Cookie": cookieHeader(req, tok, SESS_MS / 1000) });
    }
    if (method === "POST" && p === "/api/logout") {
      const s = sessionOf(req);
      if (s) { delete sessions[s.key]; saveSessions(); }
      return send(res, 200, "application/json; charset=utf-8", "{}", { "Set-Cookie": cookieHeader(req, "x".repeat(32), 0) });
    }

    const sess = sessionOf(req);
    if (!sess) {
      if (/^\/api\//.test(p)) return json(res, 401, { error: "Connexion requise", login: true });
      return send(res, 404, "text/plain; charset=utf-8", "Introuvable");
    }
    const slug = sess.team;
    const store = teamStore(slug);

    if (method === "GET" && p === "/api/me") return json(res, 200, { team: teamInfo(slug) });
    if (method === "PATCH" && p === "/api/team") {
      const body = await readBody(req);
      if (!isObj(body) || typeof body.share !== "boolean") return json(res, 400, { error: "share (vrai ou faux) attendu" });
      teams[slug].share = body.share;
      saveTeams();
      return json(res, 200, { team: teamInfo(slug) });
    }
    if (method === "POST" && p === "/api/team/password") {
      const wait = locked(ip);
      if (wait) return json(res, 429, { error: "Trop d'essais. Réessaie plus tard." });
      const body = await readBody(req);
      if (!isObj(body)) return json(res, 400, { error: "objet attendu" });
      if (!pwOk(teams[slug], body.old)) { noteFail(ip); return json(res, 401, { error: "Le mot de passe actuel est incorrect." }); }
      if (!pwValid(body.new)) return json(res, 400, { error: "Le nouveau mot de passe doit avoir au moins 8 caractères." });
      setPw(teams[slug], body.new);
      saveTeams();
      dropSessions(slug, sess.key);
      return json(res, 200, {});
    }
    if (method === "GET" && p === "/api/pool") return json(res, 200, poolFor(slug));

    if (method === "GET" && p === "/api/data") {
      const since = url.searchParams.has("rev") ? Number(url.searchParams.get("rev")) : -1;
      if (since === store.rev) return json(res, 200, { rev: store.rev, unchanged: true });
      return json(res, 200, { rev: store.rev, cars: store.cars, parts: store.parts, races: store.races, setups: store.setups, moves: store.moves, maint: store.maint, config: store.config });
    }

    const m = /^\/api\/([a-z]+)(?:\/([A-Za-z0-9_-]+))?$/.exec(p);
    if (m && COLLECTIONS.includes(m[1])) {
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
        await persist(store);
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
        await persist(store);
        return noContent(res);
      }
      if (id && method === "PATCH") {
        const body = await readBody(req);
        if (!isObj(body)) return json(res, 400, { error: "objet attendu" });
        if (!bucket[id]) return json(res, 404, { error: "introuvable" });
        bucket[id] = Object.assign({}, bucket[id], clean(body));
        store.rev++;
        await persist(store);
        return noContent(res);
      }
      if (id && method === "DELETE") {
        if (bucket[id]) {
          delete bucket[id];
          store.rev++;
          await persist(store);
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
        for (const u of ["/healthz", "/", "/api/version"]) {
          const r = await fetch(base + u);
          if (!r.ok) throw new Error(u + " : code " + r.status);
        }
        if ((await fetch(base + "/api/data")).status !== 401) throw new Error("/api/data doit exiger une connexion");
        const slug = "test-selftest";
        teams[slug] = { name: "Test selftest", salt: "", hash: "", share: false, created: new Date().toISOString() };
        setPw(teams[slug], "motdepasse-test");
        teamStore(slug);
        const lg = await fetch(base + "/api/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ team: "Test selftest", password: "motdepasse-test" }) });
        if (!lg.ok) throw new Error("/api/login : code " + lg.status);
        const ck = String(lg.headers.get("set-cookie") || "").split(";")[0];
        for (const u of ["/api/me", "/api/data", "/api/pool"]) {
          const r = await fetch(base + u, { headers: { Cookie: ck } });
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
  console.log("Équipes : " + Object.keys(teams).length + ". Chaque équipe se connecte avec son nom et son mot de passe." + (ADMIN_ON ? "" : " Administration désactivée : aucune clé secrète (UPDATE_KEY)."));
  console.log(UPDATE_ON ? "Mises à jour depuis le site : activées (" + UPDATE_BASE + ")" : "Mises à jour depuis le site : désactivées" + (UPDATE_KEY && UPDATE_KEY.length < 12 ? " (la clé doit avoir 12 caractères ou plus)" : ""));
});
process.on("SIGTERM", () => allWriting().then(() => process.exit(0)));
process.on("SIGINT", () => allWriting().then(() => process.exit(0)));
