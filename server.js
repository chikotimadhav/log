// Fingerprint login server. Uses only Node.js built-in modules.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 3000);
const ORIGIN = process.env.ORIGIN || `http://localhost:${PORT}`;
const RP_ID = new URL(ORIGIN).hostname; // the website the fingerprint key belongs to
const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'data', 'users.json');
const CHALLENGE_MS = 2 * 60 * 1000;
const SESSION_MS = 60 * 60 * 1000;
const MISMATCH = "Fingerprint doesn't match";

const pending = new Map();  // one-time fingerprint requests
const sessions = new Map(); // logged-in users

/* ---------- storage ---------- */
function loadUsers() {
  try { return JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); }
  catch (e) { if (e.code === 'ENOENT') return []; throw e; }
}
function saveUsers(users) {
  fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });
  fs.writeFileSync(DB_FILE + '.tmp', JSON.stringify(users, null, 2));
  fs.renameSync(DB_FILE + '.tmp', DB_FILE);
}

/* ---------- helpers ---------- */
const b64 = (buf) => Buffer.from(buf).toString('base64url');
const unb64 = (s) => Buffer.from(String(s || ''), 'base64url');
const sha256 = (data) => crypto.createHash('sha256').update(data).digest();

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

function hashPassword(password, salt = crypto.randomBytes(16)) {
  return `${b64(salt)}.${b64(crypto.scryptSync(password, salt, 64))}`;
}
function checkPassword(password, stored) {
  const [salt, hash] = stored.split('.');
  return crypto.timingSafeEqual(crypto.scryptSync(password, unb64(salt), 64), unb64(hash));
}

function newPending(data) {
  for (const [k, v] of pending) if (v.expires < Date.now()) pending.delete(k);
  const id = b64(crypto.randomBytes(16));
  const challenge = b64(crypto.randomBytes(32));
  pending.set(id, { ...data, challenge, expires: Date.now() + CHALLENGE_MS });
  return { id, challenge };
}
function takePending(id, type) {
  const p = pending.get(id);
  pending.delete(id); // each challenge works only once
  if (!p || p.type !== type || p.expires < Date.now()) {
    throw new HttpError(400, 'Request expired. Please try again.');
  }
  return p;
}

// Checks the data the browser returns after a fingerprint scan.
function checkBrowserData(clientData, authData, type, challenge) {
  const c = JSON.parse(clientData.toString('utf8'));
  const ok = c.type === type && c.challenge === challenge && c.origin === ORIGIN &&
    authData.length >= 37 &&
    authData.subarray(0, 32).equals(sha256(RP_ID)) &&
    (authData[32] & 0x01) && // user was present
    (authData[32] & 0x04);   // user was verified (fingerprint / device lock)
  if (!ok) throw new HttpError(401, MISMATCH);
}

/* ---------- API ---------- */
function registerOptions({ name, email, password }) {
  name = String(name || '').trim();
  email = String(email || '').trim().toLowerCase();
  password = String(password || '');
  if (!name) throw new HttpError(400, 'Enter your name.');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new HttpError(400, 'Enter a valid email ID.');
  if (password.length < 8) throw new HttpError(400, 'Password must be at least 8 characters.');
  if (loadUsers().some((u) => u.email === email)) throw new HttpError(409, 'An account with this email already exists.');

  const userId = b64(crypto.randomBytes(16));
  const { id, challenge } = newPending({ type: 'register', userId, name, email, passwordHash: hashPassword(password) });
  return { requestId: id, challenge, rpId: RP_ID, user: { id: userId, name: email, displayName: name } };
}

// The account is created only here, after the fingerprint step succeeds.
function registerVerify({ requestId, credentialId, clientDataJSON, authenticatorData, publicKey, algorithm }) {
  const p = takePending(requestId, 'register');
  const authData = unb64(authenticatorData);
  checkBrowserData(unb64(clientDataJSON), authData, 'webauthn.create', p.challenge);

  // Credential ID sits inside authenticatorData: 37 header bytes + 16 AAGUID + 2 length.
  if (authData.length < 55 || !(authData[32] & 0x40)) throw new HttpError(400, 'Fingerprint was not saved.');
  const idInData = authData.subarray(55, 55 + authData.readUInt16BE(53));
  if (b64(idInData) !== credentialId) throw new HttpError(400, 'Fingerprint was not saved.');

  if (![-7, -257].includes(algorithm)) throw new HttpError(400, 'Unsupported key type.');
  crypto.createPublicKey({ key: unb64(publicKey), format: 'der', type: 'spki' }); // throws if invalid

  const users = loadUsers();
  if (users.some((u) => u.email === p.email)) throw new HttpError(409, 'An account with this email already exists.');
  users.push({
    id: p.userId, name: p.name, email: p.email, passwordHash: p.passwordHash,
    credential: { id: credentialId, publicKey, counter: authData.readUInt32BE(33) },
    createdAt: new Date().toISOString(),
  });
  saveUsers(users);
  return { message: 'Account created. You can now log in.' };
}

// Step 1 of login: name, email and password.
function loginOptions({ name, email, password }) {
  const user = loadUsers().find((u) => u.email === String(email || '').trim().toLowerCase());
  const nameOk = user && user.name.toLowerCase() === String(name || '').trim().toLowerCase();
  if (!nameOk || !checkPassword(String(password || ''), user.passwordHash)) {
    throw new HttpError(401, 'Name, email ID or password is incorrect.');
  }
  const { id, challenge } = newPending({ type: 'login', userId: user.id });
  return { requestId: id, challenge, rpId: RP_ID, credentialId: user.credential.id };
}

// Step 2 of login: the fingerprint.
function loginVerify({ requestId, credentialId, clientDataJSON, authenticatorData, signature }) {
  const p = takePending(requestId, 'login');
  const users = loadUsers();
  const user = users.find((u) => u.id === p.userId);
  if (!user || user.credential.id !== credentialId) throw new HttpError(401, MISMATCH);

  const clientData = unb64(clientDataJSON);
  const authData = unb64(authenticatorData);
  checkBrowserData(clientData, authData, 'webauthn.get', p.challenge);

  // Only the key created at sign-up can produce a signature that passes this.
  const key = crypto.createPublicKey({ key: unb64(user.credential.publicKey), format: 'der', type: 'spki' });
  const signed = Buffer.concat([authData, sha256(clientData)]);
  if (!crypto.verify('sha256', signed, key, unb64(signature))) throw new HttpError(401, MISMATCH);

  const counter = authData.readUInt32BE(33);
  if ((counter || user.credential.counter) && counter <= user.credential.counter) throw new HttpError(401, MISMATCH);
  user.credential.counter = counter;
  saveUsers(users);

  const token = b64(crypto.randomBytes(32));
  sessions.set(token, { userId: user.id, expires: Date.now() + SESSION_MS });
  return { message: 'Access granted.', token };
}

/* ---------- HTTP ---------- */
const STATIC = {
  '/': ['index.html', 'text/html'],
  '/app.js': ['app.js', 'text/javascript'],
  '/style.css': ['style.css', 'text/css'],
};
const POST = {
  '/api/register/options': registerOptions,
  '/api/register/verify': registerVerify,
  '/api/login/options': loginOptions,
  '/api/login/verify': loginVerify,
};

const getToken = (req) => (/(?:^|;\s*)sid=([\w-]+)/.exec(req.headers.cookie || '') || [])[1];
const cookie = (value, maxAge) =>
  `sid=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${ORIGIN.startsWith('https') ? '; Secure' : ''}`;

function send(res, status, body, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(body));
}

async function readJson(req) {
  if (!String(req.headers['content-type']).startsWith('application/json')) throw new HttpError(415, 'JSON required.');
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 20000) throw new HttpError(413, 'Request too large.');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

const server = http.createServer(async (req, res) => {
  try {
    const url = req.url.split('?')[0];
    if (req.method === 'GET' && Object.hasOwn(STATIC, url)) {
      const [file, type] = STATIC[url];
      res.writeHead(200, { 'Content-Type': `${type}; charset=utf-8`, 'X-Frame-Options': 'DENY' });
      return res.end(fs.readFileSync(path.join(__dirname, 'public', file)));
    }
    if (req.method === 'GET' && url === '/api/me') {
      const s = sessions.get(getToken(req));
      const user = s && s.expires > Date.now() && loadUsers().find((u) => u.id === s.userId);
      if (!user) throw new HttpError(401, 'Not logged in.');
      return send(res, 200, { name: user.name, email: user.email });
    }
    if (req.method === 'POST' && url === '/api/logout') {
      sessions.delete(getToken(req));
      return send(res, 200, { message: 'Logged out.' }, { 'Set-Cookie': cookie('', 0) });
    }
    if (req.method === 'POST' && Object.hasOwn(POST, url)) {
      const { token, ...body } = POST[url](await readJson(req));
      return send(res, 200, body, token ? { 'Set-Cookie': cookie(token, SESSION_MS / 1000) } : {});
    }
    throw new HttpError(404, 'Not found.');
  } catch (e) {
    if (!e.status) console.error(e);
    send(res, e.status || 400, { error: e.status ? e.message : 'Bad request.' });
  }
});

server.listen(PORT, () => console.log(`Open ${ORIGIN} in your browser`));
