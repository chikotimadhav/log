// Face recognition login server. Uses only Node.js built-in modules.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const store = require('./store');

const PORT = Number(process.env.PORT || 3000);
const VERCEL_HOST = process.env.VERCEL_PROJECT_PRODUCTION_URL; // set by Vercel
const ORIGIN = (process.env.ORIGIN ||
  (VERCEL_HOST ? `https://${VERCEL_HOST}` : `http://localhost:${PORT}`)).replace(/\/$/, '');
const PENDING_MS = 2 * 60 * 1000;
const SESSION_MS = 60 * 60 * 1000;
const MATCH_LIMIT = 0.5; // lower is stricter
const MAX_FAILS = 5;
const LOCK_SECONDS = 15 * 60;
const MISMATCH = "Face doesn't match";

/* ---------- helpers ---------- */
const b64 = (buf) => Buffer.from(buf).toString('base64url');
const unb64 = (s) => Buffer.from(String(s || ''), 'base64url');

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

async function newPending(data) {
  const id = b64(crypto.randomBytes(16));
  await store.set(`pending:${id}`, data, { seconds: PENDING_MS / 1000 }); // one-time request
  return id;
}
async function takePending(id, type) {
  const p = await store.take(`pending:${id}`);
  if (!p || p.type !== type) throw new HttpError(400, 'Request expired. Please try again.');
  return p;
}

/* ---------- face matching ---------- */
// A face is stored as 128 numbers. The smaller the distance, the more alike two faces are.
function readDescriptor(d) {
  if (!Array.isArray(d) || d.length !== 128 || !d.every((n) => Number.isFinite(n) && Math.abs(n) <= 2) ||
      !d.some((n) => n !== 0)) {
    throw new HttpError(400, 'Face was not captured. Please try again.');
  }
  return d;
}
const distance = (a, b) => Math.sqrt(a.reduce((sum, n, i) => sum + (n - b[i]) ** 2, 0));

// Blocks an account for 15 minutes after too many wrong passwords or faces.
async function checkLock(email) {
  if ((await store.get(`fail:${email}`)) >= MAX_FAILS) {
    throw new HttpError(429, 'Too many failed attempts. Try again in 15 minutes.');
  }
}
async function addFail(email) {
  await store.set(`fail:${email}`, ((await store.get(`fail:${email}`)) || 0) + 1, { seconds: LOCK_SECONDS });
}
const cleanEmail = (email) => String(email || '').trim().toLowerCase();

/* ---------- API ---------- */
async function registerOptions({ name, email, password }) {
  name = String(name || '').trim();
  email = cleanEmail(email);
  password = String(password || '');
  if (!name) throw new HttpError(400, 'Enter your name.');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new HttpError(400, 'Enter a valid email ID.');
  if (password.length < 8) throw new HttpError(400, 'Password must be at least 8 characters.');
  if (await store.get(`faceuser:${email}`)) throw new HttpError(409, 'An account with this email already exists.');
  const requestId = await newPending({ type: 'register', name, email, passwordHash: hashPassword(password) });
  return { requestId };
}

// The account is created only here, after the face is captured.
async function registerVerify({ requestId, descriptor }) {
  const p = await takePending(requestId, 'register');
  const user = {
    name: p.name, email: p.email, passwordHash: p.passwordHash,
    face: readDescriptor(descriptor), createdAt: new Date().toISOString(),
  };
  if (!(await store.set(`faceuser:${p.email}`, user, { onlyIfNew: true }))) {
    throw new HttpError(409, 'An account with this email already exists.');
  }
  return { message: 'Account created. You can now log in.' };
}

// Step 1 of login: name, email and password.
async function loginOptions({ name, email, password }) {
  email = cleanEmail(email);
  await checkLock(email);
  const user = await store.get(`faceuser:${email}`);
  const nameOk = user && user.name.toLowerCase() === String(name || '').trim().toLowerCase();
  if (!nameOk || !checkPassword(String(password || ''), user.passwordHash)) {
    await addFail(email);
    throw new HttpError(401, 'Name, email ID or password is incorrect.');
  }
  return { requestId: await newPending({ type: 'login', email }) };
}

// Step 2 of login: the face.
async function loginVerify({ requestId, descriptor }) {
  const p = await takePending(requestId, 'login');
  await checkLock(p.email);
  const user = await store.get(`faceuser:${p.email}`);
  if (!user || distance(user.face, readDescriptor(descriptor)) > MATCH_LIMIT) {
    await addFail(p.email);
    throw new HttpError(401, MISMATCH);
  }
  await store.take(`fail:${p.email}`);

  const token = b64(crypto.randomBytes(32));
  await store.set(`session:${token}`, user.email, { seconds: SESSION_MS / 1000 });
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
      const token = getToken(req);
      const email = token && await store.get(`session:${token}`);
      const user = email && await store.get(`faceuser:${email}`);
      if (!user) throw new HttpError(401, 'Not logged in.');
      return send(res, 200, { name: user.name, email: user.email });
    }
    if (req.method === 'POST' && url === '/api/logout') {
      await store.take(`session:${getToken(req)}`);
      return send(res, 200, { message: 'Logged out.' }, { 'Set-Cookie': cookie('', 0) });
    }
    if (req.method === 'POST' && Object.hasOwn(POST, url)) {
      const { token, ...body } = await POST[url](await readJson(req));
      return send(res, 200, body, token ? { 'Set-Cookie': cookie(token, SESSION_MS / 1000) } : {});
    }
    throw new HttpError(404, 'Not found.');
  } catch (e) {
    if (e.status) return send(res, e.status, { error: e.message });
    console.error(e);
    send(res, 500, { error: 'Server or database error. Check the server logs.' });
  }
});

server.listen(PORT, () => console.log(`Open ${ORIGIN} in your browser`));
