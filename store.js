// Storage. On Vercel: Upstash Redis (over HTTPS). On your computer: a local JSON file.
const fs = require('fs');
const path = require('path');

const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'data', 'db.json');

async function redis(...command) {
  const res = await fetch(URL_, {
    method: 'POST',
    headers: { Authorization: `Bearer ${TOKEN}` },
    body: JSON.stringify(command),
  });
  const data = await res.json();
  if (!res.ok || data.error) throw new Error(`Redis: ${data.error || res.status}`);
  return data.result;
}

function read() {
  try { return JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); }
  catch (e) { if (e.code === 'ENOENT') return {}; throw e; }
}
function write(db) {
  fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}
function live(db, key) {
  const item = db[key];
  return item && (!item.expires || item.expires > Date.now()) ? item.value : null;
}

const local = {
  async get(key) { return live(read(), key); },
  async set(key, value, { seconds, onlyIfNew } = {}) {
    const db = read();
    if (onlyIfNew && live(db, key) !== null) return false;
    db[key] = { value, expires: seconds ? Date.now() + seconds * 1000 : 0 };
    write(db);
    return true;
  },
  async take(key) { // read once, then delete
    const db = read();
    const value = live(db, key);
    delete db[key];
    write(db);
    return value;
  },
};

const remote = {
  async get(key) { return JSON.parse(await redis('GET', key)); },
  async set(key, value, { seconds, onlyIfNew } = {}) {
    const command = ['SET', key, JSON.stringify(value)];
    if (seconds) command.push('EX', seconds);
    if (onlyIfNew) command.push('NX');
    return (await redis(...command)) === 'OK';
  },
  async take(key) { return JSON.parse(await redis('GETDEL', key)); },
};

if (process.env.VERCEL && !(URL_ && TOKEN)) {
  console.error('No database: connect Upstash Redis to this Vercel project, then redeploy.');
}

module.exports = URL_ && TOKEN ? remote : local;
