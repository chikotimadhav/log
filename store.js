// Storage. If MONGODB_URI is set: MongoDB. Otherwise (your computer): a local JSON file.
const fs = require('fs');
const path = require('path');

const URI = process.env.MONGODB_URI;
const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'data', 'db.json');

/* ---------- MongoDB ---------- */
let connecting;
function collection() {
  if (!connecting) {
    connecting = (async () => {
      const { MongoClient } = require('mongodb');
      const client = new MongoClient(URI, { serverSelectionTimeoutMS: 8000 });
      await client.connect();
      const col = client.db('fingerprint_login').collection('store');
      // MongoDB deletes expired login requests and sessions by itself.
      await col.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
      return col;
    })().catch((e) => { connecting = undefined; throw e; });
  }
  return connecting;
}
const unexpired = (doc) => (doc && (!doc.expiresAt || doc.expiresAt > new Date()) ? doc.value : null);

const mongo = {
  async get(key) { return unexpired(await (await collection()).findOne({ _id: key })); },
  async set(key, value, { seconds, onlyIfNew } = {}) {
    const col = await collection();
    const doc = { _id: key, value };
    if (seconds) doc.expiresAt = new Date(Date.now() + seconds * 1000);
    if (!onlyIfNew) {
      await col.replaceOne({ _id: key }, doc, { upsert: true });
      return true;
    }
    try { await col.insertOne(doc); return true; }
    catch (e) { if (e.code === 11000) return false; throw e; } // already exists
  },
  async take(key) { return unexpired(await (await collection()).findOneAndDelete({ _id: key })); },
};

/* ---------- local file ---------- */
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
  async take(key) {
    const db = read();
    const value = live(db, key);
    delete db[key];
    write(db);
    return value;
  },
};

if (process.env.VERCEL && !URI) {
  console.error('MONGODB_URI is not set. Add it in Vercel and redeploy.');
}

module.exports = URI ? mongo : local;
