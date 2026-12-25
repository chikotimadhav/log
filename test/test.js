// Tests the server with made-up face data (no camera needed).
const { spawn } = require('child_process');
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const PORT = 3456;
const BASE = `http://localhost:${PORT}`;
const DB_FILE = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'face-')), 'db.json');

async function post(url, body, cookie = '') {
  const res = await fetch(BASE + url, { method: 'POST', headers: { 'Content-Type': 'application/json', cookie }, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json(), cookie: (res.headers.get('set-cookie') || '').split(';')[0] };
}
const face = (value) => Array(128).fill(value);
const me = async (cookie) => (await fetch(BASE + '/api/me', { headers: { cookie } })).status;

async function main() {
  const server = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], { env: { ...process.env, PORT, DB_FILE } });
  try {
    await new Promise((ok, fail) => { server.stdout.once('data', ok); server.once('exit', fail); });
    const user = { name: 'Asha', email: 'asha@example.com', password: 'secret123' };
    const login = async (descriptor) => {
      const { requestId } = (await post('/api/login/options', user)).body;
      return { requestId, result: await post('/api/login/verify', { requestId, descriptor }) };
    };

    const reg = (await post('/api/register/options', user)).body;
    assert.strictEqual((await post('/api/register/verify', { requestId: reg.requestId, descriptor: face(0.1) })).status, 200);
    console.log('PASS  account created with face data');

    const other = await login(face(0.2));
    assert.strictEqual(other.result.body.error, "Face doesn't match");
    console.log("PASS  different face: Face doesn't match");

    const good = await login(face(0.11));
    assert.strictEqual(good.result.status, 200);
    assert.strictEqual(await me(good.result.cookie), 200);
    console.log('PASS  matching face: access granted');

    assert.strictEqual((await post('/api/login/verify', { requestId: good.requestId, descriptor: face(0.1) })).status, 400);
    console.log('PASS  reused request rejected');

    await post('/api/logout', {}, good.result.cookie);
    assert.strictEqual(await me(good.result.cookie), 401);
    console.log('PASS  logout ends access');

    for (let i = 0; i < 5; i++) await login(face(0.3));
    assert.strictEqual((await post('/api/login/options', user)).status, 429);
    console.log('PASS  locked after 5 failed attempts');
  } finally {
    server.kill();
  }
}
main().catch((e) => { console.error(e); process.exitCode = 1; });
