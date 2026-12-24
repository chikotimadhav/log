// Runs the whole flow against the real server with a simulated fingerprint device.
const { spawn } = require('child_process');
const crypto = require('crypto');
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const PORT = 3456;
const BASE = `http://localhost:${PORT}`;
const DB_FILE = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'fp-')), 'users.json');
const b64 = (b) => Buffer.from(b).toString('base64url');
const sha = (d) => crypto.createHash('sha256').update(d).digest();
const newKey = () => crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });

async function post(url, body, cookie = '') {
  const res = await fetch(BASE + url, { method: 'POST', headers: { 'Content-Type': 'application/json', cookie }, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json(), cookie: (res.headers.get('set-cookie') || '').split(';')[0] };
}
const clientData = (type, challenge) => Buffer.from(JSON.stringify({ type, challenge, origin: BASE }));
function authData(flags, counter, extra = Buffer.alloc(0)) {
  const c = Buffer.alloc(4);
  c.writeUInt32BE(counter);
  return Buffer.concat([sha('localhost'), Buffer.from([flags]), c, extra]);
}

async function main() {
  const server = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], { env: { ...process.env, PORT, ORIGIN: BASE, DB_FILE } });
  try {
    await new Promise((ok, fail) => { server.stdout.once('data', ok); server.once('exit', fail); });
    const mine = newKey();
    const credId = crypto.randomBytes(16);
    const user = { name: 'Asha', email: 'asha@example.com', password: 'secret123' };

    const reg = (await post('/api/register/options', user)).body;
    const extra = Buffer.concat([Buffer.alloc(16), Buffer.from([0, credId.length]), credId]);
    const made = await post('/api/register/verify', {
      requestId: reg.requestId, credentialId: b64(credId), algorithm: -7,
      clientDataJSON: b64(clientData('webauthn.create', reg.challenge)),
      authenticatorData: b64(authData(0x45, 0, extra)),
      publicKey: b64(mine.publicKey.export({ format: 'der', type: 'spki' })),
    });
    assert.strictEqual(made.status, 200);
    console.log('PASS  account created with fingerprint key');

    const wrongPw = await post('/api/login/options', { ...user, password: 'nope12345' });
    assert.strictEqual(wrongPw.status, 401);
    console.log('PASS  wrong password rejected');

    async function login(key, flags = 0x05) {
      const o = (await post('/api/login/options', user)).body;
      const cd = clientData('webauthn.get', o.challenge);
      const ad = authData(flags, 0);
      const body = {
        requestId: o.requestId, credentialId: o.credentialId, clientDataJSON: b64(cd), authenticatorData: b64(ad),
        signature: b64(crypto.sign('sha256', Buffer.concat([ad, sha(cd)]), key)),
      };
      return { result: await post('/api/login/verify', body), body };
    }

    const bad = await login(newKey().privateKey);
    assert.strictEqual(bad.result.status, 401);
    assert.strictEqual(bad.result.body.error, "Fingerprint doesn't match");
    console.log("PASS  different fingerprint key: Fingerprint doesn't match");

    assert.strictEqual((await login(mine.privateKey, 0x01)).result.status, 401);
    console.log('PASS  scan without verification rejected');

    const good = await login(mine.privateKey);
    assert.strictEqual(good.result.status, 200);
    const me = await fetch(BASE + '/api/me', { headers: { cookie: good.result.cookie } });
    assert.strictEqual(me.status, 200);
    console.log('PASS  matching fingerprint: access granted');

    assert.strictEqual((await post('/api/login/verify', good.body)).status, 400);
    console.log('PASS  replayed login rejected');

    await post('/api/logout', {}, good.result.cookie);
    assert.strictEqual((await fetch(BASE + '/api/me', { headers: { cookie: good.result.cookie } })).status, 401);
    console.log('PASS  logout ends access');
  } finally {
    server.kill();
  }
}
main().catch((e) => { console.error(e); process.exitCode = 1; });
