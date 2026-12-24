const $ = (id) => document.getElementById(id);
const form = $('form');
let mode = 'register';

const toBytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const toText = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

function show(message, type = '') {
  $('status').textContent = message;
  $('status').className = type;
}

async function api(url, body) {
  const res = await fetch(url, body === undefined ? {} : {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error);
  return data;
}

function setMode(next) {
  mode = next;
  $('tab-register').classList.toggle('active', mode === 'register');
  $('tab-login').classList.toggle('active', mode === 'login');
  $('submit').textContent = mode === 'register' ? 'Create account' : 'Login';
  show('');
}

async function register(fields) {
  const o = await api('/api/register/options', fields);
  show('Place your finger on the sensor to save your fingerprint...');
  const cred = await navigator.credentials.create({ publicKey: {
    challenge: toBytes(o.challenge),
    rp: { id: o.rpId, name: 'Fingerprint Login' },
    user: { ...o.user, id: toBytes(o.user.id) },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required' },
    timeout: 60000,
  } });
  const r = cred.response;
  const done = await api('/api/register/verify', {
    requestId: o.requestId,
    credentialId: toText(cred.rawId),
    clientDataJSON: toText(r.clientDataJSON),
    authenticatorData: toText(r.getAuthenticatorData()),
    publicKey: toText(r.getPublicKey()),
    algorithm: r.getPublicKeyAlgorithm(),
  });
  form.reset();
  setMode('login');
  show(done.message, 'success');
}

async function login(fields) {
  const o = await api('/api/login/options', fields);
  show('Keep your finger on the sensor...');
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: toBytes(o.challenge),
    rpId: o.rpId,
    allowCredentials: [{ type: 'public-key', id: toBytes(o.credentialId), transports: ['internal'] }],
    userVerification: 'required',
    timeout: 60000,
  } });
  const r = cred.response;
  await api('/api/login/verify', {
    requestId: o.requestId,
    credentialId: toText(cred.rawId),
    clientDataJSON: toText(r.clientDataJSON),
    authenticatorData: toText(r.authenticatorData),
    signature: toText(r.signature),
  });
  form.reset();
  show('');
  await openDashboard();
}

async function openDashboard() {
  const me = await api('/api/me');
  $('who').textContent = me.name;
  $('mail').textContent = me.email;
  $('auth').hidden = true;
  $('dashboard').hidden = false;
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!window.PublicKeyCredential) {
    return show('This browser cannot use fingerprints. Open the page at http://localhost:3000 in Chrome, Edge or Safari.', 'error');
  }
  const fields = Object.fromEntries(new FormData(form));
  const current = mode;
  $('submit').disabled = true;
  show('Please wait...');
  try {
    await (current === 'register' ? register(fields) : login(fields));
  } catch (e) {
    // The browser reports a wrong finger, a cancel and a timeout all as NotAllowedError.
    if (e.name === 'NotAllowedError') {
      show(current === 'login' ? "Fingerprint doesn't match (or the scan was cancelled)."
        : 'Fingerprint not captured. Account was not created.', 'error');
    } else {
      show(e.message, 'error');
    }
  } finally {
    $('submit').disabled = false;
  }
});

$('tab-register').addEventListener('click', () => setMode('register'));
$('tab-login').addEventListener('click', () => setMode('login'));
$('logout').addEventListener('click', async () => {
  await api('/api/logout', {});
  $('dashboard').hidden = true;
  $('auth').hidden = false;
  setMode('login');
});

openDashboard().catch(() => {}); // stay logged in after a page refresh
