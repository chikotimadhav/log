const $ = (id) => document.getElementById(id);
const form = $('form');
let mode = 'register';

const MODELS = 'https://cdn.jsdelivr.net/npm/@vladmandic/face-api@1.7.15/model/';
let cancelled = false;
let modelsReady = false;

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

async function loadModels() {
  if (modelsReady) return;
  if (!window.faceapi) throw new Error('Face library did not load. Check your internet and refresh.');
  show('Loading face recognition (first time takes a few seconds)...');
  await Promise.all([
    faceapi.nets.tinyFaceDetector.loadFromUri(MODELS),
    faceapi.nets.faceLandmark68Net.loadFromUri(MODELS),
    faceapi.nets.faceRecognitionNet.loadFromUri(MODELS),
  ]);
  modelsReady = true;
}

// Where the nose sits between the two sides of the face. About 0.5 means looking straight.
function headTurn(points) {
  return (points[30].x - points[0].x) / (points[16].x - points[0].x);
}
const gap = (a, b) => faceapi.euclideanDistance(a, b);

// Live check: look straight, turn the head, look straight again. Returns 128 numbers.
async function scanFace() {
  await loadModels();
  let stream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'user' }, audio: false });
  } catch {
    throw new Error('Camera not available. Allow camera access and try again.');
  }
  const video = $('video');
  cancelled = false;
  try {
    video.srcObject = stream;
    $('camera').hidden = false;
    await video.play();

    const options = new faceapi.TinyFaceDetectorOptions({ inputSize: 320, scoreThreshold: 0.5 });
    const samples = [];
    let first;
    let turned = false;
    const end = Date.now() + 30000;
    show('Look straight at the camera...');
    while (Date.now() < end) {
      await new Promise((resolve) => setTimeout(resolve, 120));
      if (cancelled) throw new Error('Face scan cancelled.');
      const faces = await faceapi.detectAllFaces(video, options).withFaceLandmarks().withFaceDescriptors();
      if (faces.length !== 1) {
        show(faces.length ? 'Only one person should be in front of the camera.' : 'No face found. Come closer, in good light.');
        continue;
      }
      const { descriptor, landmarks } = faces[0];
      const turn = headTurn(landmarks.positions);
      const straight = turn > 0.4 && turn < 0.6;
      // Start again if a different face appears part way through.
      if (first && straight && gap(first, descriptor) > 0.5) {
        first = undefined;
        turned = false;
        samples.length = 0;
      }
      if (!first) {
        if (straight) first = descriptor;
        show('Look straight at the camera...');
      } else if (!turned) {
        turned = turn < 0.33 || turn > 0.67;
        show('Now turn your head to one side...');
      } else {
        show('Good. Look straight again...');
        if (straight) samples.push(descriptor);
        if (samples.length === 3) {
          return Array.from(samples[0], (_, i) => (samples[0][i] + samples[1][i] + samples[2][i]) / 3);
        }
      }
    }
    throw new Error('Face scan timed out. Please try again.');
  } finally {
    stream.getTracks().forEach((track) => track.stop());
    video.srcObject = null;
    $('camera').hidden = true;
  }
}

async function register(fields) {
  const { requestId } = await api('/api/register/options', fields);
  const descriptor = await scanFace();
  const done = await api('/api/register/verify', { requestId, descriptor });
  form.reset();
  setMode('login');
  show(done.message, 'success');
}

async function login(fields) {
  const { requestId } = await api('/api/login/options', fields);
  const descriptor = await scanFace();
  await api('/api/login/verify', { requestId, descriptor });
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
  const fields = Object.fromEntries(new FormData(form));
  const current = mode;
  $('submit').disabled = true;
  show('Please wait...');
  try {
    await (current === 'register' ? register(fields) : login(fields));
  } catch (e) {
    show(e.message, 'error');
  } finally {
    $('submit').disabled = false;
  }
});

$('cancel').addEventListener('click', () => { cancelled = true; });
$('tab-register').addEventListener('click', () => setMode('register'));
$('tab-login').addEventListener('click', () => setMode('login'));
$('logout').addEventListener('click', async () => {
  await api('/api/logout', {});
  $('dashboard').hidden = true;
  $('auth').hidden = false;
  setMode('login');
});

openDashboard().catch(() => {}); // stay logged in after a page refresh
