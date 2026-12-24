# Fingerprint Login

Create an account with name, email ID, password and fingerprint.
Log in with the same details, then scan your fingerprint to get access.

## Run it
1. Install Node.js 18 or newer (https://nodejs.org).
2. Open a terminal in this folder.
3. Run `npm start` (no `npm install` needed for local file storage; run `npm install` first if you set `MONGODB_URI`).
4. Open **http://localhost:3000** (use `localhost`, not `127.0.0.1`).

## What you need
A device with a fingerprint reader that is already set up:
- Windows: Settings > Accounts > Sign-in options > Fingerprint (Windows Hello)
- Mac: Touch ID, set up in System Settings
Use a current Chrome, Edge or Safari.

## How it works
| Step | What happens |
|---|---|
| Create account | The device scans your finger and creates a key pair. The server stores the **public key**. |
| Login, part 1 | The server checks name, email and password. |
| Login, part 2 | The device scans your finger and signs a one-time challenge with the private key. |
| Result | Signature valid: access granted. Otherwise: "Fingerprint doesn't match". |

The fingerprint image never leaves the device. This standard is called **WebAuthn**.

## Limits to know (useful for your project report / viva)
- The device decides whether the finger matches. Any finger enrolled on that device is accepted.
- Some devices also offer a PIN or screen lock as a fallback. A website cannot forbid this.
- A wrong finger and a cancelled scan look the same to a website.
- The account works on the device (or synced passkey account) where it was registered.
- Opening it from a phone needs HTTPS hosting, such as Vercel.
- This is a learning project. For real use add a database, login attempt limits and account recovery.

## Files
- `server.js` - server, password hashing, fingerprint verification
- `public/` - web page, styles, browser code
- `store.js` - storage: local file, or MongoDB when `MONGODB_URI` is set
- `data/db.json` - local accounts (created on first sign-up)
- `test/test.js` - automated test with a simulated fingerprint device (`npm test`)

## Deploy to Vercel
1. Push this project to GitHub.
2. On vercel.com choose **Add New > Project** and import the repository. Keep the default settings and deploy.
3. In **Settings > Environment Variables**, add `MONGODB_URI` with your MongoDB connection string.
   In MongoDB Atlas, open **Network Access** and allow `0.0.0.0/0`.
4. Redeploy (**Deployments > ... > Redeploy**).
5. Open the main project domain. If you use a custom domain, set the `ORIGIN` environment variable to it (for example `https://example.com`) and redeploy.

## Project structure
```
fingerprint-login/
├── public/        web page, design, browser code
├── test/          automated tests
├── server.js      backend and verification
├── store.js       storage
├── package.json
└── README.md
```
