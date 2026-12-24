# Fingerprint Login

Create an account with name, email ID, password and fingerprint.
Log in with the same details, then scan your fingerprint to get access.

## Run it
1. Install Node.js 18 or newer (https://nodejs.org).
2. Open a terminal in this folder.
3. Run `npm start` (no `npm install` needed).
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
- Opening it from a phone needs HTTPS hosting. Set `ORIGIN=https://your-domain` when starting the server.
- This is a learning project. For real use add a database, login attempt limits and account recovery.

## Files
- `server.js` - server, password hashing, fingerprint verification
- `public/` - web page, styles, browser code
- `data/users.json` - accounts (created on first sign-up)
- `test/test.js` - automated test with a simulated fingerprint device (`npm test`)
