# Face Login

Create an account with name, email ID, password and your face.
Log in from any phone or computer with a camera. Only the account holder's face gives access.

## Run on your computer
1. `npm start` (run `npm install` first if you set `MONGODB_URI`).
2. Open http://localhost:3000 and allow the camera. Internet is needed to load the face library.

## Deploy to Vercel
1. Push to GitHub and import the repository in Vercel.
2. Add the environment variable `MONGODB_URI` (MongoDB Atlas: allow `0.0.0.0/0` under Network Access).
3. Deploy, then open the site over its https address.

## How it works
1. The browser finds your face and turns it into 128 numbers (library: @vladmandic/face-api).
2. Sign up stores those numbers with your account. No photo is stored.
3. Login checks name, email and password, then compares your face with the stored numbers.
4. A head turn is required, to make using a still photo harder.
5. Five failed attempts lock the account for 15 minutes.

## Limits (useful for your report / viva)
- Weaker than a phone's fingerprint or Face ID. Videos, masks or look-alikes may fool it.
- The head-turn check and face reading run in the browser, so a skilled attacker who knows the
  password could bypass them by sending data directly to the server.
- Face data is sensitive. Real products need consent, encryption and a way to delete it.

## Project structure
```
├── public/     web page, design, camera and face scan
├── test/       automated server tests
├── server.js   backend and face matching
├── store.js    storage (MongoDB, or a local file)
└── package.json
```
