# VaultKey — Cloud-synced TOTP authenticator

A React + TypeScript + Vite starter for a personal authenticator that generates RFC 6238 TOTP codes locally and syncs only client-side-encrypted vault ciphertext to Firestore.

## Features in this starter

- Firebase email/password account authentication with mandatory email verification for new accounts
- Firebase Auth browser-local session persistence (Firebase session tokens are stored by the SDK; the account password is not stored by this app)
- Client-side encrypted vault: random AES-256-GCM vault key, PBKDF2-SHA-256 (310,000 iterations) wrapping key, random salt/IVs
- Firestore stores only encrypted vault payload and wrapped vault key
- Login-screen “Trust this device” option using a non-extractable AES-GCM `CryptoKey` in IndexedDB; trusted browser profiles automatically reopen the vault while the Firebase session remains active
- Device registry with revocation UI
- TOTP HMAC SHA-1/SHA-256/SHA-512, 6 or 8 digits, custom period
- Manual secret entry and `otpauth://totp/...` QR scan
- Encrypted JSON backup/restore
- Responsive PWA shell and offline cache

## Requirements

Node.js 20+ recommended; Firebase project with Email/Password authentication enabled and Firestore created.

## Configure Firebase

1. Create a Firebase project at https://console.firebase.google.com.
2. Add a Web app and copy its config.
3. Copy `.env.example` to `.env.local` and fill in `VITE_FIREBASE_*` values.
4. Enable **Authentication → Sign-in method → Email/Password**.
5. Create Firestore in production mode.
6. Publish `firestore.rules` from this repository.

Firebase web configuration values are identifiers, not server secrets. Security relies on Auth, Firestore rules, and the client-side encryption design; do not put service-account credentials in the frontend.

## Run locally

```bash
npm install
npm run dev
```

Build:

```bash
npm run build
npm run preview
```

## Deploy to Cloudflare Pages

- Connect the Git repository to Cloudflare Pages.
- Build command: `npm run build`
- Output directory: `dist`
- Add all `VITE_FIREBASE_*` variables, including `VITE_RECOVERY_WORKER_URL`, in Pages → Settings → Variables.\n- Deploy the separate recovery Worker by following `workers/vault-recovery/README.md`. The Worker requires a Cloudflare KV namespace and a `MASTER_RECOVERY_KEY` Worker secret. Configure `FIREBASE_PROJECT_ID`, `FIREBASE_WEB_API_KEY`, and `APP_ORIGIN` in its `wrangler.toml`.
- Use HTTPS (provided by Pages).

Or deploy static output to Firebase Hosting:

```bash
npm install -g firebase-tools
firebase login
firebase init hosting   # select existing project, public directory dist, configure as SPA
npm run build
firebase deploy --only hosting
```

`firebase.json` is included as a starting configuration.

## Sign-in, vault unlock, and trusted devices

The Firebase account password is also used locally as the PBKDF2 input to unlock the encrypted vault. After a successful sign-in, the app opens the vault automatically; there is no separate vault-unlock screen or vault password prompt. The password is not saved by the app.

On the login screen, select **Trust this device** to save a non-extractable Web Crypto device key and a wrapped vault key in that browser profile's IndexedDB. When Firebase restores its browser-local session on a later visit, VaultKey checks the trusted-device record and automatically unlocks the vault. If the device is not trusted, or its local data is cleared, sign in again with the Firebase account password. Trust is browser-profile scoped, not a hardware-backed guarantee.

## Recovery

A separate Cloudflare Worker provides automatic password-reset recovery while keeping the vault encrypted in Firestore. The Worker verifies Firebase ID tokens and the new password, then re-wraps the user's existing vault key with the new password. It stores a per-user encrypted recovery envelope in Cloudflare KV, protected by a Worker-only master secret. The raw vault key is never returned to the browser during recovery.

Deploy the Worker using `workers/vault-recovery/README.md`, set `VITE_RECOVERY_WORKER_URL` in Cloudflare Pages, and configure the Worker with the Firebase project ID, Firebase Web API key, app origin, KV namespace, and `MASTER_RECOVERY_KEY` secret. Existing users must sign in successfully once after deployment so their vault key can be provisioned. Users who have already lost their old password before provisioning cannot be recovered automatically.

This recovery design is not zero-knowledge: the Worker can decrypt recovery envelopes. Protect the Cloudflare account and master secret carefully. Keep a tested encrypted backup. Importing a backup replaces the cloud vault and requires the password used to encrypt that backup.

This streamlined build no longer includes the old separate-vault-password migration flow. Vaults that were encrypted using a different, separate vault password cannot be opened by this build using only the Firebase login password. Preserve the previous compatible build and a backup before upgrading such a vault.

## Important limitations / hardening before public production

- This is a functional starter, not an independently audited security product.
- Current device registry is user-authorized client-side Firestore data. Revocation prevents this app's future cloud access when the device checks status, but cannot remotely erase plaintext or keys already downloaded; an offline device may retain access to locally stored device key material.
- To enforce stronger remote revocation, add a server-mediated session/authorization layer and short-lived access leases. That introduces backend functions and can exceed free quotas.
- Device trust is browser-profile scoped; clearing site data, using another browser, or reinstalling the OS loses its device key.
- Use a restrictive Content Security Policy, dependency pinning/auditing, origin protection, and independent security review before relying on it for high-value accounts.
- QR scanning requires camera permission and HTTPS or localhost. Some browsers may need camera selection or permission reset.
- This project intentionally does not implement push approvals, passkeys, or account-provider-specific proprietary flows.

## Single-password mode

The login password unlocks the vault automatically after Firebase authentication. The login screen offers an optional trusted-device setting for automatic unlock on later visits. This build intentionally omits the separate-password migration interface.
