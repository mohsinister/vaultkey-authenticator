# VaultKey — Cloud-synced TOTP authenticator

A React + TypeScript + Vite starter for a personal authenticator that generates RFC 6238 TOTP codes locally and syncs only client-side-encrypted vault ciphertext to Firestore.

## Features in this starter

- Firebase email/password account authentication
- Firebase Auth browser-local session persistence (Firebase session tokens are stored by the SDK; the account password is not stored by this app)
- Client-side encrypted vault: random AES-256-GCM vault key, PBKDF2-SHA-256 (310,000 iterations) wrapping key, random salt/IVs
- Firestore stores only encrypted vault payload and wrapped vault key
- Trusted-device option using a non-extractable AES-GCM `CryptoKey` in IndexedDB to wrap the vault key; a trusted browser profile can reopen the vault without typing the vault password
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
- Add all `VITE_FIREBASE_*` variables in Pages → Settings → Variables.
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

## Vault and account passwords

There are two distinct credentials:

- Firebase account password: used only for Firebase sign-in. The app does not write it to localStorage/IndexedDB. Firebase Auth persists its session credential to support account continuity.
- Vault password: used to derive a wrapping key locally. It is never transmitted or saved. On a newly trusted browser/device, enter it once and optionally choose “Trust this device”.

Trust stores a non-extractable Web Crypto key and a wrapped vault key in that browser profile's IndexedDB. This is a convenience feature, not a hardware-backed guarantee: malware, a compromised browser/profile, or malicious code delivered by the hosting origin may access secrets while the vault is open. Use a private browser profile on shared machines and revoke/forget devices when lost.

## Recovery

The vault password cannot be reset by Firebase. If it is forgotten, encrypted cloud data cannot be decrypted. Keep a tested encrypted backup and the vault password/recovery material safe. Importing an encrypted backup does not decrypt it; unlock with the original vault password.

## Important limitations / hardening before public production

- This is a functional starter, not an independently audited security product.
- Current device registry is user-authorized client-side Firestore data. Revocation prevents this app's future cloud access when the device checks status, but cannot remotely erase plaintext or keys already downloaded; an offline device may retain access to locally stored device key material.
- To enforce stronger remote revocation, add a server-mediated session/authorization layer and short-lived access leases. That introduces backend functions and can exceed free quotas.
- Device trust is browser-profile scoped; clearing site data, using another browser, or reinstalling the OS loses its device key.
- Use a restrictive Content Security Policy, dependency pinning/auditing, origin protection, and independent security review before relying on it for high-value accounts.
- QR scanning requires camera permission and HTTPS or localhost. Some browsers may need camera selection or permission reset.
- This project intentionally does not implement push approvals, passkeys, or account-provider-specific proprietary flows.

## Single-password mode (modified build)
This build uses the Firebase account password as the PBKDF2 input for vault-key wrapping, eliminating a separate vault password. The password is reauthenticated with Firebase before unlocking and is not persisted by the app. A trusted browser may retain a non-extractable IndexedDB device key for convenience. **Changing/resetting the Firebase password does not automatically re-encrypt the vault**; a password change must be performed while the old password is available and the vault key is rewrapped. Firebase password reset can therefore make an existing vault inaccessible without an encrypted recovery backup. Older vaults encrypted with a separate vault password require one-time migration using both the old vault password and current Firebase password. Do not use this mode without a tested encrypted backup.
