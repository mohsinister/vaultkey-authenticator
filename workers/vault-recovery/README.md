# VaultKey Recovery Worker

This is a separate Cloudflare Worker. It keeps the application-wide recovery secret off the browser and uses Cloudflare KV for per-user encrypted vault-key recovery envelopes.

## Security model

- Firebase ID tokens are verified against Google's Secure Token signing keys.
- Only tokens for the configured Firebase project with `email_verified: true` are accepted.
- Each user's 32-byte vault key is encrypted with AES-256-GCM using the Worker-only `MASTER_RECOVERY_KEY`.
- The user's UID and Firebase project ID are authenticated as AES-GCM additional data.
- The master key is never returned to the browser.
- Recovery derives the existing PBKDF2-SHA-256 (310,000 iterations) wrapping key and returns only the new salt, IV, and wrapped vault key. The raw vault key is never returned.
- Recovery records are stored in Cloudflare KV under `vault:<uid>`; a provisioned record cannot be overwritten through the API.
- Recovery is limited to five requests per user per ten-minute window (best-effort KV counter).

This is not zero-knowledge encryption: the Worker can decrypt recovery envelopes. Protect the Worker secret and Cloudflare account carefully. Anyone who obtains the master secret and recovery records could recover vault keys.

## Deploy

Run these commands from this directory:

```bash
npm install --global wrangler
wrangler login
wrangler kv namespace create RECOVERY_KV
```

Copy the namespace ID from the command output into `wrangler.toml` in place of `REPLACE_WITH_KV_NAMESPACE_ID`. Set the Firebase project ID, Firebase Web API key (used only to verify that the supplied new password belongs to the authenticated Firebase account), and exact production app origin in `wrangler.toml`.

Generate a random 32-byte master key and store it as a Worker secret. Do not commit it or put it in a `VITE_*` variable:

```bash
openssl rand -base64 32
wrangler secret put MASTER_RECOVERY_KEY
```

Paste the generated base64 value when prompted. Then deploy:

```bash
wrangler deploy
```

Set `VITE_RECOVERY_WORKER_URL` in the React app's Cloudflare Pages environment variables to the deployed Worker URL, for example `https://vaultkey-recovery.<your-subdomain>.workers.dev`, then rebuild/redeploy the Pages app.

For local Worker development, set `APP_ORIGIN` to your local Vite origin (for example `http://localhost:5173`) and use `wrangler dev`. Use a separate test KV namespace and a separate master key for development.

## API

All endpoints require an `Authorization: Bearer <Firebase ID token>` header and the exact configured `Origin`.

- `POST /v1/provision` with `{ "vaultKey": "<base64 32-byte raw key>" }`: stores a recovery envelope once. A repeated request returns `already_provisioned` without replacing it.
- `POST /v1/recover` with `{ "newPassword": "<new Firebase password>" }`: first verifies the password against Firebase Identity Toolkit for the authenticated UID, then returns `salt`, `wrapIv`, `wrappedKey`, and `kdfIterations`. The client writes these values into its existing Firestore vault document.

Existing users must successfully unlock their vault once after deploying the Worker so the app can provision their recovery envelope. Until this first provisioning, they must retain their old password or an already trusted device; accounts already locked out before provisioning cannot be recovered automatically. Users who have no provisioned envelope and have lost their old password cannot recover their existing vault. New accounts are provisioned automatically when their vault is created.

## Important operational notes

- Back up `MASTER_RECOVERY_KEY` securely. If it is lost, all recovery envelopes become unusable. If it is compromised, rotate it by implementing an envelope re-encryption migration before replacing it.
- Cloudflare KV is eventually consistent. The provision endpoint refuses overwrites, but concurrent first-time provisioning requests can race. The app should provision once per account/device and verify successful completion.
- Configure Cloudflare account access controls and enable account-level security features. Do not log request bodies, passwords, ID tokens, or key material.
- Cloudflare Workers/KV have plan-specific quotas and limits. Check current Cloudflare pricing before production use.
