export interface Env {
  RECOVERY_KV: KVNamespace;
  MASTER_RECOVERY_KEY: string;
  FIREBASE_PROJECT_ID: string;
  FIREBASE_WEB_API_KEY: string;
  APP_ORIGIN: string;
}

type FirebaseClaims = { aud: string; iss: string; sub: string; exp: number; iat: number; auth_time: number; email?: string; email_verified?: boolean };
type RecoveryEnvelope = { version: 1; iv: string; ciphertext: string };
const encoder = new TextEncoder();
const ITERATIONS = 310_000;
const toB64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const fromB64 = (value: string) => Uint8Array.from(atob(value), c => c.charCodeAt(0));
function fromB64Url(value: string) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  return fromB64(normalized + '='.repeat((4 - normalized.length % 4) % 4));
}

let jwksCache: { keys: JsonWebKey[]; expiresAt: number } | null = null;

async function authenticate(request: Request, env: Env): Promise<FirebaseClaims> {
  const authorization = request.headers.get('Authorization') || '';
  if (!authorization.startsWith('Bearer ')) throw new Error('Missing Firebase ID token');
  const parts = authorization.slice(7).split('.');
  if (parts.length !== 3) throw new Error('Invalid Firebase ID token');

  const jwtHeader = JSON.parse(new TextDecoder().decode(fromB64Url(parts[0]))) as { alg?: string; kid?: string };
  const claims = JSON.parse(new TextDecoder().decode(fromB64Url(parts[1]))) as FirebaseClaims;
  const now = Math.floor(Date.now() / 1000);
  if (jwtHeader.alg !== 'RS256' || !jwtHeader.kid) throw new Error('Unsupported Firebase token signature');
  if (claims.aud !== env.FIREBASE_PROJECT_ID || claims.iss !== 'https://securetoken.google.com/' + env.FIREBASE_PROJECT_ID) throw new Error('Token belongs to another Firebase project');
  if (!claims.sub || claims.sub.length > 128 || claims.exp <= now || claims.iat > now + 60 || claims.email_verified !== true || !claims.email) {
    throw new Error('Firebase token is expired, invalid, or email is not verified');
  }

  if (!jwksCache || jwksCache.expiresAt < Date.now()) {
    const response = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com');
    if (!response.ok) throw new Error('Could not load Firebase signing keys');
    const data = await response.json() as { keys: JsonWebKey[] };
    jwksCache = { keys: data.keys, expiresAt: Date.now() + 50 * 60 * 1000 };
  }
  const jwk = jwksCache.keys.find(key => (key as JsonWebKey & { kid?: string }).kid === jwtHeader.kid);
  if (!jwk) {
    jwksCache = null;
    throw new Error('Firebase signing key not found; retry the request');
  }
  const publicKey = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', publicKey, fromB64Url(parts[2]), encoder.encode(parts[0] + '.' + parts[1]));
  if (!valid) throw new Error('Invalid Firebase token signature');
  return claims;
}

async function getMasterKey(env: Env): Promise<CryptoKey> {
  const raw = fromB64(env.MASTER_RECOVERY_KEY);
  if (raw.length !== 32) throw new Error('MASTER_RECOVERY_KEY must be base64-encoded 32-byte key material');
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

function jsonResponse(request: Request, env: Env, body: unknown, status = 200): Response {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Vary': 'Origin'
  });
  const origin = request.headers.get('Origin');
  if (origin && origin === env.APP_ORIGIN) {
    headers.set('Access-Control-Allow-Origin', origin);
    headers.set('Access-Control-Allow-Methods', 'POST, OPTIONS');
    headers.set('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    headers.set('Access-Control-Max-Age', '86400');
  }
  return new Response(JSON.stringify(body), { status, headers });
}

async function readBody(request: Request): Promise<Record<string, unknown>> {
  const length = Number(request.headers.get('Content-Length') || 0);
  if (length > 8192) throw new Error('Request is too large');
  const body = await request.json() as Record<string, unknown>;
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('Invalid request body');
  return body;
}

async function provision(request: Request, env: Env, uid: string): Promise<Response> {
  const body = await readBody(request);
  if (typeof body.vaultKey !== 'string') return jsonResponse(request, env, { error: 'vaultKey is required' }, 400);
  const rawKey = fromB64(body.vaultKey);
  if (rawKey.length !== 32) return jsonResponse(request, env, { error: 'Invalid vault key' }, 400);

  const storageKey = 'vault:' + uid;
  // Called only after this authenticated client has successfully unlocked its vault.
  // Refreshing the envelope also supports vault restores and key rotation.
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = encoder.encode(env.FIREBASE_PROJECT_ID + ':' + uid + ':vaultkey:v1');
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    await getMasterKey(env),
    rawKey
  ));
  // Concurrent first-time requests encrypt the same authenticated vault key, so either
  // last-writer-wins envelope remains valid for this UID.
  await env.RECOVERY_KV.put(storageKey, JSON.stringify({ version: 1, iv: toB64(iv), ciphertext: toB64(ciphertext) } satisfies RecoveryEnvelope));
  return jsonResponse(request, env, { status: 'provisioned' }, 201);
}

async function recover(request: Request, env: Env, claims: FirebaseClaims): Promise<Response> {
  // Require a recent interactive sign-in, not merely a long-lived restored session.
  if (!claims.auth_time || Math.floor(Date.now() / 1000) - claims.auth_time > 600) {
    return jsonResponse(request, env, { error: 'Sign in again before recovering your vault.' }, 401);
  }
  const body = await readBody(request);
  if (typeof body.newPassword !== 'string' || body.newPassword.length < 8 || body.newPassword.length > 1024) {
    return jsonResponse(request, env, { error: 'A new password of at least 8 characters is required' }, 400);
  }

  // Verify that the password supplied by the app is the current Firebase password
  // for this exact UID. The verified email claim was already checked in the ID token.
  const passwordCheck = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + env.FIREBASE_WEB_API_KEY, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: claims.email, password: body.newPassword, returnSecureToken: false })
  });
  if (!passwordCheck.ok) return jsonResponse(request, env, { error: 'The supplied password could not be verified for this Firebase account' }, 401);
  const identity = await passwordCheck.json() as { localId?: string };
  if (identity.localId !== claims.sub) return jsonResponse(request, env, { error: 'Password verification did not match this account' }, 401);

  const window = Math.floor(Date.now() / 600_000);
  const rateKey = 'rate:' + claims.sub + ':' + window;
  const count = Number(await env.RECOVERY_KV.get(rateKey) || 0);
  if (count >= 5) return jsonResponse(request, env, { error: 'Too many recovery attempts. Try again in a few minutes.' }, 429);
  await env.RECOVERY_KV.put(rateKey, String(count + 1), { expirationTtl: 1200 });

  const stored = await env.RECOVERY_KV.get('vault:' + claims.sub);
  if (!stored) return jsonResponse(request, env, { error: 'Recovery is not provisioned for this account yet. Unlock the vault once with its previous password while signed in.' }, 404);
  const envelope = JSON.parse(stored) as RecoveryEnvelope;
  if (envelope.version !== 1) return jsonResponse(request, env, { error: 'Unsupported recovery record version' }, 500);

  const aad = encoder.encode(env.FIREBASE_PROJECT_ID + ':' + claims.sub + ':vaultkey:v1');
  const rawVaultKey = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromB64(envelope.iv), additionalData: aad },
    await getMasterKey(env),
    fromB64(envelope.ciphertext)
  );
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const wrapIv = crypto.getRandomValues(new Uint8Array(12));
  const passwordMaterial = await crypto.subtle.importKey('raw', encoder.encode(body.newPassword), 'PBKDF2', false, ['deriveKey']);
  const wrappingKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
    passwordMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const wrappedKey = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrapIv }, wrappingKey, rawVaultKey));
  return jsonResponse(request, env, {
    salt: toB64(salt),
    wrapIv: toB64(wrapIv),
    wrappedKey: toB64(wrappedKey),
    kdfIterations: ITERATIONS
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const origin = request.headers.get('Origin');
    if (!origin || origin !== env.APP_ORIGIN) return new Response('Forbidden origin', { status: 403 });
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: {
        'Access-Control-Allow-Origin': env.APP_ORIGIN,
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type',
        'Access-Control-Max-Age': '86400'
      }});
    }
    if (request.method !== 'POST') return jsonResponse(request, env, { error: 'Method not allowed' }, 405);

    try {
      const claims = await authenticate(request, env);
      const path = new URL(request.url).pathname;
      if (path === '/v1/provision') return await provision(request, env, claims.sub);
      if (path === '/v1/recover') return await recover(request, env, claims);
      return jsonResponse(request, env, { error: 'Not found' }, 404);
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Recovery request failed';
      const status = /token|origin|verify|authorization/i.test(message) ? 401 : 400;
      return jsonResponse(request, env, { error: message }, status);
    }
  }
};
