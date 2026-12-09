export interface Env {
  RECOVERY_KV: KVNamespace;
  MASTER_RECOVERY_KEY: string;
  FIREBASE_PROJECT_ID: string;\n  FIREBASE_WEB_API_KEY: string;
  APP_ORIGIN: string;
}

type FirebaseClaims = {
  aud: string;
  iss: string;
  sub: string;
  exp: number;
  iat: number;
  auth_time: number;
  email?: string;
  email_verified?: boolean;
};

type RecoveryEnvelope = { version: 1; iv: string; ciphertext: string };

const encoder = new TextEncoder();
const ITERATIONS = 310_000;
const encoder64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const decoder64 = (value: string) => Uint8Array.from(atob(value), c => c.charCodeAt(0));
const base64Url = (value: string) => {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  return normalized + '='.repeat((4 - normalized.length % 4) % 4);
};
const decodeUrl = (value: string) => Uint8Array.from(atob(base64Url(value)), c => c.charCodeAt(0));

let jwksCache: { keys: JsonWebKey[]; expiresAt: number } | null = null;

async function firebaseClaims(request: Request, projectId: string): Promise<FirebaseClaims> {
  const header = request.headers.get('Authorization') || '';
  if (!header.startsWith('Bearer ')) throw new Error('Missing Firebase ID token');
  const token = header.slice(7);
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Invalid Firebase ID token');

  const jwtHeader = JSON.parse(new TextDecoder().decode(decodeUrl(parts[0]))) as { alg?: string; kid?: string };
  const claims = JSON.parse(new TextDecoder().decode(decodeUrl(parts[1]))) as FirebaseClaims;
  if (jwtHeader.alg !== 'RS256' || !jwtHeader.kid) throw new Error('Unsupported token signature');
  const now = Math.floor(Date.now() / 1000);
  if (claims.aud !== projectId || claims.iss !== `https://securetoken.google.com/${projectId}`) throw new Error('Token belongs to another Firebase project');
  if (!claims.sub || claims.sub.length > 128 || claims.exp <= now || claims.iat > now + 60) throw new Error('Expired or invalid Firebase token');
  if (claims.email_verified !== true) throw new Error('Verify your email address before using vault recovery');

  if (!jwksCache || jwksCache.expiresAt < Date.now()) {
    const response = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com');
    if (!response.ok) throw new Error('Could not load Firebase signing keys');
    const data = await response.json() as { keys: JsonWebKey[] };
    jwksCache = { keys: data.keys, expiresAt: Date.now() + 50 * 60 * 1000 };
  }
  const jwk = jwksCache.keys.find(key => (key as JsonWebKey & { kid?: string }).kid === jwtHeader.kid);
  if (!jwk) {
    jwksCache = null;
    throw new Error('Unknown Firebase signing key; retry the request');
  }
  const publicKey = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', publicKey, decodeUrl(parts[2]), encoder.encode(`${parts[0]}.${parts[1]}`));
  if (!valid) throw new Error('Invalid Firebase token signature');
  return claims;
}

async function masterKey(env: Env): Promise<CryptoKey> {
  const raw = decoder64(env.MASTER_RECOVERY_KEY);
  if (raw.length !== 32) throw new Error('MASTER_RECOVERY_KEY must be a base64-encoded 32-byte key');
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function json(request: Request, env: Env, status = 200): Promise<Response> {
  const origin = request.headers.get('Origin');
  const allowed = origin === env.APP_ORIGIN;
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Vary': 'Origin'
  });
  if (allowed && origin) {
    headers.set('Access-Control-Allow-Origin', origin);
    headers.set('Access-Control-Allow-Methods', 'POST, OPTIONS');
    headers.set('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    headers.set('Access-Control-Max-Age', '86400');
  }
  return new Response(JSON.stringify(request), { status, headers });
}

function response(request: Request, env: Env, status = 200): Response {
  const origin = request.headers.get('Origin');
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Vary': 'Origin'
  });
  if (origin && origin === env.APP_ORIGIN) {
    headers.set('Access-Control-Allow-Origin', origin);
    headers.set('Access-Control-Allow-Methods', 'POST, OPTIONS');
    headers.set('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    headers.set('Access-Control-Max-Age', '86400');
  }
  return new Response(null, { status, headers });
}

function result(request: Request, env: Env, body: unknown, status = 200): Response {
  const origin = request.headers.get('Origin');
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Vary': 'Origin',
    'X-Content-Type-Options': 'nosniff'
  });
  if (origin && origin === env.APP_ORIGIN) {
    headers.set('Access-Control-Allow-Origin', origin);
    headers.set('Access-Control-Allow-Methods', 'POST, OPTIONS');
    headers.set('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    headers.set('Access-Control-Max-Age', '86400');
  }
  return new Response(JSON.stringify(body), { status, headers });
}

async function parseBody(request: Request): Promise<Record<string, unknown>> {
  const length = Number(request.headers.get('Content-Length') || 0);
  if (length > 8192) throw new Error('Request is too large');
  const body = await request.json() as Record<string, unknown>;
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('Invalid request body');
  return body;
}

async function provision(request: Request, env: Env, uid: string): Promise<Response> {
  const body = await parseBody(request);
  if (typeof body.vaultKey !== 'string') return result(request, env, { error: 'vaultKey is required' }, 400);
  const raw = decoder64(body.vaultKey);
  if (raw.length !== 32) return result(request, env, { error: 'Invalid vault key' }, 400);
  const storageKey = `vault:${uid}`;
  if (await env.RECOVERY_KV.get(storageKey)) return result(request, env, { status: 'already_provisioned' }, 200);

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = encoder.encode(`${env.FIREBASE_PROJECT_ID}:${uid}:vaultkey:v1`);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, await masterKey(env), raw));
  await env.RECOVERY_KV.put(storageKey, JSON.stringify({ version: 1, iv: encoder64(iv), ciphertext: encoder64(ciphertext) } satisfies RecoveryEnvelope));
  return result(request, env, { status: 'provisioned' }, 201);
}

async function recover(request: Request, env: Env, claims: FirebaseClaims): Promise<Response> {
  const body = await parseBody(request);
  if (typeof body.newPassword !== 'string' || body.newPassword.length < 8 || body.newPassword.length > 1024) {
    return result(request, env, { error: 'A new password of at least 8 characters is required' }, 400);
  }
  const verifyResponse = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${env.FIREBASE_WEB_API_KEY}`, {\n    method: 'POST',\n    headers: { 'Content-Type': 'application/json' },\n    body: JSON.stringify({ email: claims.email, password: body.newPassword, returnSecureToken: false })\n  });\n  if (!verifyResponse.ok) return result(request, env, { error: 'The new password could not be verified against this Firebase account.' }, 401);\n  const verified = await verifyResponse.json() as { localId?: string; emailVerified?: boolean };\n  if (verified.localId !== claims.sub || verified.emailVerified !== true) return result(request, env, { error: 'Password verification did not match this verified account.' }, 401);\n\n  const window = Math.floor(Date.now() / 600_000);
  const rateKey = `rate:${uid}:${window}`;
  const count = Number(await env.RECOVERY_KV.get(rateKey) || 0);
  if (count >= 5) return result(request, env, { error: 'Too many recovery attempts. Try again in a few minutes.' }, 429);
  await env.RECOVERY_KV.put(rateKey, String(count + 1), { expirationTtl: 1200 });

  const stored = await env.RECOVERY_KV.get(`vault:${uid}`);
  if (!stored) return result(request, env, { error: 'No recovery record exists for this account yet. Sign in with the previous password on a device that can still unlock the vault to enable recovery.' }, 404);
  const envelope = JSON.parse(stored) as RecoveryEnvelope;
  if (envelope.version !== 1) return result(request, env, { error: 'Unsupported recovery record version' }, 500);

  const aad = encoder.encode(`${env.FIREBASE_PROJECT_ID}:${uid}:vaultkey:v1`);
  const rawKey = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: decoder64(envelope.iv), additionalData: aad },
    await masterKey(env),
    decoder64(envelope.ciphertext)
  );
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const wrapIv = crypto.getRandomValues(new Uint8Array(12));
  const material = await crypto.subtle.importKey('raw', encoder.encode(body.newPassword), 'PBKDF2', false, ['deriveKey']);
  const wrappingKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const wrappedKey = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrapIv }, wrappingKey, rawKey));
  return result(request, env, {
    salt: encoder64(salt),
    wrapIv: encoder64(wrapIv),
    wrappedKey: encoder64(wrappedKey),
    kdfIterations: ITERATIONS
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const origin = request.headers.get('Origin');
    if (!origin || origin !== env.APP_ORIGIN) return new Response('Forbidden origin', { status: 403 });
    if (request.method === 'OPTIONS') return response(request, env, 204);
    if (request.method !== 'POST') return result(request, env, { error: 'Method not allowed' }, 405);

    try {
      const claims = await firebaseClaims(request, env.FIREBASE_PROJECT_ID);
      const path = new URL(request.url).pathname;
      if (path === '/v1/provision') return await provision(request, env, claims.sub);
      if (path === '/v1/recover') return await recover(request, env, claims);
      return result(request, env, { error: 'Not found' }, 404);
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Recovery request failed';
      const status = /token|origin|verify your email|authorization/i.test(message) ? 401 : 400;
      return result(request, env, { error: message }, status);
    }
  }
};
