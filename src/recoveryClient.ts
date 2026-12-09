import { auth } from './firebase';

const workerUrl = import.meta.env.VITE_RECOVERY_WORKER_URL as string | undefined;
const toBase64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));

async function call<T>(path: string, body: Record<string, unknown>): Promise<T> {
  if (!workerUrl) throw new Error('Vault recovery Worker URL is not configured.');
  const user = auth.currentUser;
  if (!user) throw new Error('Sign in before using vault recovery.');
  const token = await user.getIdToken(true);
  const response = await fetch(workerUrl.replace(/\/$/, '') + path, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  const payload = await response.json().catch(() => ({})) as T & { error?: string };
  if (!response.ok) throw new Error(payload.error || 'Recovery service request failed (' + response.status + ')');
  return payload;
}

export async function provisionRecoveryKey(vaultKey: CryptoKey): Promise<void> {
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', vaultKey));
  await call<{ status: string }>('/v1/provision', { vaultKey: toBase64(raw) });
}

export async function recoverVaultWrapper(newPassword: string): Promise<{
  salt: string; wrapIv: string; wrappedKey: string; kdfIterations: number;
}> {
  return call('/v1/recover', { newPassword });
}
