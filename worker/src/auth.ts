import {
  decodeSignature,
  isValidSolanaPubkey,
  randomBytes,
  randomId,
  sha256Hex,
  signToken,
  timingSafeEqualText,
  toHex,
  verifyEd25519Signature,
  verifyToken,
} from './crypto.ts';
import { checkRateLimit, errorResponse, jsonResponse, parseJsonBody } from './security.ts';
import { recordAudit } from './solana.ts';
import type { Env } from './types.ts';

const SESSION_TTL_SEC = 7200; // 2 hours
const CHALLENGE_TTL_SEC = 120; // 2 minutes

interface SessionTokenPayload {
  sid: string;
  exp: number;
}

function getCookieName(req: Request): string {
  const url = new URL(req.url);
  return url.protocol === 'https:' ? '__Host-0xkit_admin' : '0xkit_admin';
}

function parseCookies(header: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    out[key] = val;
  }
  return out;
}

function buildSessionCookie(req: Request, value: string, maxAgeSec: number): string {
  const url = new URL(req.url);
  const name = getCookieName(req);
  const secure = url.protocol === 'https:' ? '; Secure' : '';
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}${secure}`;
}

export function isAuthConfigured(env: Env): boolean {
  return Boolean(
    isValidSolanaPubkey(env.ADMIN_WALLET_PUBKEY || '') &&
      env.SESSION_HMAC_SECRET &&
      env.DELIVERY_ENC_KEY,
  );
}

export async function createAdminChallenge(req: Request, env: Env): Promise<Response> {
  if (!isAuthConfigured(env)) {
    return errorResponse(503, 'Admin wallet authentication is not configured');
  }

  const rl = await checkRateLimit(env, req, 'admin-challenge', 12, 600);
  if (!rl.allowed) {
    return errorResponse(429, 'Too many sign-in challenges requested', {
      'Retry-After': String(rl.retryAfterSec),
    });
  }

  const reqOrigin = new URL(req.url).origin;
  const expectedOrigin = env.ALLOWED_ORIGIN?.trim() || reqOrigin;
  const domain = new URL(expectedOrigin).host;

  const nowSec = Math.floor(Date.now() / 1000);
  const expiresAt = nowSec + CHALLENGE_TTL_SEC;
  const nonce = toHex(randomBytes(24));
  const nonceHash = await sha256Hex(nonce);

  const message = [
    '0xkit operator sign-in',
    `Domain: ${domain}`,
    `Origin: ${expectedOrigin}`,
    `Nonce: ${nonce}`,
    `Issued: ${new Date(nowSec * 1000).toISOString()}`,
    `Expires: ${new Date(expiresAt * 1000).toISOString()}`,
  ].join('\n');

  await env.DB.batch([
    env.DB.prepare('DELETE FROM admin_challenges WHERE expires_at < ?').bind(nowSec),
    env.DB.prepare(
      'INSERT INTO admin_challenges (nonce_hash, message, origin, used, expires_at, created_at) VALUES (?, ?, ?, 0, ?, ?)',
    ).bind(nonceHash, message, expectedOrigin, expiresAt, nowSec),
  ]);

  return jsonResponse({ nonce, message, expiresAt });
}

export async function loginAdmin(req: Request, env: Env): Promise<Response> {
  if (!isAuthConfigured(env)) {
    return errorResponse(503, 'Admin wallet authentication is not configured');
  }

  const perClient = await checkRateLimit(env, req, 'admin-login', 8, 900);
  if (!perClient.allowed) {
    await recordAudit(env.DB, {
      event: 'ADMIN_LOGIN_RATE_LIMIT',
      outcome: 'warn',
      details: { scope: 'client' },
    });
    return errorResponse(429, 'Too many authentication attempts', {
      'Retry-After': String(perClient.retryAfterSec),
    });
  }

  const body = await parseJsonBody<{ publicKey?: string; signature?: string; nonce?: string }>(req, 4096);
  if (
    !body ||
    typeof body.publicKey !== 'string' ||
    typeof body.signature !== 'string' ||
    typeof body.nonce !== 'string'
  ) {
    return errorResponse(400, 'publicKey, signature, and nonce are required');
  }

  const pubkey = body.publicKey.trim();
  const nonce = body.nonce.trim();
  const sigBytes = decodeSignature(body.signature);

  if (!isValidSolanaPubkey(pubkey) || !sigBytes || !/^[0-9a-f]{48}$/.test(nonce)) {
    await recordAudit(env.DB, {
      event: 'ADMIN_WALLET_LOGIN_FAILED',
      outcome: 'reject',
      details: { reason: 'Malformed wallet login payload' },
    });
    return errorResponse(401, 'Unauthorized wallet or signature');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const reqOrigin = new URL(req.url).origin;
  const expectedOrigin = env.ALLOWED_ORIGIN?.trim() || reqOrigin;
  const nonceHash = await sha256Hex(nonce);

  const challenge = await env.DB.prepare(
    'SELECT nonce_hash, message, origin, used, expires_at FROM admin_challenges WHERE nonce_hash = ?',
  )
    .bind(nonceHash)
    .first<{
      nonce_hash: string;
      message: string;
      origin: string;
      used: number;
      expires_at: number;
    }>();

  if (!challenge) {
    await recordAudit(env.DB, {
      event: 'ADMIN_WALLET_LOGIN_FAILED',
      outcome: 'reject',
      details: { reason: 'Challenge not found' },
    });
    return errorResponse(401, 'Unauthorized wallet or signature');
  }

  // Atomically mark challenge as consumed so signed messages cannot be replayed.
  const consumeRes = await env.DB.prepare(
    'UPDATE admin_challenges SET used = 1 WHERE nonce_hash = ? AND used = 0 AND origin = ? AND expires_at > ?',
  )
    .bind(nonceHash, expectedOrigin, nowSec)
    .run();

  if (!consumeRes.meta?.changes || consumeRes.meta.changes < 1) {
    await recordAudit(env.DB, {
      event: 'ADMIN_CHALLENGE_REPLAY_BLOCKED',
      outcome: 'reject',
      details: { expired: challenge.expires_at <= nowSec, alreadyUsed: challenge.used === 1 },
    });
    return errorResponse(401, 'Challenge expired or already used');
  }

  const walletMatches = timingSafeEqualText(pubkey, env.ADMIN_WALLET_PUBKEY.trim());
  const sigValid = await verifyEd25519Signature(pubkey, challenge.message, sigBytes);

  if (!walletMatches || !sigValid) {
    await recordAudit(env.DB, {
      event: 'ADMIN_WALLET_LOGIN_FAILED',
      outcome: 'reject',
      details: { walletMatches, sigValid },
    });
    return errorResponse(401, 'Unauthorized wallet or signature');
  }

  await env.DB.batch([
    env.DB.prepare('DELETE FROM admin_challenges WHERE expires_at < ?').bind(nowSec - 300),
    env.DB.prepare('DELETE FROM admin_sessions WHERE expires_at < ?').bind(nowSec),
  ]);

  const rawSessionId = randomId('sid_');
  const idHash = await sha256Hex(rawSessionId);
  const csrfToken = randomId('csrf_');
  const expiresAt = nowSec + SESSION_TTL_SEC;

  await env.DB.prepare(
    'INSERT INTO admin_sessions (id_hash, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?)',
  )
    .bind(idHash, csrfToken, expiresAt, nowSec)
    .run();

  const signedCookie = await signToken({ sid: rawSessionId, exp: expiresAt }, env.SESSION_HMAC_SECRET);

  await recordAudit(env.DB, {
    event: 'ADMIN_WALLET_LOGIN_OK',
    outcome: 'ok',
    details: { expiresAt },
  });

  return jsonResponse(
    { authenticated: true, csrfToken, expiresAt, wallet: env.ADMIN_WALLET_PUBKEY.trim() },
    200,
    { 'Set-Cookie': buildSessionCookie(req, signedCookie, SESSION_TTL_SEC) },
  );
}

export async function requireAdmin(
  req: Request,
  env: Env,
): Promise<{ ok: true; idHash: string; csrfToken: string; expiresAt: number } | { ok: false; response: Response }> {
  if (!isAuthConfigured(env)) {
    return { ok: false, response: errorResponse(503, 'Admin wallet authentication is not configured') };
  }

  const cookies = parseCookies(req.headers.get('Cookie'));
  const rawCookie = cookies[getCookieName(req)] || cookies['__Host-0xkit_admin'] || cookies['0xkit_admin'];
  if (!rawCookie) {
    return { ok: false, response: errorResponse(401, 'Authentication required') };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const payload = await verifyToken<SessionTokenPayload>(rawCookie, env.SESSION_HMAC_SECRET, nowSec);
  if (!payload || typeof payload.sid !== 'string') {
    return { ok: false, response: errorResponse(401, 'Session expired or invalid') };
  }

  const idHash = await sha256Hex(payload.sid);
  const row = await env.DB.prepare(
    'SELECT id_hash, csrf_token, expires_at FROM admin_sessions WHERE id_hash = ? AND expires_at > ?',
  )
    .bind(idHash, nowSec)
    .first<{ id_hash: string; csrf_token: string; expires_at: number }>();

  if (!row) {
    return { ok: false, response: errorResponse(401, 'Session expired or revoked') };
  }

  const method = req.method.toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    const providedCsrf = req.headers.get('X-CSRF-Token') || '';
    if (!timingSafeEqualText(providedCsrf, row.csrf_token)) {
      return { ok: false, response: errorResponse(403, 'Invalid CSRF token') };
    }
  }

  return {
    ok: true,
    idHash: row.id_hash,
    csrfToken: row.csrf_token,
    expiresAt: row.expires_at,
  };
}

export async function logoutAdmin(req: Request, env: Env): Promise<Response> {
  const cookies = parseCookies(req.headers.get('Cookie'));
  const rawCookie = cookies[getCookieName(req)] || cookies['__Host-0xkit_admin'] || cookies['0xkit_admin'];
  if (rawCookie && env.SESSION_HMAC_SECRET) {
    const payload = await verifyToken<SessionTokenPayload>(rawCookie, env.SESSION_HMAC_SECRET, 0);
    if (payload && typeof payload.sid === 'string') {
      const idHash = await sha256Hex(payload.sid);
      await env.DB.prepare('DELETE FROM admin_sessions WHERE id_hash = ?').bind(idHash).run();
    }
  }
  return jsonResponse(
    { authenticated: false },
    200,
    { 'Set-Cookie': buildSessionCookie(req, '', 0) },
  );
}
