import { hmacSha256, toHex } from './crypto.ts';
import type { DeliveryMode, Env, StableToken } from './types.ts';

const encoder = new TextEncoder();

export const MAX_ARCHIVE_BYTES = 4 * 1024 * 1024;
export const ARCHIVE_CHUNK_BYTES = 256 * 1024;

export const SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
  'Cache-Control': 'no-store, private',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
};

export function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  const headers = new Headers({
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    ...extraHeaders,
  });
  return new Response(JSON.stringify(body), { status, headers });
}

export function errorResponse(
  status: number,
  message: string,
  extraHeaders: Record<string, string> = {},
): Response {
  return jsonResponse({ error: message }, status, extraHeaders);
}

export function assertSameOrigin(req: Request, env: Env, requireAdminHeader = false): string | null {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return null;
  }

  if (requireAdminHeader && req.headers.get('X-Requested-With') !== '0xkit-admin') {
    return 'Missing required security header';
  }

  const reqUrl = new URL(req.url);
  const expectedOrigin = env.ALLOWED_ORIGIN?.trim() || reqUrl.origin;
  const originHeader = req.headers.get('Origin');
  const refererHeader = req.headers.get('Referer');

  if (originHeader) {
    if (originHeader !== expectedOrigin) {
      return 'Origin mismatch';
    }
    return null;
  }

  if (requireAdminHeader) {
    return 'Missing Origin header';
  }

  if (refererHeader) {
    try {
      const refOrigin = new URL(refererHeader).origin;
      if (refOrigin !== expectedOrigin) return 'Referer origin mismatch';
    } catch {
      return 'Invalid Referer header';
    }
  }
  return null;
}

export async function checkRateLimit(
  env: Env,
  req: Request,
  bucket: string,
  limit: number,
  windowSec: number,
): Promise<{ allowed: boolean; retryAfterSec: number }> {
  const nowSec = Math.floor(Date.now() / 1000);
  const windowSlot = Math.floor(nowSec / windowSec);
  const resetAt = (windowSlot + 1) * windowSec;

  const clientIp = req.headers.get('cf-connecting-ip') || 'anon';
  const salt = env.RATE_LIMIT_SALT || '0xkit-dev-rate-salt';
  const digest = await hmacSha256(
    encoder.encode(salt),
    encoder.encode(`${bucket}:${windowSlot}:${clientIp}`),
  );
  // Store only salted HMAC digest prefix; never store raw client IP addresses in D1.
  const bucketKey = `${bucket}:${toHex(digest.subarray(0, 16))}`;

  await env.DB.prepare(
    `INSERT INTO rate_limits (bucket_key, count, reset_at)
     VALUES (?, 1, ?)
     ON CONFLICT(bucket_key) DO UPDATE SET
       count = CASE WHEN rate_limits.reset_at <= ? THEN 1 ELSE rate_limits.count + 1 END,
       reset_at = CASE WHEN rate_limits.reset_at <= ? THEN ? ELSE rate_limits.reset_at END`,
  )
    .bind(bucketKey, resetAt, nowSec, nowSec, resetAt)
    .run();

  const row = await env.DB.prepare(
    'SELECT count, reset_at FROM rate_limits WHERE bucket_key = ?',
  )
    .bind(bucketKey)
    .first<{ count: number; reset_at: number }>();

  // Opportunistic cleanup of expired buckets (~5% of calls)
  if ((nowSec % 20) === 0) {
    await env.DB.prepare('DELETE FROM rate_limits WHERE reset_at < ?').bind(nowSec - 60).run();
  }

  const count = row?.count ?? 1;
  const retryAfterSec = Math.max(1, (row?.reset_at ?? resetAt) - nowSec);
  return { allowed: count <= limit, retryAfterSec };
}

export async function parseJsonBody<T>(req: Request, maxBytes = 64 * 1024): Promise<T | null> {
  const contentLength = req.headers.get('content-length');
  if (contentLength && Number.parseInt(contentLength, 10) > maxBytes) {
    return null;
  }
  try {
    const raw = await req.text();
    if (raw.length > maxBytes) return null;
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export function sanitizeFilename(name: string | null | undefined, fallback = 'kit-bundle.zip'): string {
  const raw = (name || '').split(/[/\\]/).pop() || '';
  const cleaned = raw.replace(/[^a-zA-Z0-9._-]/g, '-').replace(/^-+/, '').slice(0, 80);
  return cleaned || fallback;
}

export function validateKitInput(input: Record<string, unknown>, partial = false): {
  ok: true;
  data: {
    slug?: string;
    name?: string;
    summary?: string;
    version?: string;
    stackTags?: string[];
    licenseNote?: string;
    priceAtomic?: number;
    acceptedTokens?: StableToken[];
    stock?: number | null;
    active?: number;
    deliveryMode?: DeliveryMode;
    deliveryPayload?: string | null;
  };
} | { ok: false; error: string } {
  const data: {
    slug?: string;
    name?: string;
    summary?: string;
    version?: string;
    stackTags?: string[];
    licenseNote?: string;
    priceAtomic?: number;
    acceptedTokens?: StableToken[];
    stock?: number | null;
    active?: number;
    deliveryMode?: DeliveryMode;
    deliveryPayload?: string | null;
  } = {};

  if (!partial || 'slug' in input) {
    const slug = typeof input.slug === 'string' ? input.slug.trim().toLowerCase() : '';
    if (!/^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/.test(slug)) {
      return { ok: false, error: 'Slug must be 3-64 lowercase alphanumeric or hyphen characters' };
    }
    data.slug = slug;
  }

  if (!partial || 'name' in input) {
    const name = typeof input.name === 'string' ? input.name.trim() : '';
    if (name.length < 2 || name.length > 80) {
      return { ok: false, error: 'Name must be 2-80 characters' };
    }
    data.name = name;
  }

  if (!partial || 'summary' in input) {
    const summary = typeof input.summary === 'string' ? input.summary.trim() : '';
    if (summary.length < 10 || summary.length > 280) {
      return { ok: false, error: 'Summary must be 10-280 characters' };
    }
    data.summary = summary;
  }

  if ('version' in input) {
    const version = typeof input.version === 'string' ? input.version.trim() : '';
    if (!/^[a-zA-Z0-9._-]{1,24}$/.test(version)) {
      return { ok: false, error: 'Version must be 1-24 safe characters' };
    }
    data.version = version;
  } else if (!partial) {
    data.version = '1.0.0';
  }

  if ('stackTags' in input) {
    if (!Array.isArray(input.stackTags) || input.stackTags.length > 8) {
      return { ok: false, error: 'stackTags must be an array of up to 8 tags' };
    }
    const tags = input.stackTags
      .map((t) => (typeof t === 'string' ? t.trim() : ''))
      .filter((t) => t.length >= 1 && t.length <= 32);
    data.stackTags = tags;
  } else if (!partial) {
    data.stackTags = [];
  }

  if ('licenseNote' in input) {
    const note = typeof input.licenseNote === 'string' ? input.licenseNote.trim() : '';
    if (note.length < 5 || note.length > 240) {
      return { ok: false, error: 'licenseNote must be 5-240 characters' };
    }
    data.licenseNote = note;
  } else if (!partial) {
    data.licenseNote = 'Single buyer license, delivered as-is, all sales final.';
  }

  if (!partial || 'priceAtomic' in input) {
    const raw = input.priceAtomic;
    if (typeof raw !== 'number' || !Number.isInteger(raw) || raw < 10000 || raw > 100_000_000_000) {
      return { ok: false, error: 'priceAtomic must be an integer between 10000 (0.01) and 100000000000' };
    }
    data.priceAtomic = raw;
  }

  if (!partial || 'acceptedTokens' in input) {
    const tokens = Array.isArray(input.acceptedTokens) ? input.acceptedTokens : [];
    const valid = Array.from(
      new Set(tokens.filter((t): t is StableToken => t === 'USDC' || t === 'USDT')),
    );
    if (valid.length === 0) {
      return { ok: false, error: 'acceptedTokens must include USDC and/or USDT' };
    }
    data.acceptedTokens = valid;
  }

  if ('stock' in input) {
    if (input.stock === null || input.stock === undefined || input.stock === '') {
      data.stock = null;
    } else if (typeof input.stock === 'number' && Number.isInteger(input.stock) && input.stock >= 0 && input.stock <= 1_000_000) {
      data.stock = input.stock;
    } else {
      return { ok: false, error: 'stock must be null (unlimited) or a non-negative integer' };
    }
  } else if (!partial) {
    data.stock = null;
  }

  if ('active' in input) {
    data.active = input.active ? 1 : 0;
  } else if (!partial) {
    data.active = 1;
  }

  if ('deliveryMode' in input) {
    if (input.deliveryMode !== 'archive' && input.deliveryMode !== 'payload' && input.deliveryMode !== 'both') {
      return { ok: false, error: 'deliveryMode must be archive, payload, or both' };
    }
    data.deliveryMode = input.deliveryMode;
  } else if (!partial) {
    data.deliveryMode = 'payload';
  }

  if ('deliveryPayload' in input) {
    if (input.deliveryPayload === null || input.deliveryPayload === '') {
      data.deliveryPayload = null;
    } else if (typeof input.deliveryPayload === 'string' && input.deliveryPayload.length <= 16_000) {
      data.deliveryPayload = input.deliveryPayload;
    } else {
      return { ok: false, error: 'deliveryPayload must be a string up to 16000 characters' };
    }
  }

  return { ok: true, data };
}
