import {
  decryptBytes,
  decryptText,
  generateReferenceKey,
  isValidSolanaPubkey,
  randomId,
  sha256Hex,
  signToken,
  timingSafeEqualText,
  verifyToken,
} from '../crypto.ts';
import {
  checkRateLimit,
  errorResponse,
  jsonResponse,
  parseJsonBody,
  sanitizeFilename,
  SECURITY_HEADERS,
} from '../security.ts';
import {
  auditSolanaPayment,
  buildSolanaPayUrl,
  formatAtomicAmount,
  recordAudit,
  resolveMintForToken,
} from '../solana.ts';
import type {
  Env,
  KitPublic,
  KitRow,
  OrderRow,
  RpcFetch,
  StableToken,
} from '../types.ts';

const MAX_DOWNLOADS_PER_ORDER = 10;
const DOWNLOAD_TOKEN_TTL_SEC = 900;

interface DownloadTokenPayload {
  oid: string;
  kid: string;
  exp: number;
}

function parseAcceptedTokens(raw: string): StableToken[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter((s): s is StableToken => s === 'USDC' || s === 'USDT');
}

function parseStackTags(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x) => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

export function toKitPublic(row: KitRow): KitPublic {
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    summary: row.summary,
    version: row.version,
    stackTags: parseStackTags(row.stack_tags),
    licenseNote: row.license_note,
    priceAtomic: row.price_atomic,
    priceDisplay: formatAtomicAmount(row.price_atomic),
    acceptedTokens: parseAcceptedTokens(row.accepted_tokens),
    stock: row.stock,
    inStock: row.stock === null || row.stock > 0,
    deliveryMode: row.delivery_mode,
    hasArchive: row.archive_chunk_count > 0 && row.archive_size > 0,
    hasPayload: Boolean(row.delivery_payload_enc),
    archiveFilename: row.archive_filename,
    archiveSize: row.archive_size,
    archiveSha256: row.archive_sha256,
  };
}

export async function listPublicKits(env: Env): Promise<Response> {
  const { results } = await env.DB.prepare(
    `SELECT * FROM kits WHERE active = 1 ORDER BY created_at DESC`,
  ).all<KitRow>();
  return jsonResponse({
    kits: (results || []).map(toKitPublic),
    network: env.SOLANA_NETWORK || 'mainnet-beta',
  });
}

export async function getPublicKit(env: Env, slug: string): Promise<Response> {
  const row = await env.DB.prepare(
    `SELECT * FROM kits WHERE slug = ? AND active = 1`,
  )
    .bind(slug.toLowerCase())
    .first<KitRow>();
  if (!row) return errorResponse(404, 'Kit not found');
  return jsonResponse({ kit: toKitPublic(row) });
}

export async function createOrder(req: Request, env: Env): Promise<Response> {
  const rl = await checkRateLimit(env, req, 'order-create', 15, 600);
  if (!rl.allowed) {
    return errorResponse(429, 'Too many order requests', {
      'Retry-After': String(rl.retryAfterSec),
    });
  }

  if (!isValidSolanaPubkey(env.MERCHANT_WALLET || '')) {
    return errorResponse(503, 'Merchant Solana wallet is not configured');
  }

  const body = await parseJsonBody<{ kitId?: string; token?: string }>(req, 4096);
  if (!body || typeof body.kitId !== 'string' || (body.token !== 'USDC' && body.token !== 'USDT')) {
    return errorResponse(400, 'kitId and token (USDC or USDT) are required');
  }

  const kit = await env.DB.prepare(
    'SELECT * FROM kits WHERE (id = ? OR slug = ?) AND active = 1',
  )
    .bind(body.kitId, body.kitId)
    .first<KitRow>();

  if (!kit) {
    return errorResponse(404, 'Kit is unavailable');
  }

  const accepted = parseAcceptedTokens(kit.accepted_tokens);
  if (!accepted.includes(body.token)) {
    return errorResponse(400, `${body.token} is not enabled for this kit`);
  }

  if (kit.stock !== null && kit.stock <= 0) {
    return errorResponse(409, 'Kit is out of stock');
  }

  const mint = resolveMintForToken(env, body.token);
  if (!isValidSolanaPubkey(mint)) {
    return errorResponse(503, `Mint address for ${body.token} is not configured`);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const ttlSec = Math.max(300, Math.min(3600, Number.parseInt(env.ORDER_TTL_SECONDS || '900', 10) || 900));
  const expiresAt = nowSec + ttlSec;

  const orderId = randomId('ord_');
  const reference = generateReferenceKey();
  // Off-chain recovery key prevents public on-chain scrapers from claiming another buyer's kit.
  const claimToken = randomId('key_');
  const claimTokenHash = await sha256Hex(claimToken);

  await env.DB.prepare(
    `INSERT INTO orders (
      id, reference, claim_token_hash, kit_id, token, mint,
      amount_atomic, recipient, status, expires_at, download_count, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, 0, ?)`,
  )
    .bind(
      orderId,
      reference,
      claimTokenHash,
      kit.id,
      body.token,
      mint,
      kit.price_atomic,
      env.MERCHANT_WALLET,
      expiresAt,
      nowSec,
    )
    .run();

  const solanaPayUrl = buildSolanaPayUrl({
    recipient: env.MERCHANT_WALLET,
    amountAtomic: kit.price_atomic,
    mint,
    reference,
    label: '0xkit',
    message: `${kit.name} v${kit.version}`,
  });

  await recordAudit(env.DB, {
    orderId,
    reference,
    event: 'ORDER_CREATED',
    outcome: 'ok',
    details: {
      kitId: kit.id,
      token: body.token,
      amountAtomic: kit.price_atomic,
      expiresAt,
    },
  });

  return jsonResponse(
    {
      orderRef: reference,
      claimToken,
      kit: toKitPublic(kit),
      token: body.token,
      mint,
      recipient: env.MERCHANT_WALLET,
      amountAtomic: kit.price_atomic,
      amountDisplay: formatAtomicAmount(kit.price_atomic),
      solanaPayUrl,
      expiresAt,
      ttlSeconds: ttlSec,
    },
    201,
  );
}

async function issueDownloadBundle(
  env: Env,
  order: OrderRow,
  kit: KitRow,
): Promise<{
  downloadToken: string;
  expiresAt: number;
  deliveryMode: KitRow['delivery_mode'];
  hasArchive: boolean;
  hasPayload: boolean;
  archiveFilename: string | null;
  archiveSize: number;
  archiveSha256: string | null;
  licenseNote: string;
}> {
  const nowSec = Math.floor(Date.now() / 1000);
  const exp = nowSec + DOWNLOAD_TOKEN_TTL_SEC;
  const downloadToken = await signToken(
    { oid: order.id, kid: kit.id, exp },
    env.SESSION_HMAC_SECRET,
  );
  return {
    downloadToken,
    expiresAt: exp,
    deliveryMode: kit.delivery_mode,
    hasArchive: kit.archive_chunk_count > 0 && kit.archive_size > 0,
    hasPayload: Boolean(kit.delivery_payload_enc),
    archiveFilename: kit.archive_filename,
    archiveSize: kit.archive_size,
    archiveSha256: kit.archive_sha256,
    licenseNote: kit.license_note,
  };
}

async function settleAndIssueDownload(
  env: Env,
  order: OrderRow,
  suppliedSignature: string | undefined,
  rpcFetch?: RpcFetch,
): Promise<Response> {
  const kit = await env.DB.prepare('SELECT * FROM kits WHERE id = ?')
    .bind(order.kit_id)
    .first<KitRow>();
  if (!kit) {
    return errorResponse(404, 'Associated kit no longer exists');
  }

  if (order.status === 'paid') {
    if (!env.SESSION_HMAC_SECRET) {
      return errorResponse(503, 'Download signing secret not configured');
    }
    const bundle = await issueDownloadBundle(env, order, kit);
    return jsonResponse({
      status: 'paid',
      txSignature: order.tx_signature,
      verifiedSlot: order.verified_slot,
      ...bundle,
    });
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (order.status === 'expired' || (order.expires_at < nowSec - 180 && !suppliedSignature)) {
    if (order.status === 'pending') {
      await env.DB.prepare("UPDATE orders SET status = 'expired' WHERE id = ? AND status = 'pending'")
        .bind(order.id)
        .run();
    }
    await recordAudit(env.DB, {
      orderId: order.id,
      reference: order.reference,
      event: 'ORDER_EXPIRED',
      outcome: 'warn',
      details: { expiresAt: order.expires_at, nowSec },
    });
    return jsonResponse({ status: 'expired', code: 'ORDER_EXPIRED', reason: 'Payment window expired' }, 410);
  }

  const audit = await auditSolanaPayment({
    env,
    order,
    suppliedSignature,
    rpcFetch,
  });

  if (!audit.ok) {
    if (audit.pending) {
      return jsonResponse({
        status: 'pending',
        code: audit.code,
        reason: audit.reason,
      });
    }
    await recordAudit(env.DB, {
      orderId: order.id,
      reference: order.reference,
      txSignature: audit.txSignature,
      event: audit.code,
      outcome: 'reject',
      details: {
        observedAtomic: audit.observedAtomic,
        expectedAtomic: audit.expectedAtomic,
        reason: audit.reason,
      },
    });
    return jsonResponse(
      {
        status: 'rejected',
        code: audit.code,
        reason: audit.reason,
      },
      422,
    );
  }

  // Atomic settlement with UNIQUE index on tx_signature blocking transaction replay.
  let settledChanges = 0;
  try {
    const updateRes = await env.DB.prepare(
      `UPDATE orders
       SET status = 'paid', tx_signature = ?, verified_slot = ?, paid_at = ?
       WHERE id = ? AND status = 'pending'`,
    )
      .bind(audit.txSignature, audit.slot, nowSec, order.id)
      .run();
    settledChanges = updateRes.meta?.changes ?? 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/unique/i.test(msg)) {
      await recordAudit(env.DB, {
        orderId: order.id,
        reference: order.reference,
        txSignature: audit.txSignature,
        event: 'REPLAY_BLOCKED',
        outcome: 'reject',
        details: { reason: 'Transaction signature already settled on another order' },
      });
      return errorResponse(409, 'Transaction signature has already been claimed by another order');
    }
    throw err;
  }

  if (settledChanges === 0) {
    // Another concurrent verify call settled the order first; re-read and issue bundle.
    const refreshed = await env.DB.prepare('SELECT * FROM orders WHERE id = ?')
      .bind(order.id)
      .first<OrderRow>();
    if (refreshed && refreshed.status === 'paid') {
      const bundle = await issueDownloadBundle(env, refreshed, kit);
      return jsonResponse({
        status: 'paid',
        txSignature: refreshed.tx_signature,
        verifiedSlot: refreshed.verified_slot,
        ...bundle,
      });
    }
    return errorResponse(409, 'Order state changed during settlement');
  }

  if (kit.stock !== null) {
    await env.DB.prepare(
      `UPDATE kits
       SET stock = CASE WHEN stock IS NULL THEN NULL WHEN stock > 0 THEN stock - 1 ELSE 0 END,
           updated_at = ?
       WHERE id = ?`,
    )
      .bind(nowSec, kit.id)
      .run();
  }

  await recordAudit(env.DB, {
    orderId: order.id,
    reference: order.reference,
    txSignature: audit.txSignature,
    event: kit.stock === 0 ? 'SETTLED_AT_ZERO_STOCK' : 'VERIFIED_SETTLED',
    outcome: kit.stock === 0 ? 'warn' : 'ok',
    details: {
      observedAtomic: audit.observedAtomic,
      expectedAtomic: audit.expectedAtomic,
      slot: audit.slot,
    },
  });

  if (!env.SESSION_HMAC_SECRET) {
    return errorResponse(503, 'Download signing secret not configured');
  }

  const paidOrder: OrderRow = {
    ...order,
    status: 'paid',
    tx_signature: audit.txSignature,
    verified_slot: audit.slot,
    paid_at: nowSec,
  };
  const bundle = await issueDownloadBundle(env, paidOrder, kit);

  return jsonResponse({
    status: 'paid',
    txSignature: audit.txSignature,
    verifiedSlot: audit.slot,
    ...bundle,
  });
}

async function authorizeClaimToken(order: OrderRow, suppliedClaimToken: string | undefined): Promise<boolean> {
  if (!suppliedClaimToken || typeof suppliedClaimToken !== 'string') return false;
  const candidateHash = await sha256Hex(suppliedClaimToken.trim());
  return timingSafeEqualText(candidateHash, order.claim_token_hash);
}

export async function verifyOrder(
  req: Request,
  env: Env,
  reference: string,
  rpcFetch?: RpcFetch,
): Promise<Response> {
  const rl = await checkRateLimit(env, req, 'order-verify', 30, 300);
  if (!rl.allowed) {
    return errorResponse(429, 'Too many verification checks', {
      'Retry-After': String(rl.retryAfterSec),
    });
  }

  const body = await parseJsonBody<{ claimToken?: string; txSignature?: string }>(req, 4096);
  if (!body || typeof body.claimToken !== 'string') {
    return errorResponse(400, 'claimToken is required');
  }

  const order = await env.DB.prepare('SELECT * FROM orders WHERE reference = ?')
    .bind(reference.trim())
    .first<OrderRow>();
  if (!order) {
    return errorResponse(404, 'Order not found');
  }

  const authorized = await authorizeClaimToken(order, body.claimToken);
  if (!authorized) {
    await recordAudit(env.DB, {
      orderId: order.id,
      reference: order.reference,
      event: 'UNAUTHORIZED_VERIFY',
      outcome: 'reject',
      details: { reason: 'Invalid order claim token' },
    });
    return errorResponse(403, 'Invalid order recovery key');
  }

  return settleAndIssueDownload(env, order, body.txSignature, rpcFetch);
}

export async function recoverOrder(
  req: Request,
  env: Env,
  rpcFetch?: RpcFetch,
): Promise<Response> {
  const rl = await checkRateLimit(env, req, 'order-recover', 15, 600);
  if (!rl.allowed) {
    return errorResponse(429, 'Too many recovery attempts', {
      'Retry-After': String(rl.retryAfterSec),
    });
  }

  const body = await parseJsonBody<{ orderRef?: string; claimToken?: string; txSignature?: string }>(req, 4096);
  if (!body || typeof body.orderRef !== 'string' || typeof body.claimToken !== 'string') {
    return errorResponse(400, 'orderRef and claimToken are required');
  }

  const order = await env.DB.prepare('SELECT * FROM orders WHERE reference = ?')
    .bind(body.orderRef.trim())
    .first<OrderRow>();
  if (!order) {
    return errorResponse(404, 'Order not found');
  }

  const authorized = await authorizeClaimToken(order, body.claimToken);
  if (!authorized) {
    await recordAudit(env.DB, {
      orderId: order.id,
      reference: order.reference,
      event: 'UNAUTHORIZED_RECOVERY',
      outcome: 'reject',
      details: { reason: 'Invalid order claim token on recovery' },
    });
    return errorResponse(403, 'Invalid order reference or recovery key');
  }

  await recordAudit(env.DB, {
    orderId: order.id,
    reference: order.reference,
    txSignature: order.tx_signature || body.txSignature || null,
    event: 'ORDER_RECOVERY_ATTEMPT',
    outcome: 'ok',
    details: { currentStatus: order.status },
  });

  return settleAndIssueDownload(env, order, body.txSignature, rpcFetch);
}

export async function serveDownload(
  req: Request,
  env: Env,
  token: string,
): Promise<Response> {
  if (!env.SESSION_HMAC_SECRET || !env.DELIVERY_ENC_KEY) {
    return errorResponse(503, 'Delivery secrets are not configured');
  }

  const payload = await verifyToken<DownloadTokenPayload>(token, env.SESSION_HMAC_SECRET);
  if (!payload || typeof payload.oid !== 'string' || typeof payload.kid !== 'string') {
    return errorResponse(401, 'Download token expired or invalid');
  }

  const order = await env.DB.prepare('SELECT * FROM orders WHERE id = ? AND kit_id = ?')
    .bind(payload.oid, payload.kid)
    .first<OrderRow>();

  if (!order || order.status !== 'paid') {
    return errorResponse(403, 'Order is not settled');
  }

  if (order.download_count >= MAX_DOWNLOADS_PER_ORDER) {
    await recordAudit(env.DB, {
      orderId: order.id,
      reference: order.reference,
      event: 'DOWNLOAD_CAP_REACHED',
      outcome: 'warn',
      details: { downloadCount: order.download_count },
    });
    return errorResponse(429, 'Maximum download limit reached for this order');
  }

  const kit = await env.DB.prepare('SELECT * FROM kits WHERE id = ?')
    .bind(order.kit_id)
    .first<KitRow>();
  if (!kit) {
    return errorResponse(404, 'Kit not found');
  }

  const url = new URL(req.url);
  const part = url.searchParams.get('part') || (kit.archive_chunk_count > 0 ? 'archive' : 'payload');

  await env.DB.prepare('UPDATE orders SET download_count = download_count + 1 WHERE id = ?')
    .bind(order.id)
    .run();

  await recordAudit(env.DB, {
    orderId: order.id,
    reference: order.reference,
    txSignature: order.tx_signature,
    event: 'DOWNLOAD_SERVED',
    outcome: 'ok',
    details: { part, count: order.download_count + 1 },
  });

  if (part === 'payload') {
    const plainPayload = kit.delivery_payload_enc
      ? await decryptText(kit.delivery_payload_enc, env.DELIVERY_ENC_KEY)
      : '';
    return jsonResponse({
      kitName: kit.name,
      version: kit.version,
      licenseNote: kit.license_note,
      payload: plainPayload,
      hasArchive: kit.archive_chunk_count > 0 && kit.archive_size > 0,
      archiveFilename: kit.archive_filename,
      archiveSha256: kit.archive_sha256,
    });
  }

  if (part === 'archive') {
    if (kit.archive_chunk_count <= 0) {
      return errorResponse(404, 'No archive attached to this kit');
    }
    const { results } = await env.DB.prepare(
      'SELECT chunk_index, ciphertext FROM kit_file_chunks WHERE kit_id = ? ORDER BY chunk_index ASC',
    )
      .bind(kit.id)
      .all<{ chunk_index: number; ciphertext: string }>();

    if (!results || results.length !== kit.archive_chunk_count) {
      return errorResponse(500, 'Archive integrity mismatch');
    }

    const parts: Uint8Array[] = [];
    let totalLen = 0;
    for (const chunk of results) {
      const decrypted = await decryptBytes(chunk.ciphertext, env.DELIVERY_ENC_KEY);
      parts.push(decrypted);
      totalLen += decrypted.length;
    }

    const assembled = new Uint8Array(totalLen);
    let offset = 0;
    for (const chunkBytes of parts) {
      assembled.set(chunkBytes, offset);
      offset += chunkBytes.length;
    }

    const safeName = sanitizeFilename(kit.archive_filename, `${kit.slug}-v${kit.version}.zip`);
    const headers = new Headers({
      ...SECURITY_HEADERS,
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': `attachment; filename="${safeName}"`,
      'Content-Length': String(assembled.byteLength),
    });
    if (kit.archive_sha256) {
      headers.set('X-Archive-SHA256', kit.archive_sha256);
    }
    return new Response(assembled, { status: 200, headers });
  }

  return errorResponse(400, 'Invalid download part requested');
}
