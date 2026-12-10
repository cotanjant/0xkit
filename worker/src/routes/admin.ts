import { requireAdmin } from '../auth.ts';
import {
  decryptText,
  encryptBytes,
  encryptText,
  randomId,
  sha256Hex,
} from '../crypto.ts';
import {
  ARCHIVE_CHUNK_BYTES,
  errorResponse,
  jsonResponse,
  MAX_ARCHIVE_BYTES,
  parseJsonBody,
  sanitizeFilename,
  validateKitInput,
} from '../security.ts';
import { formatAtomicAmount, recordAudit } from '../solana.ts';
import type { Env, KitRow, OrderRow } from '../types.ts';

function toKitAdmin(row: KitRow, decryptedPayload: string | null) {
  let stackTags: string[] = [];
  try {
    const parsed = JSON.parse(row.stack_tags);
    if (Array.isArray(parsed)) stackTags = parsed;
  } catch {
    stackTags = [];
  }

  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    summary: row.summary,
    version: row.version,
    stackTags,
    licenseNote: row.license_note,
    priceAtomic: row.price_atomic,
    priceDisplay: formatAtomicAmount(row.price_atomic),
    acceptedTokens: row.accepted_tokens.split(',').filter(Boolean),
    stock: row.stock,
    active: row.active === 1,
    deliveryMode: row.delivery_mode,
    deliveryPayload: decryptedPayload ?? '',
    hasArchive: row.archive_chunk_count > 0 && row.archive_size > 0,
    archiveFilename: row.archive_filename,
    archiveSize: row.archive_size,
    archiveSha256: row.archive_sha256,
    archiveChunkCount: row.archive_chunk_count,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export async function adminSessionStatus(req: Request, env: Env): Promise<Response> {
  const auth = await requireAdmin(req, env);
  if (!auth.ok) return auth.response;
  return jsonResponse({
    authenticated: true,
    csrfToken: auth.csrfToken,
    expiresAt: auth.expiresAt,
    wallet: env.ADMIN_WALLET_PUBKEY,
  });
}

export async function adminListKits(req: Request, env: Env): Promise<Response> {
  const auth = await requireAdmin(req, env);
  if (!auth.ok) return auth.response;

  const { results } = await env.DB.prepare('SELECT * FROM kits ORDER BY created_at DESC').all<KitRow>();
  const kits = [];
  for (const row of results || []) {
    let payload: string | null = null;
    if (row.delivery_payload_enc && env.DELIVERY_ENC_KEY) {
      try {
        payload = await decryptText(row.delivery_payload_enc, env.DELIVERY_ENC_KEY);
      } catch {
        payload = '[decryption error]';
      }
    }
    kits.push(toKitAdmin(row, payload));
  }
  return jsonResponse({ kits });
}

export async function adminCreateKit(req: Request, env: Env): Promise<Response> {
  const auth = await requireAdmin(req, env);
  if (!auth.ok) return auth.response;

  const raw = await parseJsonBody<Record<string, unknown>>(req, 64 * 1024);
  if (!raw) return errorResponse(400, 'Invalid JSON body');

  const validated = validateKitInput(raw, false);
  if (!validated.ok) return errorResponse(400, validated.error);

  const d = validated.data;
  const nowSec = Math.floor(Date.now() / 1000);
  const id = randomId('kit_');

  let encryptedPayload: string | null = null;
  if (d.deliveryPayload) {
    encryptedPayload = await encryptText(d.deliveryPayload, env.DELIVERY_ENC_KEY);
  }

  try {
    await env.DB.prepare(
      `INSERT INTO kits (
        id, slug, name, summary, version, stack_tags, license_note,
        price_atomic, accepted_tokens, stock, active, delivery_mode,
        delivery_payload_enc, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        id,
        d.slug!,
        d.name!,
        d.summary!,
        d.version || '1.0.0',
        JSON.stringify(d.stackTags || []),
        d.licenseNote || 'Single buyer license, delivered as-is, all sales final.',
        d.priceAtomic!,
        (d.acceptedTokens || ['USDC', 'USDT']).join(','),
        d.stock ?? null,
        d.active ?? 1,
        d.deliveryMode || 'payload',
        encryptedPayload,
        nowSec,
        nowSec,
      )
      .run();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/unique/i.test(msg)) {
      return errorResponse(409, 'A kit with this slug already exists');
    }
    throw err;
  }

  await recordAudit(env.DB, {
    event: 'ADMIN_KIT_CREATED',
    outcome: 'ok',
    details: { kitId: id, slug: d.slug, priceAtomic: d.priceAtomic },
  });

  const created = await env.DB.prepare('SELECT * FROM kits WHERE id = ?').bind(id).first<KitRow>();
  return jsonResponse({ kit: toKitAdmin(created!, d.deliveryPayload ?? null) }, 201);
}

export async function adminUpdateKit(req: Request, env: Env, kitId: string): Promise<Response> {
  const auth = await requireAdmin(req, env);
  if (!auth.ok) return auth.response;

  const existing = await env.DB.prepare('SELECT * FROM kits WHERE id = ?').bind(kitId).first<KitRow>();
  if (!existing) return errorResponse(404, 'Kit not found');

  const raw = await parseJsonBody<Record<string, unknown>>(req, 64 * 1024);
  if (!raw) return errorResponse(400, 'Invalid JSON body');

  const validated = validateKitInput(raw, true);
  if (!validated.ok) return errorResponse(400, validated.error);

  const d = validated.data;
  const nowSec = Math.floor(Date.now() / 1000);

  let nextPayloadEnc = existing.delivery_payload_enc;
  if ('deliveryPayload' in d) {
    nextPayloadEnc = d.deliveryPayload
      ? await encryptText(d.deliveryPayload, env.DELIVERY_ENC_KEY)
      : null;
  }

  try {
    await env.DB.prepare(
      `UPDATE kits SET
        slug = ?, name = ?, summary = ?, version = ?, stack_tags = ?,
        license_note = ?, price_atomic = ?, accepted_tokens = ?, stock = ?,
        active = ?, delivery_mode = ?, delivery_payload_enc = ?, updated_at = ?
       WHERE id = ?`,
    )
      .bind(
        d.slug ?? existing.slug,
        d.name ?? existing.name,
        d.summary ?? existing.summary,
        d.version ?? existing.version,
        d.stackTags ? JSON.stringify(d.stackTags) : existing.stack_tags,
        d.licenseNote ?? existing.license_note,
        d.priceAtomic ?? existing.price_atomic,
        d.acceptedTokens ? d.acceptedTokens.join(',') : existing.accepted_tokens,
        'stock' in d ? (d.stock ?? null) : existing.stock,
        'active' in d ? (d.active ?? existing.active) : existing.active,
        d.deliveryMode ?? existing.delivery_mode,
        nextPayloadEnc,
        nowSec,
        kitId,
      )
      .run();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/unique/i.test(msg)) {
      return errorResponse(409, 'A kit with this slug already exists');
    }
    throw err;
  }

  await recordAudit(env.DB, {
    event: 'ADMIN_KIT_UPDATED',
    outcome: 'ok',
    details: { kitId, fields: Object.keys(d) },
  });

  const updated = await env.DB.prepare('SELECT * FROM kits WHERE id = ?').bind(kitId).first<KitRow>();
  const plainPayload = updated?.delivery_payload_enc
    ? await decryptText(updated.delivery_payload_enc, env.DELIVERY_ENC_KEY)
    : null;
  return jsonResponse({ kit: toKitAdmin(updated!, plainPayload) });
}

export async function adminDeleteKit(req: Request, env: Env, kitId: string): Promise<Response> {
  const auth = await requireAdmin(req, env);
  if (!auth.ok) return auth.response;

  const existing = await env.DB.prepare('SELECT * FROM kits WHERE id = ?').bind(kitId).first<KitRow>();
  if (!existing) return errorResponse(404, 'Kit not found');

  const orderCount = await env.DB.prepare('SELECT COUNT(*) AS cnt FROM orders WHERE kit_id = ?')
    .bind(kitId)
    .first<{ cnt: number }>();

  if ((orderCount?.cnt ?? 0) > 0) {
    const nowSec = Math.floor(Date.now() / 1000);
    await env.DB.prepare('UPDATE kits SET active = 0, updated_at = ? WHERE id = ?')
      .bind(nowSec, kitId)
      .run();
    await recordAudit(env.DB, {
      event: 'ADMIN_KIT_ARCHIVED',
      outcome: 'ok',
      details: { kitId, existingOrders: orderCount?.cnt },
    });
    return jsonResponse({ deleted: false, archived: true });
  }

  await env.DB.batch([
    env.DB.prepare('DELETE FROM kit_file_chunks WHERE kit_id = ?').bind(kitId),
    env.DB.prepare('DELETE FROM kits WHERE id = ?').bind(kitId),
  ]);

  await recordAudit(env.DB, {
    event: 'ADMIN_KIT_DELETED',
    outcome: 'ok',
    details: { kitId },
  });

  return jsonResponse({ deleted: true, archived: false });
}

export async function adminUploadKitArchive(req: Request, env: Env, kitId: string): Promise<Response> {
  const auth = await requireAdmin(req, env);
  if (!auth.ok) return auth.response;

  const existing = await env.DB.prepare('SELECT * FROM kits WHERE id = ?').bind(kitId).first<KitRow>();
  if (!existing) return errorResponse(404, 'Kit not found');

  const contentLength = req.headers.get('content-length');
  if (contentLength && Number.parseInt(contentLength, 10) > MAX_ARCHIVE_BYTES) {
    return errorResponse(413, `Archive exceeds ${MAX_ARCHIVE_BYTES / (1024 * 1024)} MB D1 storage limit`);
  }

  const buf = new Uint8Array(await req.arrayBuffer());
  if (buf.byteLength === 0) {
    return errorResponse(400, 'Archive body is empty');
  }
  if (buf.byteLength > MAX_ARCHIVE_BYTES) {
    return errorResponse(413, `Archive exceeds ${MAX_ARCHIVE_BYTES / (1024 * 1024)} MB D1 storage limit`);
  }

  const filename = sanitizeFilename(req.headers.get('X-Filename'), `${existing.slug}-v${existing.version}.zip`);
  const sha256 = await sha256Hex(buf);
  const chunkCount = Math.ceil(buf.byteLength / ARCHIVE_CHUNK_BYTES);

  const stmts = [env.DB.prepare('DELETE FROM kit_file_chunks WHERE kit_id = ?').bind(kitId)];

  for (let i = 0; i < chunkCount; i += 1) {
    const start = i * ARCHIVE_CHUNK_BYTES;
    const end = Math.min(buf.byteLength, start + ARCHIVE_CHUNK_BYTES);
    const encryptedChunk = await encryptBytes(buf.subarray(start, end), env.DELIVERY_ENC_KEY);
    stmts.push(
      env.DB.prepare(
        'INSERT INTO kit_file_chunks (kit_id, chunk_index, ciphertext) VALUES (?, ?, ?)',
      ).bind(kitId, i, encryptedChunk),
    );
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const nextMode = existing.delivery_mode === 'payload' && existing.delivery_payload_enc ? 'both' : 'archive';
  stmts.push(
    env.DB.prepare(
      `UPDATE kits
       SET archive_filename = ?, archive_size = ?, archive_sha256 = ?,
           archive_chunk_count = ?, delivery_mode = ?, updated_at = ?
       WHERE id = ?`,
    ).bind(filename, buf.byteLength, sha256, chunkCount, nextMode, nowSec, kitId),
  );

  await env.DB.batch(stmts);

  await recordAudit(env.DB, {
    event: 'ADMIN_ARCHIVE_UPLOADED',
    outcome: 'ok',
    details: { kitId, filename, size: buf.byteLength, sha256, chunkCount },
  });

  return jsonResponse({
    kitId,
    archiveFilename: filename,
    archiveSize: buf.byteLength,
    archiveSha256: sha256,
    archiveChunkCount: chunkCount,
    deliveryMode: nextMode,
  });
}

export async function adminDeleteKitArchive(req: Request, env: Env, kitId: string): Promise<Response> {
  const auth = await requireAdmin(req, env);
  if (!auth.ok) return auth.response;

  const existing = await env.DB.prepare('SELECT * FROM kits WHERE id = ?').bind(kitId).first<KitRow>();
  if (!existing) return errorResponse(404, 'Kit not found');

  const nowSec = Math.floor(Date.now() / 1000);
  await env.DB.batch([
    env.DB.prepare('DELETE FROM kit_file_chunks WHERE kit_id = ?').bind(kitId),
    env.DB.prepare(
      `UPDATE kits
       SET archive_filename = NULL, archive_size = 0, archive_sha256 = NULL,
           archive_chunk_count = 0, delivery_mode = 'payload', updated_at = ?
       WHERE id = ?`,
    ).bind(nowSec, kitId),
  ]);

  return jsonResponse({ cleared: true });
}

export async function adminListOrders(req: Request, env: Env): Promise<Response> {
  const auth = await requireAdmin(req, env);
  if (!auth.ok) return auth.response;

  const { results } = await env.DB.prepare(
    `SELECT o.id, o.reference, o.kit_id, k.name AS kit_name, o.token, o.amount_atomic,
            o.status, o.tx_signature, o.verified_slot, o.paid_at, o.expires_at,
            o.download_count, o.created_at
     FROM orders o
     LEFT JOIN kits k ON k.id = o.kit_id
     ORDER BY o.created_at DESC
     LIMIT 100`,
  ).all<OrderRow & { kit_name?: string }>();

  return jsonResponse({
    orders: (results || []).map((o) => ({
      id: o.id,
      reference: o.reference,
      kitId: o.kit_id,
      kitName: o.kit_name || o.kit_id,
      token: o.token,
      amountAtomic: o.amount_atomic,
      amountDisplay: formatAtomicAmount(o.amount_atomic),
      status: o.status,
      txSignature: o.tx_signature,
      verifiedSlot: o.verified_slot,
      paidAt: o.paid_at,
      expiresAt: o.expires_at,
      downloadCount: o.download_count,
      createdAt: o.created_at,
    })),
  });
}

export async function adminListAudits(req: Request, env: Env): Promise<Response> {
  const auth = await requireAdmin(req, env);
  if (!auth.ok) return auth.response;

  const url = new URL(req.url);
  const outcome = url.searchParams.get('outcome');
  const validOutcome = outcome === 'ok' || outcome === 'reject' || outcome === 'warn' || outcome === 'error';

  const stmt = validOutcome
    ? env.DB.prepare(
        `SELECT id, order_id, reference, tx_signature, event, outcome, details_json, created_at
         FROM payment_audits WHERE outcome = ? ORDER BY created_at DESC LIMIT 150`,
      ).bind(outcome)
    : env.DB.prepare(
        `SELECT id, order_id, reference, tx_signature, event, outcome, details_json, created_at
         FROM payment_audits ORDER BY created_at DESC LIMIT 150`,
      );

  const { results } = await stmt.all<{
    id: string;
    order_id: string | null;
    reference: string | null;
    tx_signature: string | null;
    event: string;
    outcome: string;
    details_json: string;
    created_at: number;
  }>();

  return jsonResponse({
    audits: (results || []).map((a) => ({
      id: a.id,
      orderId: a.order_id,
      reference: a.reference,
      txSignature: a.tx_signature,
      event: a.event,
      outcome: a.outcome,
      details: (() => {
        try {
          return JSON.parse(a.details_json);
        } catch {
          return {};
        }
      })(),
      createdAt: a.created_at,
    })),
  });
}
