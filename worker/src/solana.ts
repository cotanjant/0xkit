import { isValidSolanaPubkey, isValidSolanaSignature, randomId } from './crypto.ts';
import type {
  AuditOutcome,
  D1Database,
  Env,
  OrderRow,
  RpcFetch,
  SolanaRpcTransaction,
  SolanaTokenBalance,
  StableToken,
} from './types.ts';

export const STABLECOIN_DECIMALS = 6;

export function formatAtomicAmount(atomic: number | bigint, decimals = STABLECOIN_DECIMALS): string {
  const value = typeof atomic === 'bigint' ? atomic : BigInt(atomic);
  const base = 10n ** BigInt(decimals);
  const whole = value / base;
  const frac = value % base;
  if (frac === 0n) return whole.toString();
  const fracStr = frac.toString().padStart(decimals, '0').replace(/0+$/, '');
  return `${whole.toString()}.${fracStr}`;
}

export function resolveMintForToken(env: Env, token: StableToken): string {
  return token === 'USDC' ? env.USDC_MINT : env.USDT_MINT;
}

export function isAllowedMint(env: Env, mint: string): boolean {
  return mint === env.USDC_MINT || mint === env.USDT_MINT;
}

export function buildSolanaPayUrl(params: {
  recipient: string;
  amountAtomic: number | bigint;
  mint: string;
  reference: string;
  label?: string;
  message?: string;
}): string {
  const amount = formatAtomicAmount(params.amountAtomic);
  const q = new URLSearchParams();
  q.set('amount', amount);
  q.set('spl-token', params.mint);
  q.set('reference', params.reference);
  if (params.label) q.set('label', params.label);
  if (params.message) q.set('message', params.message);
  return `solana:${params.recipient}?${q.toString()}`;
}

export function createSolanaRpcFetch(rpcUrl: string, timeoutMs = 10000): RpcFetch {
  return async (method: string, params: unknown[]) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method,
          params,
        }),
        signal: controller.signal,
      });
      if (!res.ok) {
        throw new Error(`Solana RPC HTTP ${res.status}`);
      }
      const data = (await res.json()) as { result?: unknown; error?: { message?: string } };
      if (data.error) {
        throw new Error(data.error.message || 'Solana RPC error');
      }
      return data.result;
    } finally {
      clearTimeout(timer);
    }
  };
}

function extractAllAccountKeys(tx: SolanaRpcTransaction): Set<string> {
  const keys = new Set<string>();
  const msgKeys = tx.transaction?.message?.accountKeys || [];
  for (const item of msgKeys) {
    if (typeof item === 'string') {
      keys.add(item);
    } else if (item && typeof item.pubkey === 'string') {
      keys.add(item.pubkey);
    }
  }
  const loaded = tx.meta?.loadedAddresses;
  if (loaded) {
    for (const k of loaded.writable || []) keys.add(k);
    for (const k of loaded.readonly || []) keys.add(k);
  }
  return keys;
}

function sumMatchingTokenDelta(
  preBalances: SolanaTokenBalance[],
  postBalances: SolanaTokenBalance[],
  mint: string,
  recipient: string,
): { deltaAtomic: bigint; invalidDecimals: boolean } {
  const preMap = new Map<number, bigint>();
  let invalidDecimals = false;

  for (const entry of preBalances) {
    if (entry.mint !== mint || entry.owner !== recipient) continue;
    if (!entry.uiTokenAmount || entry.uiTokenAmount.decimals !== STABLECOIN_DECIMALS) {
      invalidDecimals = true;
      continue;
    }
    preMap.set(entry.accountIndex, BigInt(entry.uiTokenAmount.amount));
  }

  let deltaAtomic = 0n;
  for (const entry of postBalances) {
    if (entry.mint !== mint || entry.owner !== recipient) continue;
    if (!entry.uiTokenAmount || entry.uiTokenAmount.decimals !== STABLECOIN_DECIMALS) {
      invalidDecimals = true;
      continue;
    }
    const postAmt = BigInt(entry.uiTokenAmount.amount);
    const preAmt = preMap.get(entry.accountIndex) ?? 0n;
    if (postAmt > preAmt) {
      deltaAtomic += postAmt - preAmt;
    }
  }

  return { deltaAtomic, invalidDecimals };
}

export interface PaymentAuditResult {
  ok: boolean;
  pending?: boolean;
  code: string;
  txSignature: string | null;
  slot: number | null;
  observedAtomic: string;
  expectedAtomic: string;
  reason: string;
}

export async function auditSolanaPayment(params: {
  env: Env;
  order: OrderRow;
  suppliedSignature?: string;
  rpcFetch?: RpcFetch;
}): Promise<PaymentAuditResult> {
  const { env, order, suppliedSignature } = params;
  const expectedAtomic = BigInt(order.amount_atomic);
  const expectedStr = expectedAtomic.toString();

  if (!isAllowedMint(env, order.mint) || !isValidSolanaPubkey(order.recipient)) {
    return {
      ok: false,
      code: 'INVALID_ORDER_CONFIG',
      txSignature: null,
      slot: null,
      observedAtomic: '0',
      expectedAtomic: expectedStr,
      reason: 'Order mint or merchant recipient failed validation',
    };
  }

  const commitment = env.SOLANA_COMMITMENT || 'confirmed';
  const rpc = params.rpcFetch || createSolanaRpcFetch(env.SOLANA_RPC_URL || 'https://api.mainnet-beta.solana.com');

  let candidates: string[] = [];
  if (suppliedSignature) {
    const cleanSig = suppliedSignature.trim();
    if (!isValidSolanaSignature(cleanSig)) {
      return {
        ok: false,
        code: 'INVALID_SIGNATURE_FORMAT',
        txSignature: cleanSig,
        slot: null,
        observedAtomic: '0',
        expectedAtomic: expectedStr,
        reason: 'Supplied signature is not a valid 64-byte Base58 Solana signature',
      };
    }
    candidates = [cleanSig];
  } else {
    const sigInfos = (await rpc('getSignaturesForAddress', [
      order.reference,
      { limit: 10, commitment },
    ])) as Array<{ signature: string; err: unknown }> | null;

    if (!Array.isArray(sigInfos) || sigInfos.length === 0) {
      return {
        ok: false,
        pending: true,
        code: 'AWAITING_TX',
        txSignature: null,
        slot: null,
        observedAtomic: '0',
        expectedAtomic: expectedStr,
        reason: 'No confirmed transaction referencing this order yet',
      };
    }

    candidates = sigInfos.filter((s) => s && s.err === null && typeof s.signature === 'string').map((s) => s.signature);
    if (candidates.length === 0) {
      return {
        ok: false,
        code: 'TX_FAILED',
        txSignature: sigInfos[0]?.signature ?? null,
        slot: null,
        observedAtomic: '0',
        expectedAtomic: expectedStr,
        reason: 'Referenced transaction failed on-chain',
      };
    }
  }

  let lastRejection: PaymentAuditResult | null = null;

  for (const sig of candidates) {
    const tx = (await rpc('getTransaction', [
      sig,
      { encoding: 'jsonParsed', maxSupportedTransactionVersion: 0, commitment },
    ])) as SolanaRpcTransaction | null;

    if (!tx) {
      lastRejection = {
        ok: false,
        pending: Boolean(suppliedSignature),
        code: 'TX_NOT_CONFIRMED',
        txSignature: sig,
        slot: null,
        observedAtomic: '0',
        expectedAtomic: expectedStr,
        reason: 'Transaction not yet confirmed at required commitment level',
      };
      continue;
    }

    if (!tx.meta || tx.meta.err !== null) {
      lastRejection = {
        ok: false,
        code: 'TX_FAILED',
        txSignature: sig,
        slot: tx.slot ?? null,
        observedAtomic: '0',
        expectedAtomic: expectedStr,
        reason: 'On-chain transaction execution failed',
      };
      continue;
    }

    if (typeof tx.blockTime === 'number') {
      if (tx.blockTime < order.created_at - 60 || tx.blockTime > order.expires_at + 180) {
        lastRejection = {
          ok: false,
          code: 'TX_OUTSIDE_WINDOW',
          txSignature: sig,
          slot: tx.slot ?? null,
          observedAtomic: '0',
          expectedAtomic: expectedStr,
          reason: 'Transaction timestamp falls outside the order payment window',
        };
        continue;
      }
    }

    const keys = extractAllAccountKeys(tx);
    if (!keys.has(order.reference)) {
      lastRejection = {
        ok: false,
        code: 'MISSING_REFERENCE',
        txSignature: sig,
        slot: tx.slot ?? null,
        observedAtomic: '0',
        expectedAtomic: expectedStr,
        reason: 'Transaction does not include the order reference public key',
      };
      continue;
    }

    const { deltaAtomic, invalidDecimals } = sumMatchingTokenDelta(
      tx.meta.preTokenBalances || [],
      tx.meta.postTokenBalances || [],
      order.mint,
      order.recipient,
    );

    if (invalidDecimals && deltaAtomic === 0n) {
      lastRejection = {
        ok: false,
        code: 'INVALID_DECIMALS',
        txSignature: sig,
        slot: tx.slot ?? null,
        observedAtomic: '0',
        expectedAtomic: expectedStr,
        reason: 'Token decimals do not match 6-decimal SPL stablecoin configuration',
      };
      continue;
    }

    if (deltaAtomic === 0n) {
      lastRejection = {
        ok: false,
        code: 'WRONG_RECIPIENT_OR_MINT',
        txSignature: sig,
        slot: tx.slot ?? null,
        observedAtomic: '0',
        expectedAtomic: expectedStr,
        reason: 'No positive balance delta for the expected mint and merchant wallet',
      };
      continue;
    }

    if (deltaAtomic < expectedAtomic) {
      lastRejection = {
        ok: false,
        code: 'UNDERPAID',
        txSignature: sig,
        slot: tx.slot ?? null,
        observedAtomic: deltaAtomic.toString(),
        expectedAtomic: expectedStr,
        reason: `Received ${formatAtomicAmount(deltaAtomic)} ${order.token}, expected ${formatAtomicAmount(expectedAtomic)} ${order.token}`,
      };
      continue;
    }

    return {
      ok: true,
      code: 'VERIFIED_SETTLED',
      txSignature: sig,
      slot: tx.slot ?? null,
      observedAtomic: deltaAtomic.toString(),
      expectedAtomic: expectedStr,
      reason: 'On-chain mint, recipient, reference, window, and atomic amount verified',
    };
  }

  return (
    lastRejection || {
      ok: false,
      pending: true,
      code: 'AWAITING_TX',
      txSignature: null,
      slot: null,
      observedAtomic: '0',
      expectedAtomic: expectedStr,
      reason: 'Awaiting confirmed payment transaction',
    }
  );
}

export async function recordAudit(
  db: D1Database,
  entry: {
    orderId?: string | null;
    reference?: string | null;
    txSignature?: string | null;
    event: string;
    outcome: AuditOutcome;
    details: Record<string, unknown>;
  },
): Promise<void> {
  const nowSec = Math.floor(Date.now() / 1000);
  await db
    .prepare(
      `INSERT INTO payment_audits (id, order_id, reference, tx_signature, event, outcome, details_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      randomId('aud_'),
      entry.orderId ?? null,
      entry.reference ?? null,
      entry.txSignature ?? null,
      entry.event,
      entry.outcome,
      JSON.stringify(entry.details),
      nowSec,
    )
    .run();
}
