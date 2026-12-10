import test from 'node:test';
import assert from 'node:assert/strict';
import { base58Encode, generateReferenceKey, randomBytes } from '../worker/src/crypto.ts';
import { auditSolanaPayment, buildSolanaPayUrl, formatAtomicAmount } from '../worker/src/solana.ts';

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const USDT_MINT = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB';
const MERCHANT = '7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU';

const baseEnv = {
  DB: {},
  MERCHANT_WALLET: MERCHANT,
  USDC_MINT,
  USDT_MINT,
  SOLANA_COMMITMENT: 'confirmed',
};

function makeOrder(overrides = {}) {
  const now = 1_765_400_000;
  return {
    id: 'ord_test_1',
    reference: generateReferenceKey(),
    claim_token_hash: 'hash',
    kit_id: 'kit_1',
    token: 'USDC',
    mint: USDC_MINT,
    amount_atomic: 79_000_000,
    recipient: MERCHANT,
    status: 'pending',
    tx_signature: null,
    verified_slot: null,
    paid_at: null,
    expires_at: now + 900,
    download_count: 0,
    created_at: now,
    ...overrides,
  };
}

test('formatAtomicAmount and buildSolanaPayUrl format exact 6-decimal amounts without floats', () => {
  assert.equal(formatAtomicAmount(79_000_000), '79');
  assert.equal(formatAtomicAmount(79_500_000), '79.5');
  assert.equal(formatAtomicAmount(12_000_001), '12.000001');

  const ref = generateReferenceKey();
  const url = buildSolanaPayUrl({
    recipient: MERCHANT,
    amountAtomic: 129_250_000,
    mint: USDC_MINT,
    reference: ref,
    label: '0xkit',
    message: 'Solana Checkout Kit',
  });
  assert.ok(url.startsWith(`solana:${MERCHANT}?`));
  const parsed = new URL(url);
  assert.equal(parsed.searchParams.get('amount'), '129.25');
  assert.equal(parsed.searchParams.get('spl-token'), USDC_MINT);
  assert.equal(parsed.searchParams.get('reference'), ref);
});

test('auditSolanaPayment passes valid USDC payment and newly created USDT ATA', async () => {
  const orderUsdc = makeOrder();
  const sig1 = base58Encode(randomBytes(64));

  const res1 = await auditSolanaPayment({
    env: baseEnv,
    order: orderUsdc,
    rpcFetch: async (method) => {
      if (method === 'getSignaturesForAddress') return [{ signature: sig1, err: null }];
      if (method === 'getTransaction') {
        return {
          slot: 310_000_111,
          blockTime: orderUsdc.created_at + 12,
          meta: {
            err: null,
            preTokenBalances: [
              { accountIndex: 1, mint: USDC_MINT, owner: MERCHANT, uiTokenAmount: { amount: '10000000', decimals: 6 } },
            ],
            postTokenBalances: [
              { accountIndex: 1, mint: USDC_MINT, owner: MERCHANT, uiTokenAmount: { amount: '89000000', decimals: 6 } },
            ],
          },
          transaction: { message: { accountKeys: [{ pubkey: orderUsdc.reference }, { pubkey: MERCHANT }] } },
        };
      }
      return null;
    },
  });
  assert.equal(res1.ok, true);
  assert.equal(res1.code, 'VERIFIED_SETTLED');
  assert.equal(res1.observedAtomic, '79000000');

  // USDT transfer into a freshly created ATA (no preTokenBalances entry) + v0 loadedAddresses
  const orderUsdt = makeOrder({ token: 'USDT', mint: USDT_MINT, amount_atomic: 99_000_000 });
  const sig2 = base58Encode(randomBytes(64));
  const res2 = await auditSolanaPayment({
    env: baseEnv,
    order: orderUsdt,
    rpcFetch: async (method) => {
      if (method === 'getSignaturesForAddress') return [{ signature: sig2, err: null }];
      if (method === 'getTransaction') {
        return {
          slot: 310_000_222,
          blockTime: orderUsdt.created_at + 25,
          meta: {
            err: null,
            preTokenBalances: [],
            postTokenBalances: [
              { accountIndex: 2, mint: USDT_MINT, owner: MERCHANT, uiTokenAmount: { amount: '99000000', decimals: 6 } },
            ],
            loadedAddresses: { readonly: [orderUsdt.reference], writable: [] },
          },
          transaction: { message: { accountKeys: [MERCHANT] } },
        };
      }
      return null;
    },
  });
  assert.equal(res2.ok, true);
  assert.equal(res2.observedAtomic, '99000000');
});

test('auditSolanaPayment rejects failed tx, missing reference, wrong mint, wrong owner, underpayment, bad decimals, and outside window', async () => {
  const sig = base58Encode(randomBytes(64));

  const runCase = async (txOverride, orderOverride = {}) => {
    const order = makeOrder(orderOverride);
    return auditSolanaPayment({
      env: baseEnv,
      order,
      suppliedSignature: sig,
      rpcFetch: async (method) => {
        if (method === 'getTransaction') {
          return txOverride(order);
        }
        return null;
      },
    });
  };

  // 1. Failed tx
  const rErr = await runCase((o) => ({
    slot: 1,
    blockTime: o.created_at + 5,
    meta: { err: { InstructionError: [0, 'InsufficientFunds'] } },
    transaction: { message: { accountKeys: [o.reference] } },
  }));
  assert.equal(rErr.ok, false);
  assert.equal(rErr.code, 'TX_FAILED');

  // 2. Missing reference
  const rRef = await runCase((o) => ({
    slot: 1,
    blockTime: o.created_at + 5,
    meta: {
      err: null,
      preTokenBalances: [],
      postTokenBalances: [{ accountIndex: 1, mint: USDC_MINT, owner: MERCHANT, uiTokenAmount: { amount: '79000000', decimals: 6 } }],
    },
    transaction: { message: { accountKeys: [MERCHANT] } },
  }));
  assert.equal(rRef.ok, false);
  assert.equal(rRef.code, 'MISSING_REFERENCE');

  // 3. Wrong mint (USDT sent for USDC order)
  const rMint = await runCase((o) => ({
    slot: 1,
    blockTime: o.created_at + 5,
    meta: {
      err: null,
      preTokenBalances: [],
      postTokenBalances: [{ accountIndex: 1, mint: USDT_MINT, owner: MERCHANT, uiTokenAmount: { amount: '79000000', decimals: 6 } }],
    },
    transaction: { message: { accountKeys: [o.reference] } },
  }));
  assert.equal(rMint.ok, false);
  assert.equal(rMint.code, 'WRONG_RECIPIENT_OR_MINT');

  // 4. Wrong recipient owner
  const rOwner = await runCase((o) => ({
    slot: 1,
    blockTime: o.created_at + 5,
    meta: {
      err: null,
      preTokenBalances: [],
      postTokenBalances: [{ accountIndex: 1, mint: USDC_MINT, owner: generateReferenceKey(), uiTokenAmount: { amount: '79000000', decimals: 6 } }],
    },
    transaction: { message: { accountKeys: [o.reference] } },
  }));
  assert.equal(rOwner.ok, false);
  assert.equal(rOwner.code, 'WRONG_RECIPIENT_OR_MINT');

  // 5. Underpaid by 1 micro-unit
  const rUnder = await runCase((o) => ({
    slot: 1,
    blockTime: o.created_at + 5,
    meta: {
      err: null,
      preTokenBalances: [{ accountIndex: 1, mint: USDC_MINT, owner: MERCHANT, uiTokenAmount: { amount: '1000000', decimals: 6 } }],
      postTokenBalances: [{ accountIndex: 1, mint: USDC_MINT, owner: MERCHANT, uiTokenAmount: { amount: '79999999', decimals: 6 } }],
    },
    transaction: { message: { accountKeys: [o.reference] } },
  }));
  assert.equal(rUnder.ok, false);
  assert.equal(rUnder.code, 'UNDERPAID');
  assert.equal(rUnder.observedAtomic, '78999999');

  // 6. Invalid decimals
  const rDec = await runCase((o) => ({
    slot: 1,
    blockTime: o.created_at + 5,
    meta: {
      err: null,
      preTokenBalances: [],
      postTokenBalances: [{ accountIndex: 1, mint: USDC_MINT, owner: MERCHANT, uiTokenAmount: { amount: '79000000', decimals: 9 } }],
    },
    transaction: { message: { accountKeys: [o.reference] } },
  }));
  assert.equal(rDec.ok, false);
  assert.equal(rDec.code, 'INVALID_DECIMALS');

  // 7. Timestamp older than order creation window
  const rOld = await runCase((o) => ({
    slot: 1,
    blockTime: o.created_at - 120,
    meta: {
      err: null,
      preTokenBalances: [],
      postTokenBalances: [{ accountIndex: 1, mint: USDC_MINT, owner: MERCHANT, uiTokenAmount: { amount: '79000000', decimals: 6 } }],
    },
    transaction: { message: { accountKeys: [o.reference] } },
  }));
  assert.equal(rOld.ok, false);
  assert.equal(rOld.code, 'TX_OUTSIDE_WINDOW');
});
