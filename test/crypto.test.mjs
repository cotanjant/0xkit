import test from 'node:test';
import assert from 'node:assert/strict';
import {
  base58Decode,
  base58Encode,
  decodeSignature,
  decryptBytes,
  decryptText,
  encryptBytes,
  encryptText,
  generateReferenceKey,
  generateTotpCode,
  hashPassphrase,
  isValidSolanaPubkey,
  isValidSolanaSignature,
  randomBytes,
  signToken,
  timingSafeEqual,
  verifyEd25519Signature,
  verifyPassphrase,
  verifyToken,
  verifyTotp,
} from '../worker/src/crypto.ts';
import { generateQrMatrix, renderQrSvg } from '../public/app/qr.js';

test('PBKDF2-SHA256 hashes and verifies passphrases at 100000 iterations', async () => {
  const hash = await hashPassphrase('correct-horse-battery-staple-99');
  assert.match(hash, /^pbkdf2\$100000\$[0-9a-f]{32}\$[0-9a-f]{64}$/);
  assert.equal(await verifyPassphrase('correct-horse-battery-staple-99', hash), true);
  assert.equal(await verifyPassphrase('wrong-passphrase', hash), false);
  assert.equal(await verifyPassphrase('correct-horse-battery-staple-99', 'pbkdf2$999999$aa$bb'), false);
});

test('RFC 6238 TOTP verifies exact step and +/-1 skew and rejects invalid codes', async () => {
  const secret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
  const nowMs = 1_765_400_015_000;
  const step = Math.floor(nowMs / 1000 / 30);

  const codeCurrent = await generateTotpCode(secret, step);
  const resCurrent = await verifyTotp(secret, codeCurrent, nowMs, 1);
  assert.equal(resCurrent.valid, true);
  assert.equal(resCurrent.matchedStep, step);

  const codePrev = await generateTotpCode(secret, step - 1);
  const resPrev = await verifyTotp(secret, codePrev, nowMs, 1);
  assert.equal(resPrev.valid, true);
  assert.equal(resPrev.matchedStep, step - 1);

  const codeTooOld = await generateTotpCode(secret, step - 3);
  const resTooOld = await verifyTotp(secret, codeTooOld, nowMs, 1);
  assert.equal(resTooOld.valid, false);
  assert.equal(resTooOld.matchedStep, null);

  assert.equal((await verifyTotp(secret, 'abcdef', nowMs, 1)).valid, false);
});

test('AES-256-GCM encrypts/decrypts bytes and rejects tampered ciphertext', async () => {
  const keyB64 = Buffer.from(randomBytes(32)).toString('base64');
  const original = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 1, 2, 3, 4, 250, 255]);
  const enc = await encryptBytes(original, keyB64);
  const dec = await decryptBytes(enc, keyB64);
  assert.deepEqual(dec, original);

  const textEnc = await encryptText('https://vault.example/kit-release', keyB64);
  assert.equal(await decryptText(textEnc, keyB64), 'https://vault.example/kit-release');

  // Flip a byte in the ciphertext
  const raw = Buffer.from(enc, 'base64');
  raw[raw.length - 1] ^= 0xff;
  await assert.rejects(() => decryptBytes(raw.toString('base64'), keyB64));
});

test('HMAC tokens verify valid payloads and reject expired or tampered tokens', async () => {
  const secret = 'test-session-hmac-secret-0123456789';
  const nowSec = 1_765_400_000;
  const token = await signToken({ oid: 'ord_1', exp: nowSec + 300 }, secret);

  const valid = await verifyToken(token, secret, nowSec);
  assert.equal(valid?.oid, 'ord_1');

  const expired = await verifyToken(token, secret, nowSec + 301);
  assert.equal(expired, null);

  const tampered = token.slice(0, -1) + (token.endsWith('A') ? 'B' : 'A');
  assert.equal(await verifyToken(tampered, secret, nowSec), null);
});

test('Base58, Solana key/signature validation, and timingSafeEqual behave strictly', () => {
  const ref = generateReferenceKey();
  assert.equal(isValidSolanaPubkey(ref), true);
  assert.equal(base58Encode(base58Decode(ref)), ref);
  assert.equal(isValidSolanaPubkey('not-a-valid-key-0OIl'), false);

  const sig = base58Encode(randomBytes(64));
  assert.equal(isValidSolanaSignature(sig), true);
  assert.equal(isValidSolanaSignature(ref), false);

  assert.equal(timingSafeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3])), true);
  assert.equal(timingSafeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4])), false);
  assert.equal(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3])), false);
});

test('Ed25519 signature decoding and verification reject tampered messages and wrong keys', async () => {
  const kp1 = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const kp2 = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const pub1 = base58Encode(new Uint8Array(await crypto.subtle.exportKey('raw', kp1.publicKey)));
  const pub2 = base58Encode(new Uint8Array(await crypto.subtle.exportKey('raw', kp2.publicKey)));

  const message = '0xkit operator sign-in\nNonce: abc123';
  const sig = new Uint8Array(
    await crypto.subtle.sign('Ed25519', kp1.privateKey, new TextEncoder().encode(message)),
  );
  const sigB64 = Buffer.from(sig).toString('base64');
  const sigB58 = base58Encode(sig);

  assert.equal(decodeSignature(sigB64)?.length, 64);
  assert.equal(decodeSignature(sigB58)?.length, 64);
  assert.equal(decodeSignature('bad-sig'), null);

  assert.equal(await verifyEd25519Signature(pub1, message, sig), true);
  assert.equal(await verifyEd25519Signature(pub2, message, sig), false);
  assert.equal(await verifyEd25519Signature(pub1, `${message}!`, sig), false);
});

test('Local QR encoder generates valid finder patterns, timing lines, and SVG for full Solana Pay URI', () => {
  const uri =
    'solana:7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU?amount=129&spl-token=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v&reference=9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin&label=0xkit&message=Solana%20Checkout';
  const { version, size, modules } = generateQrMatrix(uri);
  assert.ok(version >= 7 && version <= 10);
  assert.equal(size, version * 4 + 17);

  // Top-left 7x7 finder border & center dark module
  for (let i = 0; i < 7; i += 1) {
    assert.equal(modules[0][i], 1);
    assert.equal(modules[6][i], 1);
    assert.equal(modules[i][0], 1);
    assert.equal(modules[i][6], 1);
  }
  assert.equal(modules[3][3], 1);

  // Timing pattern at row 6
  for (let c = 8; c < size - 8; c += 1) {
    assert.equal(modules[6][c], c % 2 === 0 ? 1 : 0);
  }

  const svg = renderQrSvg(uri);
  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
  assert.match(svg, /<path d="M/);
});
