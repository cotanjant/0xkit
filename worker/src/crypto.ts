const encoder = new TextEncoder();
const decoder = new TextDecoder();

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map<string, number>();
for (let i = 0; i < BASE58_ALPHABET.length; i += 1) {
  BASE58_MAP.set(BASE58_ALPHABET[i], i);
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i += 1) {
    const x = i < a.length ? a[i] : 0;
    const y = i < b.length ? b[i] : 0;
    diff |= x ^ y;
  }
  return diff === 0;
}

export function timingSafeEqualText(a: string, b: string): boolean {
  return timingSafeEqual(encoder.encode(a), encoder.encode(b));
}

export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function fromBase64Url(str: string): Uint8Array {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  return fromBase64(padded);
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

export function randomId(prefix = ''): string {
  return prefix + toBase64Url(randomBytes(16));
}

export async function sha256Bytes(input: string | Uint8Array): Promise<Uint8Array> {
  const data = typeof input === 'string' ? encoder.encode(input) : input;
  const buf = await crypto.subtle.digest('SHA-256', data);
  return new Uint8Array(buf);
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  return toHex(await sha256Bytes(input));
}

export async function hmacSha256(keyBytes: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, data);
  return new Uint8Array(sig);
}

export async function hashPassphrase(
  passphrase: string,
  saltHex?: string,
  iterations = 100000,
): Promise<string> {
  if (iterations < 10000 || iterations > 100000) {
    throw new Error('PBKDF2 iterations must be between 10000 and 100000 for Workers Web Crypto');
  }
  const salt = saltHex ? fromHex(saltHex) : randomBytes(16);
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    keyMaterial,
    256,
  );
  return `pbkdf2$${iterations}$${toHex(salt)}$${toHex(new Uint8Array(bits))}`;
}

export async function verifyPassphrase(passphrase: string, stored: string): Promise<boolean> {
  if (!passphrase || !stored) return false;
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;
  const iterations = Number.parseInt(parts[1], 10);
  if (!Number.isFinite(iterations) || iterations < 10000 || iterations > 100000) return false;
  const saltHex = parts[2];
  const expectedHex = parts[3];
  if (!/^[0-9a-fA-F]{32,64}$/.test(saltHex) || !/^[0-9a-fA-F]{64}$/.test(expectedHex)) {
    return false;
  }
  const candidate = await hashPassphrase(passphrase, saltHex, iterations);
  const candidateHex = candidate.split('$')[3];
  return timingSafeEqual(fromHex(candidateHex), fromHex(expectedHex));
}

export function base32Decode(str: string): Uint8Array {
  const clean = str.toUpperCase().replace(/[\s=-]+/g, '');
  if (!clean) throw new Error('Empty Base32 secret');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) throw new Error('Invalid Base32 character');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export async function generateTotpCode(secretBase32: string, step: number): Promise<string> {
  const secretBytes = base32Decode(secretBase32);
  const counter = new Uint8Array(8);
  const view = new DataView(counter.buffer);
  const high = Math.floor(step / 0x100000000);
  const low = step >>> 0;
  view.setUint32(0, high);
  view.setUint32(4, low);

  const key = await crypto.subtle.importKey(
    'raw',
    secretBytes,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );
  const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', key, counter));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, '0');
}

export async function verifyTotp(
  secretBase32: string,
  code: string,
  nowMs = Date.now(),
  skewSteps = 1,
): Promise<{ valid: boolean; matchedStep: number | null }> {
  const normalized = (code || '').trim();
  if (!/^\d{6}$/.test(normalized)) {
    return { valid: false, matchedStep: null };
  }
  const currentStep = Math.floor(nowMs / 1000 / 30);
  let matchedStep: number | null = null;
  for (let delta = -skewSteps; delta <= skewSteps; delta += 1) {
    const step = currentStep + delta;
    if (step < 0) continue;
    const expected = await generateTotpCode(secretBase32, step);
    if (timingSafeEqualText(normalized, expected)) {
      matchedStep = step;
    }
  }
  return { valid: matchedStep !== null, matchedStep };
}

export async function signToken(
  payload: Record<string, unknown>,
  secret: string,
): Promise<string> {
  const payloadBytes = encoder.encode(JSON.stringify(payload));
  const payloadB64 = toBase64Url(payloadBytes);
  const keyBytes = await sha256Bytes(secret);
  const sig = await hmacSha256(keyBytes, encoder.encode(payloadB64));
  return `${payloadB64}.${toBase64Url(sig)}`;
}

export async function verifyToken<T extends Record<string, unknown>>(
  token: string,
  secret: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<T | null> {
  if (!token || !secret) return null;
  const dot = token.indexOf('.');
  if (dot <= 0 || dot !== token.lastIndexOf('.')) return null;
  const payloadB64 = token.slice(0, dot);
  const sigB64 = token.slice(dot + 1);
  if (!payloadB64 || !sigB64) return null;

  try {
    const keyBytes = await sha256Bytes(secret);
    const expectedSig = await hmacSha256(keyBytes, encoder.encode(payloadB64));
    const providedSig = fromBase64Url(sigB64);
    if (!timingSafeEqual(providedSig, expectedSig)) return null;
    const parsed = JSON.parse(decoder.decode(fromBase64Url(payloadB64))) as T;
    if (typeof parsed.exp !== 'number' || parsed.exp <= nowSec) return null;
    return parsed;
  } catch {
    return null;
  }
}

async function importAesKey(base64Key: string, usage: KeyUsage[]): Promise<CryptoKey> {
  const raw = fromBase64(base64Key);
  if (raw.length !== 32) {
    throw new Error('DELIVERY_ENC_KEY must decode to 32 bytes');
  }
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, usage);
}

export async function encryptBytes(plaintext: Uint8Array, base64Key: string): Promise<string> {
  const key = await importAesKey(base64Key, ['encrypt']);
  const iv = randomBytes(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext));
  const combined = new Uint8Array(iv.length + ct.length);
  combined.set(iv, 0);
  combined.set(ct, iv.length);
  return toBase64(combined);
}

export async function decryptBytes(encoded: string, base64Key: string): Promise<Uint8Array> {
  const combined = fromBase64(encoded);
  if (combined.length < 28) {
    throw new Error('Malformed ciphertext');
  }
  const iv = combined.subarray(0, 12);
  const ct = combined.subarray(12);
  const key = await importAesKey(base64Key, ['decrypt']);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return new Uint8Array(pt);
}

export async function encryptText(text: string, base64Key: string): Promise<string> {
  return encryptBytes(encoder.encode(text), base64Key);
}

export async function decryptText(encoded: string, base64Key: string): Promise<string> {
  return decoder.decode(await decryptBytes(encoded, base64Key));
}

export function base58Encode(bytes: Uint8Array): string {
  if (bytes.length === 0) return '';
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros += 1;

  const digits = [0];
  for (let i = zeros; i < bytes.length; i += 1) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j += 1) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }

  let out = '1'.repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    out += BASE58_ALPHABET[digits[i]];
  }
  return out;
}

export function base58Decode(str: string): Uint8Array {
  if (!str) return new Uint8Array(0);
  let zeros = 0;
  while (zeros < str.length && str[zeros] === '1') zeros += 1;

  const bytes = [0];
  for (let i = zeros; i < str.length; i += 1) {
    const val = BASE58_MAP.get(str[i]);
    if (val === undefined) throw new Error('Invalid Base58 character');
    let carry = val;
    for (let j = 0; j < bytes.length; j += 1) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }

  const out = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    out[zeros + i] = bytes[bytes.length - 1 - i];
  }
  return out;
}

export function isValidSolanaPubkey(addr: string): boolean {
  if (typeof addr !== 'string' || addr.length < 32 || addr.length > 44) return false;
  try {
    return base58Decode(addr).length === 32;
  } catch {
    return false;
  }
}

export function isValidSolanaSignature(sig: string): boolean {
  if (typeof sig !== 'string' || sig.length < 80 || sig.length > 92) return false;
  try {
    return base58Decode(sig).length === 64;
  } catch {
    return false;
  }
}

export function generateReferenceKey(): string {
  return base58Encode(randomBytes(32));
}

export function decodeSignature(input: string): Uint8Array | null {
  if (typeof input !== 'string') return null;
  const clean = input.trim();
  if (!clean) return null;

  // Accept 64-byte Base58 or Base64 wallet signatures
  if (/^[1-9A-HJ-NP-Za-km-z]{80,92}$/.test(clean)) {
    try {
      const bytes = base58Decode(clean);
      if (bytes.length === 64) return bytes;
    } catch {
      // fall through to Base64
    }
  }
  try {
    const bytes = fromBase64(clean);
    return bytes.length === 64 ? bytes : null;
  } catch {
    return null;
  }
}

export async function verifyEd25519Signature(
  publicKeyBase58: string,
  message: string,
  signatureBytes: Uint8Array,
): Promise<boolean> {
  if (!isValidSolanaPubkey(publicKeyBase58) || signatureBytes.length !== 64) {
    return false;
  }
  try {
    const pubBytes = base58Decode(publicKeyBase58);
    const key = await crypto.subtle.importKey('raw', pubBytes, 'Ed25519', false, ['verify']);
    return await crypto.subtle.verify('Ed25519', key, signatureBytes, encoder.encode(message));
  } catch {
    return false;
  }
}
