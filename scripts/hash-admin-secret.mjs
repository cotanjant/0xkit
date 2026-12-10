#!/usr/bin/env node
import { randomBytes } from 'node:crypto';

const adminWallet = process.argv[2] || 'REPLACE_WITH_YOUR_SOLANA_ADMIN_WALLET_PUBKEY';
const sessionHmacSecret = randomBytes(32).toString('base64');
const deliveryEncKey = randomBytes(32).toString('base64');
const rateLimitSalt = randomBytes(32).toString('hex');

console.log('=== 0xkit Generated Secrets ===\n');
console.log(`ADMIN_WALLET_PUBKEY=${adminWallet}`);
console.log(`SESSION_HMAC_SECRET=${sessionHmacSecret}`);
console.log(`DELIVERY_ENC_KEY=${deliveryEncKey}`);
console.log(`RATE_LIMIT_SALT=${rateLimitSalt}`);
console.log('\nUpload to Cloudflare Pages:');
console.log('  npx wrangler pages secret put ADMIN_WALLET_PUBKEY --project-name 0xkit');
console.log('  npx wrangler pages secret put SESSION_HMAC_SECRET --project-name 0xkit');
console.log('  npx wrangler pages secret put DELIVERY_ENC_KEY --project-name 0xkit');
console.log('  npx wrangler pages secret put RATE_LIMIT_SALT --project-name 0xkit');
