export interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[]; success: boolean; meta: { changes?: number } }>;
  run(): Promise<{ success: boolean; meta: { changes?: number } }>;
}

export interface D1Database {
  prepare(query: string): D1PreparedStatement;
  batch<T = unknown>(statements: D1PreparedStatement[]): Promise<Array<{ results: T[]; success: boolean; meta: { changes?: number } }>>;
}

export interface Env {
  DB: D1Database;
  SOLANA_NETWORK?: string;
  SOLANA_RPC_URL?: string;
  SOLANA_COMMITMENT?: string;
  MERCHANT_WALLET: string;
  USDC_MINT: string;
  USDT_MINT: string;
  ORDER_TTL_SECONDS?: string;
  ALLOWED_ORIGIN?: string;
  ADMIN_WALLET_PUBKEY: string;
  ADMIN_PASSPHRASE_HASH?: string;
  ADMIN_TOTP_SECRET?: string;
  SESSION_HMAC_SECRET: string;
  DELIVERY_ENC_KEY: string;
  RATE_LIMIT_SALT: string;
}

export type StableToken = 'USDC' | 'USDT';
export type DeliveryMode = 'archive' | 'payload' | 'both';
export type AuditOutcome = 'ok' | 'reject' | 'warn' | 'error';

export interface KitRow {
  id: string;
  slug: string;
  name: string;
  summary: string;
  version: string;
  stack_tags: string;
  license_note: string;
  price_atomic: number;
  accepted_tokens: string;
  stock: number | null;
  active: number;
  delivery_mode: DeliveryMode;
  delivery_payload_enc: string | null;
  archive_filename: string | null;
  archive_size: number;
  archive_sha256: string | null;
  archive_chunk_count: number;
  created_at: number;
  updated_at: number;
}

export interface KitPublic {
  id: string;
  slug: string;
  name: string;
  summary: string;
  version: string;
  stackTags: string[];
  licenseNote: string;
  priceAtomic: number;
  priceDisplay: string;
  acceptedTokens: StableToken[];
  stock: number | null;
  inStock: boolean;
  deliveryMode: DeliveryMode;
  hasArchive: boolean;
  hasPayload: boolean;
  archiveFilename: string | null;
  archiveSize: number;
  archiveSha256: string | null;
}

export interface OrderRow {
  id: string;
  reference: string;
  claim_token_hash: string;
  kit_id: string;
  token: StableToken;
  mint: string;
  amount_atomic: number;
  recipient: string;
  status: 'pending' | 'paid' | 'expired' | 'failed';
  tx_signature: string | null;
  verified_slot: number | null;
  paid_at: number | null;
  expires_at: number;
  download_count: number;
  created_at: number;
}

export interface SolanaTokenBalance {
  accountIndex: number;
  mint: string;
  owner?: string;
  uiTokenAmount?: {
    amount: string;
    decimals: number;
    uiAmount?: number | null;
  };
}

export interface SolanaRpcTransaction {
  slot: number;
  blockTime?: number | null;
  meta: {
    err: unknown;
    preTokenBalances?: SolanaTokenBalance[];
    postTokenBalances?: SolanaTokenBalance[];
    loadedAddresses?: {
      writable?: string[];
      readonly?: string[];
    };
  } | null;
  transaction: {
    message: {
      accountKeys: Array<string | { pubkey: string }>;
    };
  };
}

export type RpcFetch = (
  method: string,
  params: unknown[],
) => Promise<unknown>;
