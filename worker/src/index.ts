import { createAdminChallenge, loginAdmin, logoutAdmin } from './auth.ts';
import {
  adminCreateKit,
  adminDeleteKit,
  adminDeleteKitArchive,
  adminListAudits,
  adminListKits,
  adminListOrders,
  adminSessionStatus,
  adminUpdateKit,
  adminUploadKitArchive,
} from './routes/admin.ts';
import {
  createOrder,
  getPublicKit,
  listPublicKits,
  recoverOrder,
  serveDownload,
  verifyOrder,
} from './routes/public.ts';
import { assertSameOrigin, errorResponse, jsonResponse } from './security.ts';
import type { Env, RpcFetch } from './types.ts';

export async function handleRequest(
  req: Request,
  env: Env,
  rpcFetch?: RpcFetch,
): Promise<Response> {
  try {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = req.method.toUpperCase();

    const isAdminRoute = path.startsWith('/api/admin/');
    const originErr = assertSameOrigin(req, env, isAdminRoute);
    if (originErr) {
      return errorResponse(403, originErr);
    }

    if (method === 'GET' && path === '/api/health') {
      return jsonResponse({
        ok: true,
        network: env.SOLANA_NETWORK || 'mainnet-beta',
      });
    }

    // Public routes
    if (method === 'GET' && path === '/api/kits') {
      return listPublicKits(env);
    }

    const kitSlugMatch = path.match(/^\/api\/kits\/([a-zA-Z0-9_-]{2,64})$/);
    if (method === 'GET' && kitSlugMatch) {
      return getPublicKit(env, kitSlugMatch[1]);
    }

    if (method === 'POST' && path === '/api/orders') {
      return createOrder(req, env);
    }

    if (method === 'POST' && path === '/api/orders/recover') {
      return recoverOrder(req, env, rpcFetch);
    }

    const verifyMatch = path.match(/^\/api\/orders\/([1-9A-HJ-NP-Za-km-z]{32,44})\/verify$/);
    if (method === 'POST' && verifyMatch) {
      return verifyOrder(req, env, verifyMatch[1], rpcFetch);
    }

    const downloadMatch = path.match(/^\/api\/downloads\/([A-Za-z0-9_.-]{16,512})$/);
    if (method === 'GET' && downloadMatch) {
      return serveDownload(req, env, downloadMatch[1]);
    }

    // Admin routes
    if (method === 'POST' && path === '/api/admin/challenge') {
      return createAdminChallenge(req, env);
    }
    if (method === 'POST' && path === '/api/admin/login') {
      return loginAdmin(req, env);
    }
    if (method === 'POST' && path === '/api/admin/logout') {
      return logoutAdmin(req, env);
    }
    if (method === 'GET' && path === '/api/admin/session') {
      return adminSessionStatus(req, env);
    }
    if (method === 'GET' && path === '/api/admin/kits') {
      return adminListKits(req, env);
    }
    if (method === 'POST' && path === '/api/admin/kits') {
      return adminCreateKit(req, env);
    }

    const adminKitArchiveMatch = path.match(/^\/api\/admin\/kits\/([A-Za-z0-9_-]{4,64})\/archive$/);
    if (adminKitArchiveMatch) {
      if (method === 'PUT') return adminUploadKitArchive(req, env, adminKitArchiveMatch[1]);
      if (method === 'DELETE') return adminDeleteKitArchive(req, env, adminKitArchiveMatch[1]);
    }

    const adminKitMatch = path.match(/^\/api\/admin\/kits\/([A-Za-z0-9_-]{4,64})$/);
    if (adminKitMatch) {
      if (method === 'PATCH') return adminUpdateKit(req, env, adminKitMatch[1]);
      if (method === 'DELETE') return adminDeleteKit(req, env, adminKitMatch[1]);
    }

    if (method === 'GET' && path === '/api/admin/orders') {
      return adminListOrders(req, env);
    }
    if (method === 'GET' && path === '/api/admin/audits') {
      return adminListAudits(req, env);
    }

    return errorResponse(404, 'Not found');
  } catch {
    return errorResponse(500, 'Internal server error');
  }
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    return handleRequest(req, env);
  },
};
