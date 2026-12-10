import { handleRequest } from '../../worker/src/index.ts';
import type { Env } from '../../worker/src/types.ts';

export const onRequest = (context: { request: Request; env: Env }): Promise<Response> =>
  handleRequest(context.request, context.env);
