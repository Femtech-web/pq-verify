import type { IncomingMessage, ServerResponse } from 'node:http';
import { defineConfig, loadEnv, type Plugin, type ViteDevServer } from 'vite';
import react from '@vitejs/plugin-react';

/**
 * Serves /api/sponsor during `vite dev` with the same handler Vercel runs, so the sponsored
 * flow can be tried against a local Sepolia fork. Off unless SPONSOR_PRIVATE_KEY is set.
 */
function sponsorDevServer(env: Record<string, string>): Plugin {
  let handler: ((req: IncomingMessage, res: ServerResponse) => Promise<void>) | undefined;
  return {
    name: 'pq-verify-sponsor',
    configureServer(server: ViteDevServer) {
      server.middlewares.use('/api/sponsor', (req, res) => {
        void (async () => {
          handler ??= await load(server, env);
          await handler(req, res);
        })();
      });
    },
  };
}

async function load(server: ViteDevServer, env: Record<string, string>) {
  const { createRateLimiter, handleSponsorRequest, sponsorFromEnv } = await server.ssrLoadModule('/server/sponsor.ts');
  const sponsor = sponsorFromEnv(env);
  const allow = createRateLimiter(10, 60 * 60 * 1000);
  return async (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const request = new Request(`http://localhost/api/sponsor`, {
      method: req.method,
      headers: req.headers as Record<string, string>,
      body: req.method === 'POST' ? Buffer.concat(chunks) : undefined,
    });
    const response: Response = await handleSponsorRequest(request, sponsor, allow);
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(await response.text());
  };
}

export default defineConfig(({ mode }) => ({
  plugins: [
    react(),
    sponsorDevServer({ ...loadEnv(mode, process.cwd(), ''), ...process.env } as Record<string, string>),
  ],
  // The recorded Sepolia evidence is read from ../evidence so the page shows the
  // exact committed files rather than a copy.
  server: { fs: { allow: ['..'] } },
  build: { target: 'es2022', sourcemap: false },
}));
