import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import { createCleanPathRouter } from './server/cleanPath.ts';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);

async function startServer() {
  const app = express();
  app.set('trust proxy', true);

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'zond' });
  });

  const cleanPathRouter = createCleanPathRouter({
    getBotInfo: () => ({
      botName: process.env.CLEANPATH_BOT_NAME || 'Relaxin VNP',
      botHandle: process.env.CLEANPATH_BOT_HANDLE || '@relaxin_vpn_robot',
      supportHandle: process.env.CLEANPATH_SUPPORT_HANDLE || '@Relaxinsupp',
    }),
  });
  app.use('/api/cleanpath', cleanPathRouter);

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    const indexHtmlPath = path.join(distDir, 'index.html');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      if (!fs.existsSync(indexHtmlPath)) {
        res.status(404).send('Build not found');
        return;
      }
      res.sendFile(indexHtmlPath);
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`zond server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start zond server:', err);
  process.exit(1);
});
