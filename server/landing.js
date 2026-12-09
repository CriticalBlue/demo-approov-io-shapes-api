// shapes api server - the landing page at /, which explains the API and lists the quickstarts

import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import Router from '@koa/router';

const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
const ASSET_TYPES = Object.freeze({
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.webp': 'image/webp'
});

// The page has no scripts and loads nothing from other hosts.
const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy': "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin'
});

// The files are few and small, so read them once at startup. Only these files can be served.
const readFile = (filePath, type) => {
  const body = fs.readFileSync(filePath);
  return { type, body, etag: crypto.createHash('sha256').update(body).digest('base64url').slice(0, 27) };
};

const page = readFile(path.join(PUBLIC_DIR, 'index.html'), 'text/html; charset=utf-8');
const assets = new Map(
  fs.readdirSync(path.join(PUBLIC_DIR, 'assets'))
    .filter(name => ASSET_TYPES[path.extname(name)])
    .map(name => [name, readFile(path.join(PUBLIC_DIR, 'assets', name), ASSET_TYPES[path.extname(name)])])
);

// Browsers check the ETag on every visit, so a new deployment shows at once. An unchanged file costs a 304.
const serve = (ctx, file) => {
  ctx.set(SECURITY_HEADERS);
  ctx.set('Cache-Control', 'no-cache');
  ctx.status = 200;
  ctx.etag = file.etag;
  ctx.type = file.type;
  if (ctx.fresh) {
    ctx.status = 304;
    return;
  }
  ctx.body = file.body;
};

const router = new Router();

router.get('/', async ctx => serve(ctx, page));

router.get('/assets/:name', async ctx => {
  const asset = assets.get(ctx.params.name);
  if (asset) {
    serve(ctx, asset);
  }
});

export default router;
