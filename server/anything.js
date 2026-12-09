// shapes api server - /anything echoes the request and the Approov checks
//
// Developers cannot see what reached this API: headers can be dropped or changed between the app and the server, and
// a rejection shows only the first check that failed. /anything never rejects a request for an Approov reason. It
// returns the request as the server received it, and the result of every check /v5/shapes makes, with the same
// `code` and `hint` a rejection would carry.

import Router from '@koa/router';
import jwt from 'jsonwebtoken';
import { verifyApiKey } from './api-key.js';
import { verifyToken } from './auth.js';
import { hasAccountSignature, signatureRequired, verifyHTTPSig } from './http-sig.js';
import { explainApiKey, explainSignature, explainToken } from './rejections.js';
import { readBooleanEnv } from './utils.js';

const MAX_BODY_BYTES = 16 * 1024;
const DEFAULT_RATE_LIMIT_PER_MINUTE = 60;

// Headers that the proxies in front of this server add: the reverse proxy sets X-Forwarded-* and X-Real-Ip, and
// Cloudflare sets the CF-* names below, CDN-Loop and True-Client-IP. They are not what the client sent, and some
// name internal hosts, so they are left out of the echo and only their names are listed. Other headers, such as
// CF-Access-Client-Id or Via sent by the app, are echoed.
const PROXY_HEADERS = new Set([
  'x-real-ip', 'cdn-loop', 'true-client-ip', 'cf-connecting-ip', 'cf-connecting-ipv6', 'cf-ipcountry', 'cf-ray',
  'cf-visitor', 'cf-ew-via', 'cf-worker'
]);
const isProxyHeader = (name) => name.startsWith('x-forwarded-') || PROXY_HEADERS.has(name);

// A fixed one-minute window per client IP. The whole table is dropped when the minute changes, so it cannot grow
// beyond the clients of one minute.
let rateWindow = 0;
const requestsInWindow = new Map();

// Read on each request, and checked once at startup (assertAnythingRateLimit) so a typo cannot silently become the
// default.
const rateLimitPerMinute = () => {
  const value = (process.env.ANYTHING_RATE_LIMIT_PER_MINUTE || '').trim();
  if (value === '') {
    return DEFAULT_RATE_LIMIT_PER_MINUTE;
  }
  if (!/^[0-9]+$/.test(value) || Number(value) < 1) {
    throw new Error('ANYTHING_RATE_LIMIT_PER_MINUTE must be a whole number of at least 1');
  }
  return Number(value);
};

const assertAnythingRateLimit = () => {
  rateLimitPerMinute();
};

const rateLimit = (ctx) => {
  const now = Date.now();
  const window = Math.floor(now / 60000);
  if (window !== rateWindow) {
    rateWindow = window;
    requestsInWindow.clear();
  }
  const count = (requestsInWindow.get(ctx.ip) || 0) + 1;
  requestsInWindow.set(ctx.ip, count);

  const limit = rateLimitPerMinute();
  if (count > limit) {
    ctx.set('Retry-After', String(Math.ceil(((window + 1) * 60000 - now) / 1000)));
    ctx.state.rejectionStage = 'request';
    ctx.state.rejection = {
      stage: 'request',
      code: 'rate_limited',
      reason: `more than ${limit} requests to /anything in one minute from this IP`,
      hint: 'Wait for the time in the Retry-After header, then retry.'
    };
    ctx.throw(429, 'too many requests');
  }
};

const tooLarge = (ctx, size) => {
  ctx.state.rejectionStage = 'request';
  ctx.state.rejection = {
    stage: 'request',
    code: 'body_too_large',
    reason: size ? `the body has ${size} bytes` : 'the body is too large',
    max_body_bytes: MAX_BODY_BYTES,
    hint: `/anything echoes bodies up to ${MAX_BODY_BYTES} bytes. Send a smaller body.`
  };
  ctx.throw(413, 'request body too large');
};

// Reads the body without a body parser, so the bytes are exactly the ones the client sent. Bytes past the limit are
// read and dropped, so the response can still be sent.
const readBody = (req) => new Promise((resolve, reject) => {
  const chunks = [];
  let size = 0;
  req.on('data', chunk => {
    size += chunk.length;
    if (size <= MAX_BODY_BYTES) {
      chunks.push(chunk);
    }
  });
  req.on('end', () => resolve({ body: Buffer.concat(chunks), size }));
  req.on('error', reject);
});

const describeBody = (ctx, body) => {
  if (body.length === 0) {
    return {};
  }
  const text = body.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(body)) {
    return { body: body.toString('base64'), body_encoding: 'base64' };
  }
  let json;
  if (ctx.is('json')) {
    try {
      json = JSON.parse(text);
    } catch {
      json = undefined;
    }
  }
  return { body: text, json };
};

const echoedHeaders = (ctx) => {
  const headers = {};
  const removed = [];
  for (const [name, value] of Object.entries(ctx.headers)) {
    if (isProxyHeader(name)) {
      removed.push(name);
    } else {
      headers[name] = value;
    }
  }
  return { headers, removed_proxy_headers: removed.length ? removed.sort() : undefined };
};

const apiKeyCheck = (ctx) => {
  const result = verifyApiKey(ctx);
  if (result.valid) {
    return { result: 'valid' };
  }
  return { result: ctx.get('Api-Key') ? 'invalid' : 'not_sent', error: explainApiKey(result) };
};

// The claims of a token that did not verify, read without the secret, so the developer can see what the app sent.
const unverifiedClaims = (ctx) => {
  const decoded = jwt.decode(ctx.get('Approov-Token').trim(), { json: true });
  return decoded && typeof decoded === 'object' ? decoded : undefined;
};

const tokenCheck = (ctx) => {
  const result = verifyToken(ctx);
  if (result.valid) {
    return { check: { result: 'valid', claims: result.claims }, result, claims: result.claims };
  }
  const sent = Boolean(ctx.get('Approov-Token').trim()) && !result.approov_status;
  const claims = sent ? unverifiedClaims(ctx) : undefined;
  return {
    check: {
      result: sent ? 'invalid' : 'not_sent',
      approov_status: result.approov_status,
      unverified_claims: claims,
      error: explainToken(result)
    },
    result,
    claims
  };
};

// Checks the install signature the way /v5/shapes does. When the token did not verify, the signature is still
// checked with the ipk claim the app sent, and the response says so.
const signatureCheck = async (ctx, token) => {
  const account = hasAccountSignature(ctx) ? 'not_checked' : 'not_sent';
  const sent = Boolean(ctx.get('Signature') || ctx.get('Signature-Input'));
  if (!signatureRequired(token.claims)) {
    return {
      result: sent ? 'not_checked' : 'not_required',
      reason: sent ? 'the token has no ipk claim to check the signature with' : 'the token has no ipk claim',
      account
    };
  }

  const result = await verifyHTTPSig(ctx, token.claims);
  return {
    result: result.valid ? 'valid' : 'invalid',
    checked_with: token.result.valid ? undefined : 'the ipk claim of a token that did not verify',
    account,
    ...result.signed,
    error: result.valid ? undefined : explainSignature(result)
  };
};

// The answer /v5/shapes would give, from the checks above.
const v5Verdict = (checks) => {
  const enforceApproov = readBooleanEnv('ENFORCE_APPROOV', true);
  if (checks.api_key.result !== 'valid') {
    return { result: 'rejected', error: checks.api_key.error };
  }
  if (checks.approov_token.result !== 'valid' && enforceApproov) {
    return { result: 'rejected', error: checks.approov_token.error };
  }
  if (checks.approov_token.result === 'valid' && checks.message_signature.result === 'invalid') {
    return { result: 'rejected', error: checks.message_signature.error };
  }
  return { result: 'accepted' };
};

const compactDeep = (value) => {
  if (Array.isArray(value) || value === null || typeof value !== 'object') {
    return value;
  }
  return Object.fromEntries(Object.entries(value)
    .filter(([, entry]) => entry !== undefined)
    .map(([key, entry]) => [key, compactDeep(entry)]));
};

const anything = async (ctx) => {
  // The response reflects what the client sent, so a client must never read it as anything but JSON.
  ctx.set('X-Content-Type-Options', 'nosniff');
  rateLimit(ctx);

  const declaredLength = Number.parseInt(ctx.get('Content-Length') || '0', 10);
  if (declaredLength > MAX_BODY_BYTES) {
    tooLarge(ctx, declaredLength);
  }
  const { body, size } = await readBody(ctx.req);
  if (size > MAX_BODY_BYTES) {
    tooLarge(ctx, size);
  }
  // The Content-Digest check and the request log read the body from here.
  ctx.request.rawBody = body;

  const token = tokenCheck(ctx);
  const checks = {
    api_key: apiKeyCheck(ctx),
    approov_token: token.check,
    message_signature: await signatureCheck(ctx, token)
  };

  ctx.body = compactDeep({
    method: ctx.method,
    url: ctx.href,
    path: ctx.path,
    query: ctx.query,
    ...echoedHeaders(ctx),
    client_ip: ctx.ip,
    ...describeBody(ctx, body),
    approov: {
      ...checks,
      v5_shapes: v5Verdict(checks)
    },
    request_id: ctx.state.requestId
  });
};

const router = new Router();
router.all('/anything', anything);
router.all('/anything/{*path}', anything);

export { assertAnythingRateLimit };
export default router;
