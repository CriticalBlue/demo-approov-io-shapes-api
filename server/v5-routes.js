// shapes api server - v5 protected routes

import { debug } from './utils.js';
import Router from '@koa/router';
import { recordAuthCheck, requireApiKey, requireApproovToken } from './access-control.js';
import { ACCOUNT_NOT_CHECKED, hasAccountSignature, signatureRequired, verifyHTTPSig } from './http-sig.js';
import { explainSignature } from './rejections.js';
import { randomShape, versionedHello } from './shapes.js';

// API key, approov token, and HTTP message signature checks

const abortOnInvalidHTTPSig = (ctx, result) => {
  const { valid, status } = result;
  recordAuthCheck(ctx, 'message_signature', result);
  if (!valid) {
    ctx.state.auth_failure = status;
    ctx.state.rejectionStage = 'message_signature';
    ctx.state.rejection = explainSignature(result);
    debug(`HTTP signature validation failed: ${status} - error`);
    ctx.throw(400, status);
  }

  debug(`HTTP signature is valid`);
}

// routes

const router = new Router({
  prefix: '/v5'
});

router.get('/hello', versionedHello('Hello, World! (healthy)'));

// authorization

router.use('/shapes', async (ctx, next) => {
  requireApiKey(ctx);

  // Check the Approov token and extract the token claims
  const tokenResult = requireApproovToken(ctx);

  // A token with an installation public key (ipk) means the request must carry a valid install signature. Account
  // signatures are never checked by this API (see http-sig.js), only reported.
  ctx.state.messageSignatureVerified = false;
  ctx.state.accountSignatureSent = hasAccountSignature(ctx);
  if (signatureRequired(tokenResult.claims)) {
    const msgSignResult = await verifyHTTPSig(ctx, tokenResult.claims);
    abortOnInvalidHTTPSig(ctx, msgSignResult);
    ctx.state.messageSignatureVerified = true;
  } else {
    ctx.state.auth = { ...ctx.state.auth, message_signature: 'not_required' };
    ctx.state.authChecks = [
      ...(ctx.state.authChecks || []),
      {
        control: 'message_signature',
        result: 'not_required',
        reason: 'Approov token has no ipk claim',
        enforced: false,
        signature_members: ctx.state.accountSignatureSent ? [ACCOUNT_NOT_CHECKED] : undefined
      }
    ];
  }

  await next();
});

// handle authorized routes

// The response says which signatures were checked. Account signatures are always reported as not checked.
router.get('/shapes', async ctx => {
  const shape = randomShape();
  const install = ctx.state.messageSignatureVerified ? 'valid' : 'not_required';
  const account = ctx.state.accountSignatureSent ? 'not_checked' : 'not_sent';
  let status = ctx.state.messageSignatureVerified ?
    `${shape} (approoved with valid message signature)` :
    `${shape} (approoved without message signature)`;
  if (account === 'not_checked') {
    status = ctx.state.messageSignatureVerified ?
      `${shape} (approoved with valid install message signature, account signature not checked)` :
      `${shape} (approoved without message signature, account signature not checked)`;
  }
  ctx.body = { shape, status, message_signature: { install, account } };
});

export default router;
