// shapes api server - v5 protected routes

import { debug } from './utils.js';
import Router from '@koa/router';
import { recordAuthCheck, requireApiKey, requireApproovToken } from './access-control.js';
import { signatureRequired, verifyHTTPSig } from './http-sig.js';
import { randomShape, versionedHello } from './shapes.js';

// API key, approov token, and HTTP message signature checks

const abortOnInvalidHTTPSig = (ctx, result) => {
  const { valid, status } = result;
  recordAuthCheck(ctx, 'message_signature', result);
  if (!valid) {
    ctx.state.auth_failure = status;
    ctx.state.rejectionStage = 'message_signature';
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

  // A token with an installation public key (ipk), or with an account signing key id (mskid) when this server has
  // the account message signing secret, means the request must carry a signature we can check. Otherwise the
  // request needs no signature.
  ctx.state.messageSignatureVerified = false;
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
        reason: 'Approov token gives no signature key',
        enforced: false
      }
    ];
  }

  await next();
});

// handle authorized routes

router.get('/shapes', async ctx => {
  const shape = randomShape();
  ctx.body = {
    shape,
    status: ctx.state.messageSignatureVerified ?
      `${shape} (approoved with valid message signature)` :
      `${shape} (approoved without message signature)`
  };
});

export default router;
