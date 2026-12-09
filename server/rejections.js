// shapes api server - why a request was rejected
//
// This API exists for the Approov quickstarts, and developers cannot see the server log. So every rejection carries
// an `error` object next to the short `status`: which check failed (`stage`, `code`), the specific `reason`, a
// `hint` on what to check next, and the `request_id` of the log line. It only returns data the client sent, or that
// the server derived from it, never a secret.

const SUPPORTED_ENDPOINTS = [
  'GET /hello',
  'GET /v1/hello',
  'GET /v3/hello',
  'GET /v5/hello',
  'GET /v1/shapes',
  'GET /v3/shapes',
  'GET /v5/shapes'
];

const compact = (value) => Object.fromEntries(Object.entries(value).filter(([, entry]) => entry !== undefined));

const explainApiKey = (result) => {
  if (result.status === 'missing the api key in the request') {
    return {
      stage: 'api_key',
      code: 'api_key_missing',
      reason: result.status,
      hint: 'Send the Api-Key header with the Shapes API key from the quickstart. It is a public demo key, not an Approov secret.'
    };
  }
  return {
    stage: 'api_key',
    code: 'api_key_invalid',
    reason: result.status,
    hint: 'The Api-Key header does not match the Shapes API key from the quickstart. If the app gets the key through ' +
      'Approov secrets protection, check that the secure string was substituted.'
  };
};

// Hints for the token fetch status the SDK reported. The service layers send it only when the app turns it on, and
// never for a host that is not added to Approov, so these cover the statuses that can arrive.
const FETCH_STATUS_HINTS = {
  no_network: 'The SDK could not reach Approov. Check the device network and retry.',
  poor_network: 'The SDK could not reach Approov. Check the device network and retry.',
  untrusted_network: 'The SDK did not trust the network connection to Approov, for example because a proxy intercepts TLS.',
  mitm_detected: 'The SDK did not trust the network connection to Approov, for example because a proxy intercepts TLS.',
  no_approov_service: 'The SDK could not reach the Approov service. Retry later.'
};

// Without a fetch status the server cannot know why the token is missing: the request may not have gone through an
// Approov service layer at all. Say so instead of guessing.
const NO_STATUS_HINT = 'This API cannot tell why the token is missing. Approov service layers do not send the token ' +
  'fetch status by default. To see it here, call setUseApproovStatusIfNoToken(true) in the app.';

const explainToken = (result) => {
  if (result.status === 'approov secret not configured') {
    return { stage: 'approov_token', code: 'server_misconfigured', reason: result.status,
      hint: 'This is a problem with the server, not with your app.' };
  }
  if (result.status.startsWith('missing approov token')) {
    return compact({
      stage: 'approov_token',
      code: 'token_missing',
      reason: result.approov_status ? `no token: the SDK reported ${result.approov_status}` : 'the request has no Approov-Token header',
      approov_status: result.approov_status,
      hint: result.approov_status ?
        FETCH_STATUS_HINTS[result.approov_status] || `The SDK did not get a token and reported ${result.approov_status}.` :
        NO_STATUS_HINT
    });
  }

  const message = result.error_message || result.status;
  if (result.error_name === 'TokenExpiredError') {
    const expiredAt = result.error_expired_at ? new Date(result.error_expired_at) : null;
    return compact({
      stage: 'approov_token',
      code: 'token_expired',
      reason: message,
      expired_at: expiredAt?.toISOString(),
      expired_seconds_ago: expiredAt ? Math.round((Date.now() - expiredAt.getTime()) / 1000) : undefined,
      hint: 'Approov tokens are short-lived. Send the request soon after the SDK adds the token, and do not cache or ' +
        'replay tokens. Also check the server clock if this happens to every request.'
    });
  }
  if (result.error_name === 'NotBeforeError') {
    return { stage: 'approov_token', code: 'token_not_yet_valid', reason: message,
      hint: 'The token is not valid yet. Check the server clock.' };
  }
  if (message === 'invalid signature') {
    return {
      stage: 'approov_token',
      code: 'token_signature_invalid',
      reason: message,
      hint: 'The token is not signed with the secret this API uses. A device that fails attestation gets a token ' +
        'that is not valid on purpose. Run approov token -check <token> to see why the device was rejected. Also ' +
        'check that the token was fetched for shapes.approov.io.'
    };
  }
  if (message === 'jwt has no numeric exp claim') {
    return { stage: 'approov_token', code: 'token_no_expiry', reason: message,
      hint: 'Approov tokens always have an exp claim. Send the token exactly as the SDK returns it.' };
  }
  if (/invalid algorithm/.test(message)) {
    return { stage: 'approov_token', code: 'token_algorithm', reason: message,
      hint: 'This API accepts HS256 Approov tokens only.' };
  }
  if (/malformed|invalid token|jwt must be provided|decode/i.test(message)) {
    return { stage: 'approov_token', code: 'token_malformed', reason: message,
      hint: 'The Approov-Token header is not a JWT. Send the token exactly as the SDK returns it, with no prefix.' };
  }
  return { stage: 'approov_token', code: 'token_invalid', reason: message,
    hint: 'Run approov token -check <token> to see what is wrong with the token.' };
};

const SIGNATURE_HINTS = {
  signature_missing: 'The token has an ipk claim, so /v5 needs an installation message signature. Turn on message ' +
    'signing in the app as the quickstart describes, or stop Approov adding ipk with: approov policy -setInstallPubKey off',
  signature_malformed: 'Send Signature and Signature-Input as RFC 9421 dictionaries. The signature must cover ' +
    '@method and @target-uri (or @path).',
  signature_mismatch: 'The signature does not match the request this server received. Compare signature_base with ' +
    'the base your app signed: a proxy or the app changing the URL, method or a covered header after signing breaks it.',
  token_not_covered: 'The installation signature must cover the approov-token header. The default signing ' +
    'configuration of every Approov service layer does this.',
  created_missing: 'The installation signature must have a created parameter. The default signing configuration ' +
    'of every Approov service layer adds it.',
  signature_time: 'The signature created time is more than 5 minutes from the server clock. Check the device clock, ' +
    'and do not reuse a signed request.',
  unexpected_alg: 'The installation signature must use ecdsa-p256-sha256.',
  install_signature_required: 'This API checks the installation message signature only. Account signatures use a ' +
    'secret that is private to your Approov account, so they are never checked here. Sign with the installation key ' +
    'as well, which is the default.',
  invalid_ipk: 'The ipk claim in the token is not an EC P-256 public key. Approov sets this claim: send the token ' +
    'exactly as the SDK returns it.',
  content_digest_mismatch: 'Content-Digest does not match the body this server received. Something changed the body ' +
    'after the app signed it.'
};

const explainSignature = (result) => compact({
  stage: 'message_signature',
  code: result.code || 'signature_invalid',
  reason: result.error_message || result.members?.find(member => member.result === 'invalid')?.reason || result.status,
  ...result.details,
  hint: SIGNATURE_HINTS[result.code] || 'Run the request again with message signing on, as the quickstart describes.'
});

const explainRoute = (ctx) => {
  if (ctx.status === 405) {
    return {
      status: 'method not allowed',
      error: {
        stage: 'routing',
        code: 'method_not_allowed',
        reason: `${ctx.method} is not allowed on ${ctx.path}`,
        hint: `Use GET. Allowed: ${ctx.response.get('Allow') || 'GET'}.`
      }
    };
  }
  return {
    status: 'route not found',
    error: {
      stage: 'routing',
      code: 'route_not_found',
      reason: `${ctx.method} ${ctx.path} is not served by this API`,
      supported_endpoints: SUPPORTED_ENDPOINTS,
      hint: 'Older Shapes routes were removed. Use one of the supported endpoints.'
    }
  };
};

export { explainApiKey, explainRoute, explainSignature, explainToken };
