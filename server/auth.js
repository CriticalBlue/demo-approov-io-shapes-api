// shapes api server - Approov token verification

import { debug, readBooleanEnv } from './utils.js';
import jwt from 'jsonwebtoken';

const approovTokenHeader = 'Approov-Token'.toLowerCase();

// An empty key would let anyone sign a valid HS256 token, so refuse short keys.
const MIN_APPROOV_SECRET_BYTES = 32;

// The token fetch status names the Approov SDK reports. Service layers send the status in place of the token when
// setUseApproovStatusIfNoToken is on, and some send it in an Approov-Status header next to an empty token header.
// Only these names count as a status: any other value, such as `undefined` from an unset variable, is a malformed
// token, so the server never reports a status the SDK did not send.
const FETCH_STATUS_NAMES = new Set([
  'success', 'no_network', 'mitm_detected', 'poor_network', 'no_approov_service', 'bad_url', 'unknown_url',
  'unprotected_url', 'no_network_permission', 'missing_lib_dependency', 'internal_error', 'rejected', 'disabled',
  'unknown_key'
]);

const isFetchStatus = (value) => FETCH_STATUS_NAMES.has((value || '').trim().toLowerCase());

const fetchStatus = (ctx, tokenValue) => {
  const candidate = isFetchStatus(tokenValue) ? tokenValue : ctx.headers['approov-status'];
  return isFetchStatus(candidate) ? candidate.trim().toLowerCase() : undefined;
};

const approovSecret = () => Buffer.from(process.env.APPROOV_SECRET || '', 'base64');

const assertApproovSecret = () => {
  if (approovSecret().length < MIN_APPROOV_SECRET_BYTES) {
    throw new Error(`APPROOV_SECRET must decode to at least ${MIN_APPROOV_SECRET_BYTES} bytes`);
  }
};

const verifyToken = (ctx) => {
  debug('>>> Check Approov token <<<');

  const APPROOV_SECRET = approovSecret();
  const approovToken = (ctx.headers[approovTokenHeader] || '').trim();
  if (!approovToken || isFetchStatus(approovToken)) {
    const approovStatus = fetchStatus(ctx, approovToken);
    return {
      valid: false,
      status: approovStatus ? `missing approov token (approov status: ${approovStatus})` : 'missing approov token',
      approov_status: approovStatus
    };
  }
  if (APPROOV_SECRET.length < MIN_APPROOV_SECRET_BYTES) {
    return { valid: false, status: 'approov secret not configured' };
  }
  let claims = null;
  if (readBooleanEnv('ALLOW_DEBUG_TOKENS', false) && approovToken.startsWith('{')) {
    // permit dummy approov token which is just the JSON claims string
    try {
      claims = JSON.parse(approovToken);
      debug('succeeded dummy approov token JSON decode');
    } catch (error) {
      debug(`failed dummy approov token JSON decode: ${error}`);
      return {
        valid: false,
        status: 'failed dummy approov token JSON decode',
        error_name: error.name,
        error_message: error.message
      };
    }
  } else {
    try {
      claims = jwt.verify(approovToken, APPROOV_SECRET, {algorithms: ['HS256']});
      // jsonwebtoken checks exp only when the claim is there, and a token without it never expires
      if (typeof claims?.exp !== 'number') {
        throw new jwt.JsonWebTokenError('jwt has no numeric exp claim');
      }
    } catch(err) {
      return {
        valid: false,
        status: 'invalid approov token',
        error_name: err.name,
        error_message: err.message,
        error_expired_at: err.expiredAt
      };
    }
  }
  return { valid: true, status: 'valid approov token', claims };
}

export { assertApproovSecret, verifyToken };
