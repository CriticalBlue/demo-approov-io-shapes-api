// shapes api server - HTTP message signature verification (RFC 9421)
//
// The Approov service layers send one Signature and one Signature-Input dictionary. It holds an `install` member
// (ecdsa-p256-sha256, verified with the token's ipk claim), an `account` member (hmac-sha256, verified with a key
// derived for the token's device), or both. A request passes when at least one member verifies and no member that
// could be checked fails. A member the server has no key for is logged as not verified and does not fail the request.

import crypto, { createPublicKey } from 'crypto';
import { debug } from './utils.js';
// To add the following dependency to an ESM project, run:
// npm install git+https://github.com/misskey-dev/node-http-message-signatures.git
import { verifyDigestHeader, parseRequestSignature } from '@misskey-dev/node-http-message-signatures';

// A signature must bind the method and the request target. The service layers sign @target-uri; @path is still
// accepted. The library drops a member that lacks any listed component, so try each set in turn.
const REQUIRED_SIGNATURE_COMPONENT_SETS = [
    ['@method', '@target-uri'],
    ['@method', '@path']
];

// Every signing layer version covers the token header, so a signature cannot be moved to another token.
const TOKEN_COMPONENT = '"approov-token"';

// 3.5.x layers take `created` from the device clock, so allow for a device clock that is off by a few minutes.
// Signatures older than this are refused even though they also carry a 15 s `expires`.
const CLOCK_SKEW_SECONDS = 300;

const ALGORITHM_FOR_MEMBER = {
    install: 'ecdsa-p256-sha256',
    account: 'hmac-sha256'
};

// okhttp 3.5.2-3.5.7 and React Native Android 3.5.8-3.5.9 send `install="<base64>"`, an RFC 8941 String, instead of
// the Byte Sequence `install=:<base64>:`. The bytes are the same, so rewrite the String form before parsing.
const normalizeSignatureHeader = (value) => value.replace(
    /(^|,)(\s*[a-z*][a-z0-9_\-.*]*)="([A-Za-z0-9+/]+={0,2})"/g,
    '$1$2=:$3:'
);

const accountMessageSigningSecret = () => {
    const value = process.env.APPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET || '';
    return value ? Buffer.from(value, 'base64url') : null;
};

// The account message signing secret is optional. When it is set it must look like a real secret.
const assertAccountMessageSigningSecret = () => {
    const secret = accountMessageSigningSecret();
    if (secret && secret.length < 32) {
        throw new Error('APPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET must decode to at least 32 bytes');
    }
};

// The SDK signs the account member with a key for its own device: HMAC-SHA-512 of the account message signing
// secret and the device ID from the token's `did` claim. Never use the secret itself as the HMAC key.
const accountKeyForDevice = (secret, deviceId) => {
    const deviceIdBytes = Buffer.from(deviceId, 'base64');
    if (deviceIdBytes.length === 0) {
        throw new Error('token has an empty did claim');
    }
    return crypto.createHmac('sha512', secret).update(deviceIdBytes).digest();
};

const publicKeyFromClaim = (publicKey) => {
    if (typeof publicKey !== 'string' || publicKey.length === 0 || publicKey.length > 4096) {
        throw new Error('invalid public key claim');
    }

    const unpadded = publicKey.replace(/=+$/, '');
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(publicKey) || publicKey.length % 4 === 1) {
        throw new Error('invalid public key encoding');
    }

    const publicKeyBuffer = Buffer.from(publicKey, 'base64');
    if (publicKeyBuffer.length === 0 || publicKeyBuffer.toString('base64').replace(/=+$/, '') !== unpadded) {
        throw new Error('non-canonical public key encoding');
    }

    const publicKeyObject = createPublicKey({
        key: publicKeyBuffer,
        format: 'der',
        type: 'spki'
    });
    if (publicKeyObject.asymmetricKeyType !== 'ec' || publicKeyObject.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
        throw new Error('message signing requires an EC P-256 public key');
    }

    return publicKeyObject;
};

// The keys this request's token lets us check, by member.
const verificationKeys = (claims) => {
    const keys = {};
    if (claims?.ipk) {
        keys.install = { publicKey: publicKeyFromClaim(claims.ipk) };
    }
    const secret = accountMessageSigningSecret();
    if (claims?.mskid && secret && typeof claims.did === 'string') {
        keys.account = { key: accountKeyForDevice(secret, claims.did) };
    }
    return keys;
};

// Whether this token means the request must carry a signature we can check.
const signatureRequired = (claims) =>
    Boolean(claims?.ipk) || Boolean(claims?.mskid && accountMessageSigningSecret() && claims?.did);

// Apple layers sign @target-uri as the app wrote the URL, so an explicit :443 can be in the signed value even though
// it never reaches the server. Try the base with and without it.
const signatureBaseVariants = (base) => {
    const variants = [base];
    const match = base.match(/^"@target-uri": (https:\/\/[^/:?#\s]+)([/?][^\n]*)?$/m);
    if (match) {
        variants.push(base.replace(match[0], `"@target-uri": ${match[1]}:443${match[2] || ''}`));
    }
    return variants;
};

const verifyMember = (member, entry, keys) => {
    if (keys[member] === undefined) {
        return { member, result: 'not_verified', reason: `no ${member} key for this token` };
    }
    if (entry.algorithm && entry.algorithm.toLowerCase() !== ALGORITHM_FOR_MEMBER[member]) {
        return { member, result: 'invalid', reason: `unexpected alg ${entry.algorithm}` };
    }

    const signature = Buffer.from(entry.signature, 'base64');
    for (const base of signatureBaseVariants(entry.base)) {
        let valid;
        if (member === 'install') {
            const dsaEncoding = signature.length === 64 ? 'ieee-p1363' : 'der';
            valid = crypto.verify('sha256', Buffer.from(base), { key: keys.install.publicKey, dsaEncoding }, signature);
        } else {
            const expected = crypto.createHmac('sha256', keys.account.key).update(base).digest();
            valid = expected.length === signature.length && crypto.timingSafeEqual(expected, signature);
        }
        if (valid) {
            return { member, result: 'valid' };
        }
    }
    return { member, result: 'invalid', reason: 'signature does not match' };
};

// Checks that apply to every member before its signature is checked.
const checkParameters = (entry, nowSeconds) => {
    if (!entry.params.includes(TOKEN_COMPONENT)) {
        return 'signature does not cover the approov token';
    }
    if (typeof entry.created !== 'number') {
        return 'signature has no created time';
    }
    if (entry.created > nowSeconds + CLOCK_SKEW_SECONDS) {
        return 'signature created in the future';
    }
    if (entry.created < nowSeconds - CLOCK_SKEW_SECONDS) {
        return 'signature too old';
    }
    if (typeof entry.expires === 'number' && entry.expires < nowSeconds - CLOCK_SKEW_SECONDS) {
        return 'signature expired';
    }
    return null;
};

const parseBoundSignature = (request) => {
    let lastError;
    for (const requiredComponents of REQUIRED_SIGNATURE_COMPONENT_SETS) {
        try {
            return parseRequestSignature(request, {
                requiredComponents: { rfc9421: requiredComponents },
                // checkParameters applies the time limits and names the reason, so keep the library's check loose
                clockSkew: { forward: 24 * 3600 * 1000, delay: 24 * 3600 * 1000 }
            });
        } catch (error) {
            lastError = error;
        }
    }
    throw lastError;
};

// verifyHTTPSig checks the request's message signature against the keys the Approov token gives.
//
// ctx: the Koa context of the request
// claims: the verified Approov token claims
// return: { valid, status, members } where members lists the result for each signature member
const verifyHTTPSig = async (ctx, claims) => {
    debug('>>> Check HTTP message signature <<<');

    let keys;
    try {
        keys = verificationKeys(claims);
    } catch (error) {
        debug(`Invalid message signature key: ${error}`);
        return {
            valid: false,
            status: 'invalid message signature public key',
            error_name: error.name,
            error_message: error.message
        };
    }

    // Check the digest header if it exists (pass the node request object (ctx.req), *not* the Koa request object)
    if (ctx.req.headers['content-digest'] || ctx.req.headers['digest']) {
        const requestBody = ctx.request.rawBody || '';
        const digestVerified = await verifyDigestHeader(ctx.req, requestBody, true, (...args) => debug(args.map(arg => JSON.stringify(arg)).join(' ')));
        if (!digestVerified) {
            return { valid: false, status: 'invalid digest header' };
        }
    }

    // Parse a copy of the request so a rewritten Signature header never reaches the request log.
    const signatureHeader = ctx.req.headers.signature;
    const request = {
        method: ctx.req.method,
        url: ctx.req.url,
        headers: {
            ...ctx.req.headers,
            ...(typeof signatureHeader === 'string' ? { signature: normalizeSignatureHeader(signatureHeader) } : {})
        }
    };

    let parsedSignature;
    try {
        parsedSignature = parseBoundSignature(request);
        if (parsedSignature.version !== 'rfc9421') {
            return { valid: false, status: 'unsupported message signature format' };
        }
    } catch (error) {
        debug(`Malformed message signature: ${error}`);
        return {
            valid: false,
            status: 'malformed message signature',
            error_name: error.name,
            error_message: error.message
        };
    }

    const nowSeconds = Math.floor(Date.now() / 1000);
    const members = [];
    for (const [label, entry] of parsedSignature.value) {
        const member = ALGORITHM_FOR_MEMBER[label] ? label :
            Object.keys(ALGORITHM_FOR_MEMBER).find(name => ALGORITHM_FOR_MEMBER[name] === entry.algorithm?.toLowerCase());
        if (!member) {
            members.push({ member: label, result: 'not_verified', reason: 'unknown signature label' });
            continue;
        }
        const problem = checkParameters(entry, nowSeconds);
        members.push(problem ? { member: label, result: 'invalid', reason: problem } : verifyMember(member, entry, keys));
    }

    const failed = members.find(result => result.result === 'invalid');
    if (failed) {
        const status = failed.reason === 'signature does not match' ? 'invalid message signature' : `invalid message signature: ${failed.reason}`;
        return { valid: false, status, members };
    }
    if (!members.some(result => result.result === 'valid')) {
        return { valid: false, status: 'no verifiable message signature', members };
    }
    return { valid: true, status: 'valid HTTP message signature', members };
};

export { assertAccountMessageSigningSecret, signatureRequired, verifyHTTPSig };
