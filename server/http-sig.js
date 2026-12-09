// shapes api server - HTTP message signature verification (RFC 9421)
//
// The Approov service layers send one Signature and one Signature-Input dictionary. It holds an `install` member
// (ecdsa-p256-sha256, signed with a key held on the device), an `account` member (hmac-sha256, signed with a key
// derived from the app's Approov account secret), or both.
//
// This API checks `install` members only, with the token's ipk claim. It never checks `account` members: every
// Approov account can call this API, and each account's message signing secret is private to that account, so the
// server cannot hold the key. An `account` member is accepted next to an `install` member and reported as not
// checked, in the response and in the request log.

import crypto, { createPublicKey } from 'crypto';
import { debug } from './utils.js';
import { MAX_BODY_BYTES, readRawBody } from './raw-body.js';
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
const TOKEN_COMPONENT = 'approov-token';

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

// A token with an installation public key (ipk) means the request must carry an install signature.
const signatureRequired = (claims) => Boolean(claims?.ipk);

const ACCOUNT_NOT_CHECKED = {
    member: 'account',
    result: 'not_checked',
    reason: 'account signatures use a secret that is private to each Approov account, so this API cannot check them'
};

// Whether the request carries an `account` signature member, read from Signature-Input without checking it.
const hasAccountSignature = (ctx) => /(^|,)\s*account\s*=/.test(ctx.get('Signature-Input') || '');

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

const verifyInstallMember = (entry, publicKey) => {
    if (entry.algorithm && entry.algorithm.toLowerCase() !== ALGORITHM_FOR_MEMBER.install) {
        return { member: 'install', result: 'invalid', reason: `unexpected alg ${entry.algorithm}`, code: 'unexpected_alg' };
    }

    const signature = Buffer.from(entry.signature, 'base64');
    const dsaEncoding = signature.length === 64 ? 'ieee-p1363' : 'der';
    for (const base of signatureBaseVariants(entry.base)) {
        if (crypto.verify('sha256', Buffer.from(base), { key: publicKey, dsaEncoding }, signature)) {
            return { member: 'install', result: 'valid' };
        }
    }
    return {
        member: 'install',
        result: 'invalid',
        reason: 'signature does not match',
        code: 'signature_mismatch',
        details: { covered_components: coveredComponents(entry.params), signature_base: entry.base }
    };
};

// The components an RFC 9421 member covers, from its serialized Signature-Input parameters. Only the inner list
// counts: a parameter such as keyid="approov-token" does not cover the header.
const coveredComponents = (params) => {
    const list = params.match(/^\(([^)]*)\)/);
    return list ? [...list[1].matchAll(/"([^"]+)"/g)].map(match => match[1]) : [];
};

// Checks that apply to every member before its signature is checked.
const checkParameters = (entry, nowSeconds) => {
    if (!coveredComponents(entry.params).includes(TOKEN_COMPONENT)) {
        return { reason: 'signature does not cover the approov token', code: 'token_not_covered',
            details: { covered_components: coveredComponents(entry.params) } };
    }
    if (typeof entry.created !== 'number') {
        return { reason: 'signature has no created time', code: 'created_missing' };
    }
    const timing = { created: entry.created, server_time: nowSeconds, difference_seconds: entry.created - nowSeconds };
    if (entry.created > nowSeconds + CLOCK_SKEW_SECONDS) {
        return { reason: 'signature created in the future', code: 'signature_time', details: timing };
    }
    if (entry.created < nowSeconds - CLOCK_SKEW_SECONDS) {
        return { reason: 'signature too old', code: 'signature_time', details: timing };
    }
    if (typeof entry.expires === 'number' && entry.expires < nowSeconds - CLOCK_SKEW_SECONDS) {
        return { reason: 'signature expired', code: 'signature_time', details: { ...timing, expires: entry.expires } };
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

// verifyHTTPSig checks the request's install signature with the token's ipk claim.
//
// ctx: the Koa context of the request
// claims: the verified Approov token claims
// return: { valid, status, members } where members lists the result for each signature member. When an install
// member was found, `signed` holds its covered components and the signature base the server rebuilt.
const verifyHTTPSig = async (ctx, claims) => {
    debug('>>> Check HTTP message signature <<<');

    let publicKey;
    try {
        publicKey = publicKeyFromClaim(claims.ipk);
    } catch (error) {
        debug(`Invalid message signature key: ${error}`);
        return {
            valid: false,
            status: 'invalid message signature public key',
            code: 'invalid_ipk',
            error_name: error.name,
            error_message: error.message
        };
    }

    // Check the digest header if it exists (pass the node request object (ctx.req), *not* the Koa request object)
    if (ctx.req.headers['content-digest'] || ctx.req.headers['digest']) {
        // Routes without a body of their own leave the body unread, so read it here. Hashing an empty body instead
        // would reject every request whose body is not empty.
        let requestBody = ctx.request.rawBody;
        if (requestBody === undefined) {
            const { body, size } = await readRawBody(ctx.req);
            if (size > MAX_BODY_BYTES) {
                return {
                    valid: false,
                    status: `request body over ${MAX_BODY_BYTES} bytes, too large to check its digest`,
                    code: 'body_too_large',
                    details: { body_bytes: size, max_body_bytes: MAX_BODY_BYTES }
                };
            }
            requestBody = body;
            ctx.request.rawBody = body;
        }
        const digestVerified = await verifyDigestHeader(ctx.req, requestBody, true, (...args) => debug(args.map(arg => JSON.stringify(arg)).join(' ')));
        if (!digestVerified) {
            return { valid: false, status: 'invalid digest header', code: 'content_digest_mismatch' };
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
            return { valid: false, status: 'unsupported message signature format', code: 'signature_malformed' };
        }
    } catch (error) {
        debug(`Malformed message signature: ${error}`);
        const sent = Boolean(ctx.req.headers.signature || ctx.req.headers['signature-input']);
        return {
            valid: false,
            status: 'malformed message signature',
            code: sent ? 'signature_malformed' : 'signature_missing',
            error_name: error.name,
            error_message: error.message
        };
    }

    const nowSeconds = Math.floor(Date.now() / 1000);
    const members = [];
    let signed;
    for (const [label, entry] of parsedSignature.value) {
        const member = ALGORITHM_FOR_MEMBER[label] ? label :
            Object.keys(ALGORITHM_FOR_MEMBER).find(name => ALGORITHM_FOR_MEMBER[name] === entry.algorithm?.toLowerCase());
        if (member === 'account') {
            members.push(ACCOUNT_NOT_CHECKED);
            continue;
        }
        if (member !== 'install') {
            members.push({ member: label, result: 'not_checked', reason: 'unknown signature label' });
            continue;
        }
        // The first install member decides the result, so report what that member signed.
        signed ??= { covered_components: coveredComponents(entry.params), signature_base: entry.base };
        const problem = checkParameters(entry, nowSeconds);
        members.push(problem ? { member: 'install', result: 'invalid', ...problem } : verifyInstallMember(entry, publicKey));
    }

    const install = members.find(result => result.member === 'install');
    if (!install) {
        // Accepting only an account member would let any request skip the install check with a signature that is
        // never checked.
        const status = members.some(result => result.member === 'account') ?
            'install message signature required: account signatures are not checked by this API' :
            'install message signature required';
        return { valid: false, status, code: 'install_signature_required', members };
    }
    if (install.result !== 'valid') {
        const status = install.reason === 'signature does not match' ? 'invalid message signature' : `invalid message signature: ${install.reason}`;
        return { valid: false, status, code: install.code, details: install.details, members, signed };
    }
    return { valid: true, status: 'valid install message signature', members, signed };
};

export { ACCOUNT_NOT_CHECKED, hasAccountSignature, signatureRequired, verifyHTTPSig };
