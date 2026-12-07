// shapes api server - HTTP message signature verification

import { createPublicKey } from 'crypto';
import { debug } from './utils.js';
// To add the following dependency to an ESM project, run:
// npm install git+https://github.com/misskey-dev/node-http-message-signatures.git
import { verifyDigestHeader, parseRequestSignature, verifyParsedSignature } from '@misskey-dev/node-http-message-signatures';

// A signature must bind the method and the request target. The Approov service layers sign @target-uri by
// default; @path is still accepted. The library requires every listed component, so try each set in turn.
const REQUIRED_SIGNATURE_COMPONENT_SETS = [
    ['@method', '@target-uri'],
    ['@method', '@path']
];

const parseBoundSignature = (req) => {
    let lastError;
    for (const requiredComponents of REQUIRED_SIGNATURE_COMPONENT_SETS) {
        try {
            return parseRequestSignature(req, {
                requiredComponents: {
                    rfc9421: requiredComponents
                }
            });
        } catch (error) {
            lastError = error;
        }
    }
    throw lastError;
};

const publicKeyPEMFromClaim = (publicKey) => {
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

    return publicKeyObject.export({ type: 'spki', format: 'pem' });
};

// verifyHTTPSig verifies the signature of an HTTP message using the public key provided.
//
// ctx: the context of the request as specified by Koa (https://koajs.com/#request)
// publicKey: the public key to use for verification (the message signing secret from the Approov account for account
//     message signing or the public key from the Approov token for device message signing)
// return: an object with the following properties:
//     valid: a boolean indicating whether the signature is valid or not
//     status: a string with the status of the verification
const verifyHTTPSig = async (ctx, publicKey) => {
    debug('>>> Check HTTP message signature <<<');

    let publicKeyPEM;
    try {
        publicKeyPEM = publicKeyPEMFromClaim(publicKey);
    } catch (error) {
        debug(`Invalid message signature public key: ${error}`);
        return {
            valid: false,
            status: 'invalid message signature public key',
            error_name: error.name,
            error_message: error.message
        };
    }
    // Check the digest header if it exists (pass the node request object (ctx.req), *not* the Koa request object (ctx.request))
    if (ctx.req.headers['content-digest'] || ctx.req.headers['digest']) {
        const requestBody = ctx.request.rawBody || '';
        const digestVerified = await verifyDigestHeader(ctx.req, requestBody, true, (...args) => debug(args.map(arg => JSON.stringify(arg)).join(' ')));
        if (!digestVerified) {
            return { valid: false, status: 'invalid digest header' };
        }
    }

    // Check the signature
    let parsedSignature = null;
    try {
        // pass the node request object (ctx.req), *not* the Koa request object (ctx.request)
        parsedSignature = parseBoundSignature(ctx.req);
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

    // Verify the signature
    try {
        const signatureVerified = await verifyParsedSignature(parsedSignature, publicKeyPEM, (...args) => debug(args));
        if (!signatureVerified) {
            return { valid: false, status: 'invalid message signature' };
        }
    } catch (error) {
        debug(`Message signature error: ${error}`);
        return {
            valid: false,
            status: 'message signature error',
            error_name: error.name,
            error_message: error.message
        };
    }
    return { valid: true, status: 'valid HTTP message signature' };
}

export { verifyHTTPSig };
