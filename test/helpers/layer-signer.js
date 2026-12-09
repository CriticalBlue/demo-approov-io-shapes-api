// Builds Signature-Input and Signature headers the way the Approov service layers do (RFC 9421).
//
// Defaults follow the layers' default factory: @method, @target-uri, the token header and the trace header when
// present, created and expires (created + 15 s), alg, and the install member (ecdsa-p256-sha256, raw r||s).
// Options cover the ways real layer versions differ:
//   members: ['install'], ['account'] or ['install', 'account']
//   components: the covered components, in order
//   paramOrder: 'alg-first' (3.5.x) or 'alg-last' (most 3.7.x)
//   encoding: 'byte-sequence' or 'quoted-string' (okhttp 3.5.2-3.5.7, React Native Android 3.5.8-3.5.9)
//   targetUri: the @target-uri value exactly as the layer signs it
//   created: the created time in seconds, for clock skew tests
//   extraParams: text added to the end of the signature parameters, for example ';keyid="x"'
import crypto from 'crypto';

export const accountKeyFor = (accountSecret, deviceId) =>
  crypto.createHmac('sha512', accountSecret).update(Buffer.from(deviceId, 'base64')).digest();

const componentValue = (component, request) => {
  if (component === '@method') return request.method;
  if (component === '@target-uri') return request.targetUri;
  if (component === '@path') return new URL(request.targetUri).pathname;
  if (component === '@authority') return new URL(request.targetUri).host;
  const value = request.headers[component];
  if (value === undefined) throw new Error(`no header for covered component ${component}`);
  return String(value).trim();
};

export const signLikeLayer = (request, keys, options = {}) => {
  const members = options.members || ['install'];
  const created = options.created ?? Math.floor(Date.now() / 1000);
  const expires = created + 15;
  const components = options.components ||
    ['@method', '@target-uri', 'approov-token', ...(request.headers['approov-traceid'] !== undefined ? ['approov-traceid'] : [])];
  const inputs = [];
  const signatures = [];

  for (const member of members) {
    const alg = member === 'install' ? 'ecdsa-p256-sha256' : 'hmac-sha256';
    const list = `(${components.map(component => `"${component}"`).join(' ')})`;
    const params = options.paramOrder === 'alg-last'
      ? `${list};created=${created};expires=${expires};alg="${alg}"`
      : `${list};alg="${alg}";created=${created};expires=${expires}`;
    const signedParams = params + (options.extraParams || '');
    const base = [
      ...components.map(component => `"${component}": ${componentValue(component, request)}`),
      `"@signature-params": ${signedParams}`
    ].join('\n');

    const signature = member === 'install'
      ? crypto.sign('sha256', Buffer.from(base), { key: keys.installPrivateKey, dsaEncoding: 'ieee-p1363' })
      : crypto.createHmac('sha256', keys.accountKey).update(base).digest();
    const encoded = options.encoding === 'quoted-string'
      ? `${member}="${signature.toString('base64')}"`
      : `${member}=:${signature.toString('base64')}:`;

    inputs.push(`${member}=${signedParams}`);
    signatures.push(encoded);
  }

  return { 'Signature-Input': inputs.join(', '), Signature: signatures.join(', ') };
};
