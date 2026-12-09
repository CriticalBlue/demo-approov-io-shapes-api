// shapes api server - read the raw request body
//
// The server has no body parser. The Content-Digest check needs the exact bytes the client sent, so they are read
// here, up to a limit. Bytes past the limit are read and dropped, so a response can still be sent.

const MAX_BODY_BYTES = 16 * 1024;

// return: { body, size } where body holds at most `limit` bytes and size counts every byte that arrived
const readRawBody = (req, limit = MAX_BODY_BYTES) => new Promise((resolve, reject) => {
  if (req.readableEnded) {
    resolve({ body: Buffer.alloc(0), size: 0 });
    return;
  }
  const chunks = [];
  let size = 0;
  req.on('data', chunk => {
    size += chunk.length;
    if (size <= limit) {
      chunks.push(chunk);
    }
  });
  req.on('end', () => resolve({ body: Buffer.concat(chunks), size }));
  req.on('error', reject);
});

export { MAX_BODY_BYTES, readRawBody };
