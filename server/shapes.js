const SHAPES = Object.freeze([ 'Circle', 'Rectangle', 'Square', 'Triangle' ]);

const randomShape = () => SHAPES[Math.floor(Math.random() * SHAPES.length)];

// Published quickstarts call /v1/hello, /v3/hello and /v5/hello. Keep the
// original public JSON response so those apps keep working.
const HELLO = 'Hello, World!';

const versionedHello = (status) => async ctx => {
  ctx.body = { text: HELLO, status };
};

export { randomShape, versionedHello };
