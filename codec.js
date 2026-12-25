// The codec has internal exports for the planner, so the public ones are named.
const { createSafeExprCodec, deserializePolicy, serializePolicy } = require('./src/caching/codec.js');

module.exports = { createSafeExprCodec, deserializePolicy, serializePolicy };
