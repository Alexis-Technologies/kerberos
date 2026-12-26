const { createPolicyCache } = require('./src/caching/policy-cache.js');
const { createCacheReader } = require('./src/caching/reader.js');

module.exports = { createCacheReader, createPolicyCache };
