// Build the package surface only from `...require('./file.js')` re-export
// spreads. cjs-module-lexer (Node's CJS→ESM named-export analyzer) follows
// those and shorthand identifier keys, but BAILS — silently dropping every
// later export from the ESM named surface — on a `...localVariable` spread, a
// `key: obj.member` property, or a bare-directory specifier (`./schemas`
// without `/index.js`). So: explicit `/index.js` paths, no local-var spreads,
// and names whose home module must stay partly internal (codec seams, plan-node
// helpers) are funneled through `./public-exports.js`.
module.exports = {
  ...require('./constants/index.js'),
  ...require('./conditions/index.js'),
  ...require('./outputs/index.js'),
  ...require('./variables/index.js'),
  ...require('./resource-policy/index.js'),
  ...require('./principal-policy/index.js'),
  ...require('./role-policy/index.js'),
  ...require('./derived-roles/index.js'),
  ...require('./metadata/schemas/index.js'),
  ...require('./kerberos.js'),
  ...require('./errors.js'),
  ...require('./caching/cache.js'),
  ...require('./planning/expand.js'),
  ...require('./planning/sdk.js'),
  ...require('./public-exports.js'),
  ...require('./schemas/index.js'),
  ...require('./validation/index.js'),
};
