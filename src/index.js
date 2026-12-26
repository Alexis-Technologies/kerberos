// Build the package surface only from `...require('./file.js')` re-export
// spreads. cjs-module-lexer (Node's CJS→ESM named-export analyzer) follows
// those and shorthand identifier keys, but BAILS — silently dropping every
// later export from the ESM named surface — on a `...localVariable` spread, a
// `key: obj.member` property, or a bare-directory specifier (`./conditions`
// without `/index.js`). So: explicit `/index.js` paths and no local-var
// spreads. The codec, the cache, the planner, telemetry and logging are
// subpaths of their own: `tests/unit/bundle.test.js` keeps them out of here.
module.exports = {
  ...require('./constants/index.js'),
  ...require('./conditions/index.js'),
  ...require('./outputs/index.js'),
  ...require('./variables/index.js'),
  ...require('./resource-policy/index.js'),
  ...require('./principal-policy/index.js'),
  ...require('./role-policy/index.js'),
  ...require('./derived-roles/index.js'),
  ...require('./kerberos.js'),
  ...require('./errors.js'),
  ...require('./tokens.js'),
};
