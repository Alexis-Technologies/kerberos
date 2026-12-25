/**
 * What the rest of the engine needs to know about a compiled `{ $expr }`
 * without loading the interpreter: `Conditions` is part of the `/relations`
 * bundle, the codec is not.
 */

const { KerberosExprError } = require('../errors.js');

// Compiled `{ $expr }` closures carry their source/AST under this symbol so the
// query planner (src/planning/) can partially evaluate them. Non-enumerable,
// and both the meta wrapper and the AST itself are frozen (the AST deeply, at
// parse time) — the shared cached AST cannot be mutated through this seam.
const EXPR_META = Symbol('kerberos.exprMeta');

const wrongType = (message) => new KerberosExprError(message, { code: 'ALX_ERR_EXPR_TYPE' });

const describeOperand = (value) => {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'list';
  const type = typeof value;
  return type === 'object' ? 'map' : type;
};

/**
 * The value of a whole condition must be a boolean. A falsy value means "not
 * satisfied", like a missing attribute; a truthy one of another type is an
 * error, because the planner translates the same expression to `=== true`.
 */
const assertBooleanResult = (value) => {
  if (!value || value === true) return;
  throw wrongType(`A condition must be a boolean, got ${describeOperand(value)}`);
};

module.exports = { EXPR_META, assertBooleanResult, describeOperand, wrongType };
