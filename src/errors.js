/**
 * Every error of the package. The constructor is `Error`'s own
 * `(message, options)`: `cause`, `code`, `details` and the fields of a class
 * arrive in `options`. `code` is the machine-readable identity and says WHY the
 * call failed, not which class it is; the first code of a class is its default.
 * The codes are a public contract: `tests/unit/error-codes.test.js` holds them equal
 * to the unions of the `.d.ts` files and to the table of `docs/api/errors.md`.
 */

const CONFIG = 'ALX_ERR_INVALID_OPTION';
const POLICY = 'ALX_ERR_INVALID_POLICY';
const VALIDATION = 'ALX_ERR_VALIDATION';
const CACHE = 'ALX_ERR_CACHE_READ';
const CODEC = 'ALX_ERR_CORRUPT_DOCUMENT';
const EXPR = 'ALX_ERR_EXPR_SYNTAX';
const RELATIONS = 'ALX_ERR_RELATION_SCHEMA';
const HOOK = 'ALX_ERR_HOOK_FAILED';
const HOOK_TIMEOUT = 'ALX_ERR_HOOK_TIMEOUT';

/**
 * A wrong option, event name, listener or helper argument: a programming
 * error, thrown where the mistake is made. Extends `TypeError`, which is what
 * these cases threw before they had a class of their own.
 */
class KerberosConfigError extends TypeError {
  constructor(message, options = {}) {
    super(message, options);
    this.name = 'KerberosConfigError';
    this.code = options.code ?? CONFIG;
    this.details = options.details ?? null;
  }
}

/** A policy or derived-roles document the engine refuses to run, or a condition of one that failed. */
class KerberosPolicyError extends Error {
  constructor(message, options = {}) {
    super(message, options);
    this.name = 'KerberosPolicyError';
    this.code = options.code ?? POLICY;
    this.details = options.details ?? null;
  }
}

/**
 * Request arguments that fail validation. Always propagates to the caller,
 * whatever `onError` says: a malformed request is a programming error, not an
 * authorization deny.
 */
class KerberosValidationError extends Error {
  constructor(message, options = {}) {
    super(message, options);
    this.name = 'KerberosValidationError';
    this.code = options.code ?? VALIDATION;
    this.details = options.details ?? null;
  }
}

/** A cache backend that failed while a dynamic policy was resolved, after the configured attempts. */
class KerberosCacheError extends Error {
  constructor(message, options = {}) {
    super(message, options);
    this.name = 'KerberosCacheError';
    this.code = options.code ?? CACHE;
    this.details = options.details ?? null;
  }
}

/** A cached document that cannot be deserialized or constructed. Deterministic, so never retried. */
class KerberosCodecError extends Error {
  constructor(message, options = {}) {
    super(message, options);
    this.name = 'KerberosCodecError';
    this.code = options.code ?? CODEC;
    this.details = options.details ?? null;
  }
}

/** An expression that uses a construct the safe evaluator refuses to parse or evaluate. */
class KerberosExprError extends Error {
  constructor(message, options = {}) {
    super(message, options);
    this.name = 'KerberosExprError';
    this.code = options.code ?? EXPR;
    this.details = options.details ?? null;
  }
}

/**
 * ReBAC failures: an invalid relation schema or tuple (at construction), a
 * guard hit while resolving, or a resolver that failed to answer.
 */
class KerberosRelationsError extends Error {
  constructor(message, options = {}) {
    super(message, options);
    this.name = 'KerberosRelationsError';
    this.code = options.code ?? RELATIONS;
    this.details = options.details ?? null;
  }
}

/**
 * A user lifecycle hook that threw, timed out (`timedOut: true`) or returned
 * an invalid replacement for the request arguments. `hook` names it and
 * `cause` is the original error. In the engine it follows `onError` like any
 * evaluation error; the relations resolver always propagates it. Hooks that
 * run on an already failed request are swallowed instead, so they can never
 * mask the original error.
 */
class KerberosHookError extends Error {
  constructor(message, options = {}) {
    super(message, options);
    this.name = 'KerberosHookError';
    this.hook = options.hook ?? null;
    this.timedOut = options.timedOut === true;
    this.code = options.code ?? (this.timedOut ? HOOK_TIMEOUT : HOOK);
    this.details = options.details ?? null;
  }
}

module.exports = {
  KerberosCacheError,
  KerberosCodecError,
  KerberosConfigError,
  KerberosExprError,
  KerberosHookError,
  KerberosPolicyError,
  KerberosRelationsError,
  KerberosValidationError,
};
