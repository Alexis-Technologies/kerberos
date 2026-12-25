const { parseConditionsShape } = require('./validation');
const { EXPR_META, assertBooleanResult } = require('../caching/expr-value.js');
const { KerberosPolicyError } = require('../errors.js');
const { isKerberosError, messageOf } = require('../error-tools.js');

const ignore = () => {};

/**
 * What a condition answered when it was not `true` or `false`. A promise is
 * truthy, so an `async` condition would always hold; an expression that yields
 * a truthy value of another type is a wrong attribute (`R.attr.isPublic` holding
 * `"no"`), and the planner reads the same expression as `=== true`. A plain
 * function keeps the JavaScript meaning of truthy.
 */
const toBoolean = (condition, answer) => {
  if (!answer) return false;
  if (typeof answer.then === 'function') {
    answer.then(undefined, ignore);
    const message =
      'A condition returned a promise. Conditions are synchronous: load the data first and pass it in attr';
    throw new KerberosPolicyError(message, { code: 'ALX_ERR_ASYNC_CONDITION' });
  }
  if (condition[EXPR_META]) assertBooleanResult(answer);
  return true;
};

const evaluate = (condition, req) => {
  let answer = false;
  try {
    answer = condition(req);
  } catch (error) {
    if (isKerberosError(error)) throw error;
    const options = { code: 'ALX_ERR_CONDITION_FAILED', cause: error };
    throw new KerberosPolicyError(`Condition failed: ${messageOf(error)}`, options);
  }
  return answer === true || answer === false ? answer : toBoolean(condition, answer);
};

/**
 * Evaluates condition trees used in policies, derived roles and outputs.
 */
class Conditions {
  /**
   * Parses a condition shape with the configured validation backend.
   *
   * @param {unknown} shape
   * @param {object} [options]
   * @returns {unknown}
   */
  static parseShape(shape, options = {}) {
    return parseConditionsShape(shape, options);
  }

  #strategies = {
    any: (conds, req) => {
      if (!Array.isArray(conds) || !conds.length) return false;
      for (const cond of conds) if (this.isFulfilled(req, cond)) return true;
      return false;
    },
    all: (conds, req) => {
      if (!Array.isArray(conds) || !conds.length) return false;
      for (const cond of conds) if (!this.isFulfilled(req, cond)) return false;
      return true;
    },
    none: (conds, req) => {
      if (!Array.isArray(conds) || !conds.length) return false;
      for (const cond of conds) if (this.isFulfilled(req, cond)) return false;
      return true;
    },
  };

  #shape = null;

  /**
   * @param {unknown} shape
   * @param {object} [options]
   */
  constructor(shape, options = {}) {
    this.#shape = Conditions.parseShape(shape, options);
  }

  get shape() {
    return this.#shape;
  }

  /**
   * Evaluates the current condition or a nested condition against the request.
   *
   * @param {Record<string, unknown>} req
   * @param {unknown} [condition]
   * @returns {boolean}
   */
  isFulfilled(req, condition = undefined) {
    const cond = condition === undefined ? this.#shape.match : condition;
    if (typeof cond === 'function') return evaluate(cond, req);
    // Fail closed on invalid nested leaves (e.g. `{ all: [false] }` without a
    // validator). Using `||` here would treat falsy nested values as "missing"
    // and recurse back to the root match, causing stack overflow.
    if (typeof cond !== 'object' || cond === null) return false;

    const strategyKeys = Object.keys(cond);
    // Fail closed when no strategy is present (e.g. `{ match: {} }` without a
    // validation backend). An empty results set would otherwise vacuously
    // evaluate to `true` and turn a broken conditional rule into an unconditional match.
    if (!strategyKeys.length) return false;

    const results = new Set();
    for (const strategyKey of strategyKeys) {
      // Own-property lookup only. An inherited key such as `constructor`,
      // `toString` or `valueOf` would otherwise resolve to an inherited
      // Object.prototype function (truthy), bypass the `!strategy` skip below,
      // and — since that function never returns `false` — make a broken
      // conditional rule evaluate as an unconditional match (fail-open).
      if (!Object.prototype.hasOwnProperty.call(this.#strategies, strategyKey)) continue;
      const strategy = this.#strategies[strategyKey];
      // Forward-compat: ignore unknown keys (schemas allow additional properties).
      if (!strategy) continue;
      const result = strategy(cond[strategyKey], req);
      results.add(result);
    }
    // Only unknown/extra keys were present (e.g. `{ description: '...' }`).
    if (!results.size) return false;
    return !results.has(false);
  }
}

module.exports = { Conditions };
