const { parseConditionsShape } = require('./validation/index.js');
const { EXPR_META, assertBooleanResult } = require('../caching/expr-value.js');
const { KerberosPolicyError } = require('../errors.js');
const { isKerberosError, messageOf } = require('../error-tools.js');
const { assertConditionShape } = require('../shape-checks.js');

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

const isAnyFulfilled = (conditions, list, req) => {
  for (const condition of list) if (conditions.isFulfilled(req, condition)) return true;
  return false;
};

const areAllFulfilled = (conditions, list, req) => {
  for (const condition of list) if (!conditions.isFulfilled(req, condition)) return false;
  return true;
};

// No prototype: `constructor` must not read as an operator.
const OPERATORS = {
  __proto__: null,
  any: isAnyFulfilled,
  all: areAllFulfilled,
  none: (conditions, list, req) => !isAnyFulfilled(conditions, list, req),
};

/**
 * Evaluates condition trees used in policies, derived roles and outputs.
 */
class Conditions {
  /** Parses a condition shape with the configured validation backend. */
  static parseShape(shape, options = {}) {
    return parseConditionsShape(shape, options);
  }

  #shape = null;

  constructor(shape, options = {}) {
    this.#shape = Conditions.parseShape(shape, options);
    assertConditionShape(this.#shape, 'condition');
  }

  get shape() {
    return this.#shape;
  }

  /**
   * Evaluates the condition, or one nested in it, against the request. The
   * constructor has checked the tree, so what is not a condition here came from
   * the caller and does not hold.
   */
  isFulfilled(req, condition = this.#shape.match) {
    if (typeof condition === 'function') return evaluate(condition, req);
    if (typeof condition !== 'object' || condition === null) return false;
    const operators = Object.keys(condition);
    let isFulfilled = operators.length > 0;
    for (const operator of operators) {
      const holds = OPERATORS[operator];
      const list = condition[operator];
      const isKnown = holds !== undefined && Array.isArray(list) && list.length > 0;
      if (!isKnown || !holds(this, list, req)) isFulfilled = false;
    }
    return isFulfilled;
  }
}

module.exports = { Conditions };
