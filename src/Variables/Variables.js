const { parseVariablesShape } = require('./validation');
const { KerberosPolicyError } = require('../errors.js');
const { isKerberosError, messageOf } = require('../error-tools.js');
const { setOwn } = require('../own-property.js');

const ignore = () => {};

const evaluate = (name, variable, req) => {
  let value = null;
  try {
    value = variable(req);
  } catch (error) {
    if (isKerberosError(error)) throw error;
    const options = { code: 'ALX_ERR_CONDITION_FAILED', cause: error };
    throw new KerberosPolicyError(`Variable "${name}" failed: ${messageOf(error)}`, options);
  }
  if (typeof value?.then !== 'function') return value;
  // A promise is truthy, so a condition over it would always hold.
  value.then(undefined, ignore);
  const message = `Variable "${name}" returned a promise. Variables are synchronous: load the data first and pass it in attr`;
  throw new KerberosPolicyError(message, { code: 'ALX_ERR_ASYNC_CONDITION' });
};

/**
 * Represents a set of lazily evaluated request variables.
 */
class Variables {
  /**
   * Parses a variables shape with the configured validation backend.
   *
   * @param {unknown} shape
   * @param {object} [options]
   * @returns {unknown}
   */
  static parseShape(shape, options = {}) {
    return parseVariablesShape(shape, options);
  }

  #shape = null;

  /**
   * @param {unknown} shape
   * @param {object} [options]
   */
  constructor(shape, options = {}) {
    this.#shape = Variables.parseShape(shape, options);
  }

  get shape() {
    return this.#shape;
  }

  /**
   * Evaluates all variable functions for a request.
   *
   * @param {Record<string, unknown>} req
   * @returns {Record<string, unknown>}
   */
  get(req) {
    const result = {};
    for (const name in this.#shape) {
      if (!Object.prototype.hasOwnProperty.call(this.#shape, name)) continue;
      const value = evaluate(name, this.#shape[name], req);
      setOwn(result, name, value);
    }
    return result;
  }
}

module.exports = { Variables };
