const { assertOutputShape } = require('../shape-checks.js');

const ignore = () => {};

/**
 * Evaluates policy outputs for activated rules.
 */
class Outputs {
  #shape = null;

  constructor(shape) {
    assertOutputShape(shape, 'output');
    this.#shape = shape;
  }

  get shape() {
    return this.#shape;
  }

  /** Builds the output payload for the current rule. */
  build(req, isConditionFulfilled, src) {
    try {
      let outputFunction = null;

      if (typeof this.#shape === 'function') {
        outputFunction = this.#shape;
      } else if (isConditionFulfilled && this.#shape.when.ruleActivated) {
        outputFunction = this.#shape.when.ruleActivated;
      } else if (!isConditionFulfilled && this.#shape.when.conditionNotMet) {
        outputFunction = this.#shape.when.conditionNotMet;
      }

      // No output branch configured for this activation state: emit nothing so
      // callers don't surface spurious `{ val: null }` outputs.
      if (!outputFunction) return null;

      const val = outputFunction(req) ?? null;
      if (typeof val?.then !== 'function') return { src, val };
      val.then(undefined, ignore);
      return { src, val: { error: 'Output function evaluation failed', message: 'returned a promise' } };
    } catch (error) {
      // If output function fails, add error information
      return { src, val: { error: 'Output function evaluation failed', message: error.message } };
    }
  }
}

module.exports = { Outputs };
