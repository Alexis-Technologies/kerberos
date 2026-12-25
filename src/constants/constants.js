const { parseConstantsShape } = require('./validation/index.js');
const { assertConstantsShape } = require('../shape-checks.js');

/**
 * Represents a reusable constants bag.
 */
class Constants {
  /** Parses a constants shape with the configured validation backend. */
  static parseShape(shape, options = {}) {
    return parseConstantsShape(shape, options);
  }

  #shape = null;

  constructor(shape, options = {}) {
    this.#shape = Constants.parseShape(shape, options);
    assertConstantsShape(this.#shape, 'constants');
  }

  get shape() {
    return this.#shape;
  }

  /** Returns the parsed constants object. */
  get() {
    return this.shape;
  }
}

module.exports = { Constants };
