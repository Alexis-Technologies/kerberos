const { assertConstantsShape } = require('../shape-checks.js');

/**
 * Represents a reusable constants bag.
 */
class Constants {
  #shape = null;

  constructor(shape) {
    assertConstantsShape(shape, 'constants');
    this.#shape = shape;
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
