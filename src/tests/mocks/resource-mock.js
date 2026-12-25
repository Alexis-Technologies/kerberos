const { assertResourceMock } = require('./mock-checks.js');

/**
 * Represents a named resource fixture used by the test helpers.
 */
class ResourceMock {
  #shape = null;

  constructor(shape) {
    assertResourceMock(shape);
    this.#shape = shape;
  }

  get id() {
    return this.#shape.id;
  }

  get name() {
    return this.#shape.name;
  }

  get kind() {
    return this.#shape.kind;
  }

  get attr() {
    return this.#shape.attr;
  }

  get policyVersion() {
    return this.#shape.policyVersion;
  }

  get scope() {
    return this.#shape.scope;
  }
}

module.exports = { ResourceMock };
