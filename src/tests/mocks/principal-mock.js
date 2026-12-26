const { assertPrincipalMock } = require('./mock-checks.js');

/**
 * Represents a named principal fixture used by the test helpers.
 */
class PrincipalMock {
  #shape = null;

  constructor(shape) {
    assertPrincipalMock(shape);
    this.#shape = shape;
  }

  get id() {
    return this.#shape.id;
  }

  get name() {
    return this.#shape.name;
  }

  get roles() {
    return this.#shape.roles;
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

module.exports = { PrincipalMock };
