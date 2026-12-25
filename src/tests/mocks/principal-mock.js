const { assertPrincipalMock } = require('./mock-checks.js');
const { PrincipalMockZodSchemas } = require('./schemas/index.js');
const { parsePrincipalMockShape } = require('./validation/index.js');

/**
 * Represents a named principal fixture used by the test helpers.
 */
class PrincipalMock {
  /** Parses a principal mock shape with the configured validation backend. */
  static parseShape(shape, options = {}) {
    return parsePrincipalMockShape(shape, options);
  }

  #shape = null;

  constructor(shape, options = {}) {
    this.#shape = PrincipalMock.parseShape(shape, options);
    assertPrincipalMock(this.#shape);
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

module.exports = {
  PrincipalMock,
  PrincipalMockZodSchemas,
};
