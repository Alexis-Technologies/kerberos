const { assertResourceMock } = require('./mock-checks.js');
const { ResourceMockZodSchemas } = require('./schemas/index.js');
const { parseResourceMockShape } = require('./validation/index.js');

/**
 * Represents a named resource fixture used by the test helpers.
 */
class ResourceMock {
  /** Parses a resource mock shape with the configured validation backend. */
  static parseShape(shape, options = {}) {
    return parseResourceMockShape(shape, options);
  }

  #shape = null;

  constructor(shape, options = {}) {
    this.#shape = ResourceMock.parseShape(shape, options);
    assertResourceMock(this.#shape);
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

module.exports = { ResourceMock, ResourceMockZodSchemas };
