const { assertMocks } = require('./mock-checks.js');
const { PrincipalMock } = require('./principal-mock.js');
const { PrincipalsMockZodSchemas } = require('./schemas/index.js');
const { parsePrincipalsMockShape } = require('./validation/index.js');

/**
 * Collection of named principal fixtures used in tests.
 */
class PrincipalsMock {
  /** Parses principals mocks with the configured validation backend. */
  static parseShape(shape, options = {}) {
    return parsePrincipalsMockShape(shape, PrincipalMock, options);
  }

  #principals = new Map();

  constructor(principals, options = {}) {
    const parsedPrincipals = PrincipalsMock.parseShape(principals, options);
    assertMocks(parsedPrincipals, PrincipalMock, 'principals');
    if (Array.isArray(parsedPrincipals)) {
      for (const principal of parsedPrincipals) this.#principals.set(principal.name, principal);
    } else {
      for (const name in parsedPrincipals) {
        if (!Object.prototype.hasOwnProperty.call(parsedPrincipals, name)) continue;
        const principal = parsedPrincipals[name];
        const mock = new PrincipalMock({ ...principal, name }, options);
        this.#principals.set(mock.name, mock);
      }
    }
  }

  get mocks() {
    return [...this.#principals.values()];
  }

  get(name) {
    return this.#principals.get(name);
  }
}

module.exports = { PrincipalsMockZodSchemas, PrincipalsMock };
