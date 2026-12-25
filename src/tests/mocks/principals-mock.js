const { assertMocks } = require('./mock-checks.js');
const { PrincipalMock } = require('./principal-mock.js');

/**
 * Collection of named principal fixtures used in tests.
 */
class PrincipalsMock {
  #principals = new Map();

  constructor(principals) {
    assertMocks(principals, PrincipalMock, 'principals');
    if (Array.isArray(principals)) {
      for (const principal of principals) this.#principals.set(principal.name, principal);
    } else {
      for (const name in principals) {
        if (!Object.prototype.hasOwnProperty.call(principals, name)) continue;
        const principal = principals[name];
        const mock = new PrincipalMock({ ...principal, name });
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

module.exports = { PrincipalsMock };
