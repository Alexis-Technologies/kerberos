const { assertMocks } = require('./mock-checks.js');
const { ResourceMock } = require('./resource-mock.js');

/**
 * Collection of named resource fixtures used in tests.
 */
class ResourcesMock {
  #resources = new Map();

  constructor(resources) {
    assertMocks(resources, ResourceMock, 'resources');
    if (Array.isArray(resources)) {
      for (const resource of resources) this.#resources.set(resource.name, resource);
    } else {
      for (const name in resources) {
        if (!Object.prototype.hasOwnProperty.call(resources, name)) continue;
        const resource = resources[name];
        const mock = new ResourceMock({ ...resource, name });
        this.#resources.set(mock.name, mock);
      }
    }
  }

  get mocks() {
    return [...this.#resources.values()];
  }

  get(name) {
    return this.#resources.get(name);
  }

  getById(id) {
    for (const resource of this.#resources.values()) if (resource.id === id) return resource;
    return undefined;
  }
}

module.exports = { ResourcesMock };
