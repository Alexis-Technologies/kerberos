const { assertMocks } = require('./mock-checks.js');
const { ResourceMock } = require('./resource-mock.js');
const { ResourcesMockZodSchemas } = require('./schemas/index.js');
const { parseResourcesMockShape } = require('./validation/index.js');

/**
 * Collection of named resource fixtures used in tests.
 */
class ResourcesMock {
  /** Parses resources mocks with the configured validation backend. */
  static parseShape(shape, options = {}) {
    return parseResourcesMockShape(shape, ResourceMock, options);
  }

  #resources = new Map();

  constructor(resources, options = {}) {
    const parsedResources = ResourcesMock.parseShape(resources, options);
    assertMocks(parsedResources, ResourceMock, 'resources');
    if (Array.isArray(parsedResources)) {
      for (const resource of parsedResources) this.#resources.set(resource.name, resource);
    } else {
      for (const name in parsedResources) {
        if (!Object.prototype.hasOwnProperty.call(parsedResources, name)) continue;
        const resource = parsedResources[name];
        const mock = new ResourceMock({ ...resource, name }, options);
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

module.exports = { ResourcesMock, ResourcesMockZodSchemas };
