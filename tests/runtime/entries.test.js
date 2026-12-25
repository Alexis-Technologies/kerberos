'use strict';

/**
 * The package as a consumer gets it: every entry by its name, through
 * `exports`, from CommonJS and from ESM.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const pkg = require('../../package.json');

const nameOf = (subpath) => (subpath === '.' ? pkg.name : `${pkg.name}${subpath.slice(1)}`);

describe('package entries', () => {
  for (const subpath of Object.keys(pkg.exports)) {
    if (subpath.endsWith('.json')) continue;
    const name = nameOf(subpath);

    it(`should load ${name} from CommonJS and ESM`, async () => {
      const required = require(name);
      const imported = await import(name);
      assert.ok(Object.keys(required).length > 0);
      for (const key of Object.keys(required)) assert.equal(imported[key], required[key], key);
      assert.equal(imported.default, required);
    });
  }

  it('should expose package.json and nothing else', () => {
    assert.equal(require(`${pkg.name}/package.json`).version, pkg.version);
    assert.throws(() => require(`${pkg.name}/src/kerberos.js`), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
  });

  it('should decide through the public entries together', async () => {
    const { Effect, Kerberos } = await import(pkg.name);
    const { RelationResolver } = await import(`${pkg.name}/relations`);
    const relations = new RelationResolver({
      schema: { relationSchema: { definitions: { user: {}, doc: { relations: { viewer: ['user'] } } } } },
      tuples: ['doc:d1#viewer@user:sally'],
    });
    const rules = [{ actions: ['view'], effect: Effect.Allow, derivedRoles: ['VIEWER'] }];
    const policy = { resourcePolicy: { version: 'default', resource: 'doc', importDerivedRoles: ['doc'], rules } };
    const roles = { name: 'doc', definitions: [{ name: 'VIEWER', relation: 'viewer' }] };
    const kerberos = new Kerberos([policy], [roles], { relations });
    const ask = (id) =>
      kerberos.isAllowed({ principal: { id, roles: ['USER'] }, action: 'view', resource: { id: 'd1', kind: 'doc' } });
    assert.equal(await ask('sally'), true);
    assert.equal(await ask('john'), false);
  });
});
