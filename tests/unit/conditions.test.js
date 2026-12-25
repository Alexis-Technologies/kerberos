const { describe, it } = require('node:test');
const { strict: assert } = require('node:assert');
const { z } = require('zod');

const { Conditions } = require('../../src/conditions/index.js');

const principalMock = {
  id: 'user-123',
  roles: ['admin'],
  attr: {
    account: {
      email: 'test@example.com',
    },
    company: {
      ownerId: 'user-123',
      userRole: 0,
      id: 'company-456',
    },
  },
};
const resourceMock = {
  id: 'resource-abc',
  kind: 'resource',
  attr: {
    ownerId: 'user-123',
    companyId: 'company-456',
    assignee: 'user-789',
  },
};
const variableMock = {
  isPublished: true,
};
const constantsMock = {
  label: 'Published',
};

const reqMock = {
  P: principalMock,
  principal: principalMock,
  R: resourceMock,
  resource: resourceMock,
  V: variableMock,
  variables: variableMock,
  C: constantsMock,
  constants: constantsMock,
};

describe('Conditions', () => {
  it('should match with a single function', () => {
    const condition = new Conditions({
      match: ({ V }) => V.isPublished,
    });

    assert.strictEqual(condition.isFulfilled(reqMock), true);
  });

  it('should match with any of multiple functions - true case', () => {
    const condition = new Conditions({
      match: {
        any: [
          ({ P }) => P.attr.account.email === 'test@example.com',
          ({ P }) => P.attr.account.email === 'other@example.com',
        ],
      },
    });

    assert.strictEqual(condition.isFulfilled(reqMock), true);
  });

  it('should match with any of multiple functions - false case', () => {
    const condition = new Conditions({
      match: {
        any: [
          ({ P }) => P.attr.account.email === 'notfound@example.com',
          ({ P }) => P.attr.account.email === 'other@example.com',
        ],
      },
    });

    assert.strictEqual(condition.isFulfilled(reqMock), false);
  });

  it('should match with all of multiple functions - true case', () => {
    const condition = new Conditions({
      match: {
        all: [({ P }) => P.attr.account.email === 'test@example.com', ({ P }) => P.id === 'user-123'],
      },
    });

    assert.strictEqual(condition.isFulfilled(reqMock), true);
  });

  it('should match with all of multiple functions - false case', () => {
    const condition = new Conditions({
      match: {
        all: [({ P }) => P.attr.account.email === 'test@example.com', ({ P }) => P.id === 'user-999'],
      },
    });

    assert.strictEqual(condition.isFulfilled(reqMock), false);
  });

  it('should match with none of multiple functions - true case', () => {
    const condition = new Conditions({
      match: {
        none: [({ P }) => P.attr.account.email === 'notfound@example.com', ({ P }) => P.id === 'user-999'],
      },
    });

    assert.strictEqual(condition.isFulfilled(reqMock), true);
  });

  it('should match with none of multiple functions - false case', () => {
    const condition = new Conditions({
      match: {
        none: [({ P }) => P.attr.account.email === 'test@example.com', ({ P }) => P.id === 'user-999'],
      },
    });

    assert.strictEqual(condition.isFulfilled(reqMock), false);
  });

  it('should throw an error with an invalid schema if zod is provided', () => {
    assert.throws(
      () => {
        // oxlint-disable-next-line no-new
        new Conditions({ invalidKey: 'invalidValue' }, { z });
      },
      { code: 'ALX_ERR_INVALID_POLICY' },
    );
  });

  it('should not match an empty strategy object when validation is disabled', () => {
    const condition = new Conditions({ match: {} });

    assert.strictEqual(condition.isFulfilled(reqMock), false);
  });

  it('should not match empty all or none strategy arrays when validation is disabled', () => {
    assert.strictEqual(new Conditions({ match: { all: [] } }).isFulfilled(reqMock), false);
    assert.strictEqual(new Conditions({ match: { none: [] } }).isFulfilled(reqMock), false);
    assert.strictEqual(new Conditions({ match: { any: [] } }).isFulfilled(reqMock), false);
  });

  it('should fail closed on falsy nested condition leaves without recursing to root', () => {
    assert.strictEqual(new Conditions({ match: { all: [false] } }).isFulfilled(reqMock), false);
    assert.strictEqual(new Conditions({ match: { all: [null] } }).isFulfilled(reqMock), false);
  });

  it('should ignore unknown strategy keys for forward compatibility', () => {
    const condition = new Conditions({
      match: {
        all: [({ P }) => P.id === 'user-123'],
        description: 'owner check',
      },
    });

    assert.strictEqual(condition.isFulfilled(reqMock), true);
  });

  it('should match with nested conditions - true case', () => {
    const condition = new Conditions({
      match: {
        all: [
          ({ P }) => P.id === 'user-123',
          {
            any: [
              ({ P }) => P.attr.account.email === 'test@example.com',
              ({ P }) => P.attr.account.email === 'other@example.com',
            ],
            none: [({ P }) => P.attr.account.email === 'wrong@example.com', ({ P }) => P.id === 'user-999'],
          },
        ],
      },
    });

    assert.strictEqual(condition.isFulfilled(reqMock), true);
  });

  it('should match with nested conditions - false case', () => {
    const condition = new Conditions({
      match: {
        all: [
          ({ P }) => P.id === 'user-123',
          {
            any: [
              ({ P }) => P.attr.account.email === 'wrong@example.com',
              ({ P }) => P.attr.account.email === 'other@example.com',
            ],
            none: [({ P }) => P.attr.account.email === 'wrong@example.com', ({ P }) => P.id === 'user-999'],
          },
        ],
      },
    });

    assert.strictEqual(condition.isFulfilled(reqMock), false);
  });

  it('should match with constants - true case', () => {
    const condition = new Conditions({
      match: ({ C }) => C.label === 'Published',
    });

    assert.strictEqual(condition.isFulfilled(reqMock), true);
  });

  it('should match with constants - false case', () => {
    const condition = new Conditions({
      match: ({ C }) => C.label === 'Unpublished',
    });

    assert.strictEqual(condition.isFulfilled(reqMock), false);
  });

  it('should fail closed when a match uses inherited-property keys as strategies', () => {
    // `constructor`/`toString`/`valueOf` resolve to inherited Object.prototype
    // functions; they must be treated as unknown keys (fail closed), never as
    // strategies that make a broken conditional an unconditional match.
    for (const inheritedKey of ['constructor', 'toString', 'valueOf', '__proto__']) {
      const condition = new Conditions({ match: { [inheritedKey]: 0 } });
      assert.strictEqual(
        condition.isFulfilled(reqMock),
        false,
        `inherited key "${inheritedKey}" must not fulfill a condition`,
      );
    }
  });

  it('should fail closed when a match mixes a real strategy with inherited-property keys', () => {
    const condition = new Conditions({
      match: {
        constructor: 0,
        all: [({ V }) => V.isPublished],
      },
    });

    // The real `all` strategy is satisfied, but the inherited `constructor`
    // key must not silently pass; it is skipped as an unknown key, so the
    // decision rests solely on `all` (true here).
    assert.strictEqual(condition.isFulfilled(reqMock), true);

    const denied = new Conditions({
      match: {
        constructor: 0,
        all: [({ V }) => V.isPublished === false],
      },
    });
    assert.strictEqual(denied.isFulfilled(reqMock), false);
  });
});
