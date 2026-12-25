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

  const malformed = {
    'an empty match': {},
    'an empty all': { all: [] },
    'an empty any': { any: [] },
    'an empty none': { none: [] },
    'a leaf that is false': { all: [false] },
    'a leaf that is null': { all: [null] },
    'a leaf that is undefined': { all: [undefined] },
    'an unknown key next to a known operator': { all: [() => true], description: 'owner check' },
    'an unknown key alone': { unknownStrategy: [() => true] },
    'a key of Object.prototype': { constructor: [() => true] },
    'a key of Object.prototype next to a known operator': { toString: 0, all: [() => true] },
    'an own __proto__': JSON.parse('{ "__proto__": [] }'),
    'an expression that is not compiled': { $expr: 'true' },
  };
  for (const [name, match] of Object.entries(malformed)) {
    it(`should refuse ${name}`, () => {
      assert.throws(() => new Conditions({ match }), { code: 'ALX_ERR_INVALID_POLICY' });
    });
  }

  it('should refuse a shape without a match and unknown keys beside it', () => {
    for (const shape of [undefined, null, 42, [], {}, { macth: () => true }, { match: () => true, extra: 1 }]) {
      assert.throws(() => new Conditions(shape), { code: 'ALX_ERR_INVALID_POLICY' });
    }
  });

  it('should read what is not a condition as not fulfilled when it is passed to isFulfilled', () => {
    const conditions = new Conditions({ match: () => true });
    for (const nested of [null, false, 42, {}, { constructor: 0 }, { any: [] }, { none: [] }, { none: 1 }]) {
      assert.equal(conditions.isFulfilled(reqMock, nested), false);
    }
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
});
