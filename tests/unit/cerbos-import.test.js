const { describe, it } = require('node:test');
const { strict: assert } = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const jsep = require('jsep');
jsep.plugins.register(require('@jsep-plugin/object'), require('@jsep-plugin/ternary'), require('@jsep-plugin/new'));
jsep.addUnaryOp('typeof');

const { Kerberos } = require('../../index.js');
const { KerberosImportError, importCerbosPolicies, celToExpr, parseYamlDocuments } = require('../../cerbos.js');
const { createSafeExprCodec, deserializePolicy } = require('../../codec.js');

const codec = createSafeExprCodec({ jsep });

const buildEngine = ({ policies, derivedRoles }) => {
  return new Kerberos(
    policies.map((policy) => deserializePolicy(policy, codec)),
    derivedRoles.map((roles) => deserializePolicy(roles, codec)),
  );
};

const EXPENSE_POLICY = `
---
apiVersion: api.cerbos.dev/v1
description: Expense report policy
resourcePolicy:
  version: default
  resource: expense
  importDerivedRoles:
    - expense_roles
  variables:
    local:
      isApproved: request.resource.attr.status == "APPROVED"
  rules:
    - actions: ['view']
      effect: EFFECT_ALLOW
      derivedRoles:
        - owner
    - actions: ['view', 'approve']
      effect: EFFECT_ALLOW
      roles: ['MANAGER']
      condition:
        match:
          expr: request.resource.attr.amount <= 10000 || V.isApproved
    - actions: ['*']
      effect: EFFECT_DENY
      roles: ['*']
      condition:
        match:
          expr: R.attr.locked == true
`;

const EXPENSE_ROLES = `
apiVersion: api.cerbos.dev/v1
derivedRoles:
  name: expense_roles
  definitions:
    - name: owner
      parentRoles: ['USER']
      condition:
        match:
          expr: request.resource.attr.ownerId == request.principal.id
`;

const AUDITOR_POLICY = `
apiVersion: api.cerbos.dev/v1
principalPolicy:
  principal: auditor_amy
  version: default
  rules:
    - resource: expense
      actions:
        - action: view
          effect: EFFECT_ALLOW
`;

describe('importCerbosPolicies — end to end', () => {
  const imported = importCerbosPolicies([EXPENSE_POLICY, EXPENSE_ROLES, AUDITOR_POLICY]);

  it('should split policies from derived roles', () => {
    assert.equal(imported.policies.length, 2);
    assert.equal(imported.derivedRoles.length, 1);
  });

  it('should translate conditions and variables to { $expr }', () => {
    const [resourceDoc] = imported.policies;
    assert.deepEqual(resourceDoc.resourcePolicy.variables, {
      isApproved: { $expr: 'R.attr.status === "APPROVED"' },
    });
    assert.deepEqual(resourceDoc.resourcePolicy.rules[1].condition, {
      match: { $expr: 'R.attr.amount <= 10000 || V.isApproved' },
    });
  });

  it('should produce serializable JSON documents', () => {
    assert.deepEqual(JSON.parse(JSON.stringify(imported)), imported);
  });

  it('should decide like the source policies', async () => {
    const kerberos = buildEngine(imported);
    const owner = { id: 'u1', roles: ['USER'] };
    const manager = { id: 'm1', roles: ['MANAGER'] };
    const amy = { id: 'auditor_amy', roles: ['AUDITOR'] };
    const expense = (attr) => ({ kind: 'expense', id: 'e1', attr });

    const cases = [
      [owner, expense({ ownerId: 'u1' }), 'view', true],
      [owner, expense({ ownerId: 'u2' }), 'view', false],
      [manager, expense({ amount: 500 }), 'approve', true],
      [manager, expense({ amount: 50000, status: 'PENDING' }), 'approve', false],
      [manager, expense({ amount: 50000, status: 'APPROVED' }), 'approve', true],
      [manager, expense({ amount: 500, locked: true }), 'approve', false],
      [amy, expense({}), 'view', true],
      [amy, expense({}), 'approve', false],
    ];
    for (const [principal, resource, action, expected] of cases) {
      assert.equal(
        await kerberos.isAllowed({ principal, resource, action }),
        expected,
        `${principal.id} ${action} ${JSON.stringify(resource.attr)}`,
      );
    }
  });
});

describe('importCerbosPolicies — document handling', () => {
  it('should accept a multi-document YAML string', () => {
    const { policies, derivedRoles } = importCerbosPolicies(
      `${EXPENSE_POLICY}\n---\n${EXPENSE_ROLES.replace('---', '')}`,
    );
    assert.equal(policies.length, 1);
    assert.equal(derivedRoles.length, 1);
  });

  it('should accept already-parsed document objects', () => {
    const [doc] = parseYamlDocuments(AUDITOR_POLICY);
    const { policies } = importCerbosPolicies(doc);
    assert.equal(policies.length, 1);
    assert.equal(policies[0].principalPolicy.principal, 'auditor_amy');
  });

  it('should accept JSON text', () => {
    const json = JSON.stringify({
      apiVersion: 'api.cerbos.dev/v1',
      resourcePolicy: {
        version: 'default',
        resource: 'doc',
        rules: [{ actions: ['view'], effect: 'EFFECT_ALLOW', roles: ['USER'] }],
      },
    });
    const { policies } = importCerbosPolicies(json);
    assert.equal(policies[0].resourcePolicy.resource, 'doc');
  });

  it('should skip disabled policies, as the Cerbos loader does', () => {
    const { policies } = importCerbosPolicies(`
apiVersion: api.cerbos.dev/v1
disabled: true
resourcePolicy:
  version: default
  resource: doc
  rules: []
`);
    assert.equal(policies.length, 0);
  });

  it('should import role policies with the implicit default version', () => {
    const { policies } = importCerbosPolicies(`
apiVersion: api.cerbos.dev/v1
rolePolicy:
  role: READER
  scopePermissions: SCOPE_PERMISSIONS_OVERRIDE_PARENT
  rules:
    - resource: doc
      allowActions: ['view']
`);
    assert.equal(policies[0].rolePolicy.version, 'default');
    assert.equal(policies[0].rolePolicy.role, 'READER');
  });

  it('should translate output expr and output.when blocks', () => {
    const { policies } = importCerbosPolicies(`
apiVersion: api.cerbos.dev/v1
resourcePolicy:
  version: default
  resource: doc
  rules:
    - actions: ['view']
      effect: EFFECT_ALLOW
      roles: ['USER']
      name: with-output
      output:
        when:
          ruleActivated: '"seen:" + request.principal.id'
          conditionNotMet: '"denied:" + request.principal.id'
`);
    assert.deepEqual(policies[0].resourcePolicy.rules[0].output, {
      when: {
        ruleActivated: { $expr: '"seen:" + P.id' },
        conditionNotMet: { $expr: '"denied:" + P.id' },
      },
    });
  });

  it('should translate nested all/any/none condition combinators', () => {
    const { policies } = importCerbosPolicies(`
apiVersion: api.cerbos.dev/v1
resourcePolicy:
  version: default
  resource: doc
  rules:
    - actions: ['view']
      effect: EFFECT_ALLOW
      roles: ['USER']
      condition:
        match:
          all:
            of:
              - expr: R.attr.a == 1
              - any:
                  of:
                    - expr: R.attr.b == 2
                    - none:
                        of:
                          - expr: R.attr.c == 3
`);
    const { condition } = policies[0].resourcePolicy.rules[0];
    assert.deepEqual(condition, {
      match: {
        all: [
          { $expr: 'R.attr.a === 1' },
          { any: [{ $expr: 'R.attr.b === 2' }, { none: [{ $expr: 'R.attr.c === 3' }] }] },
        ],
      },
    });
  });

  it('should translate schemas blocks by default and drop them on request', () => {
    const withSchemas = `
apiVersion: api.cerbos.dev/v1
resourcePolicy:
  version: default
  resource: doc
  schemas:
    principalSchema:
      ref: cerbos:///principal.json
    resourceSchema:
      ref: cerbos:///doc.json
      ignoreWhen:
        actions: ['create']
  rules:
    - actions: ['view']
      effect: EFFECT_ALLOW
      roles: ['USER']
`;
    const { policies } = importCerbosPolicies(withSchemas);
    assert.deepEqual(policies[0].resourcePolicy.schemas, {
      principalSchema: { ref: 'cerbos:///principal.json' },
      resourceSchema: { ref: 'cerbos:///doc.json', ignoreWhen: { actions: ['create'] } },
    });
    const dropped = importCerbosPolicies(withSchemas, { drop: ['schemas'] });
    assert.equal('schemas' in dropped.policies[0].resourcePolicy, false);
    assert.throws(() => importCerbosPolicies(withSchemas.replace('ref: cerbos:///doc.json', 'mystery: 1')), {
      code: 'ALX_ERR_IMPORT_UNSUPPORTED',
      message: /unrecognized key/,
    });
  });
});

describe('importCerbosPolicies — refuses to guess', () => {
  const rejected = [
    [
      'scopePermissions REQUIRE_PARENTAL_CONSENT',
      `resourcePolicy:\n  version: default\n  resource: doc\n  scopePermissions: SCOPE_PERMISSIONS_REQUIRE_PARENTAL_CONSENT_FOR_ALLOWS\n  rules: []`,
      /scopePermissions/,
    ],
    [
      'exportVariables documents',
      `exportVariables:\n  name: shared\n  definitions:\n    x: "1"`,
      /exported variable sets/,
    ],
    [
      'exportConstants documents',
      `exportConstants:\n  name: shared\n  definitions:\n    x: 1`,
      /exported constant sets/,
    ],
    [
      'imported variable sets',
      `resourcePolicy:\n  version: default\n  resource: doc\n  variables:\n    import:\n      - shared\n  rules: []`,
      /imported variable sets/,
    ],
    [
      'unknown top-level keys',
      `resourcePolicy:\n  version: default\n  resource: doc\n  rules: []\nmystery: 1`,
      /unrecognized top-level key/,
    ],
    [
      'unknown policy keys',
      `resourcePolicy:\n  version: default\n  resource: doc\n  mystery: 1\n  rules: []`,
      /unrecognized key `mystery`/,
    ],
    [
      'unknown rule keys',
      `resourcePolicy:\n  version: default\n  resource: doc\n  rules:\n    - actions: ['view']\n      effect: EFFECT_ALLOW\n      roles: ['USER']\n      mystery: 1`,
      /unrecognized key `mystery`/,
    ],
    [
      'unknown effects',
      `resourcePolicy:\n  version: default\n  resource: doc\n  rules:\n    - actions: ['view']\n      effect: EFFECT_MAYBE\n      roles: ['USER']`,
      /effect `EFFECT_MAYBE`/,
    ],
    [
      'script conditions',
      `resourcePolicy:\n  version: default\n  resource: doc\n  rules:\n    - actions: ['view']\n      effect: EFFECT_ALLOW\n      roles: ['USER']\n      condition:\n        script: "true"`,
      /script conditions/,
    ],
    [
      'foreign apiVersion',
      `apiVersion: api.example.dev/v9\nresourcePolicy:\n  version: default\n  resource: doc\n  rules: []`,
      /apiVersion/,
    ],
    ['documents with no policy body', `description: nothing here`, /declares no policy body/],
    [
      'untranslatable CEL',
      `resourcePolicy:\n  version: default\n  resource: doc\n  rules:\n    - actions: ['view']\n      effect: EFFECT_ALLOW\n      roles: ['USER']\n      condition:\n        match:\n          expr: R.attr.tags.exists(t, t == "x")`,
      /macro/,
    ],
    [
      'top-level legacy variables',
      `resourcePolicy:\n  version: default\n  resource: doc\n  rules: []\nvariables:\n  x: "1"`,
      /legacy/,
    ],
  ];

  for (const [label, text, pattern] of rejected) {
    it(`should reject ${label}`, () => {
      const doc = text.startsWith('apiVersion') ? text : `apiVersion: api.cerbos.dev/v1\n${text}`;
      assert.throws(() => importCerbosPolicies(doc), { code: 'ALX_ERR_IMPORT_UNSUPPORTED', message: pattern });
    });
  }

  it('should reject unknown drop entries', () => {
    assert.throws(() => importCerbosPolicies({}, { drop: ['scopePermissions'] }), {
      code: 'ALX_ERR_INVALID_OPTION',
      message: /not a droppable feature/,
    });
  });

  it('should throw KerberosImportError instances', () => {
    try {
      importCerbosPolicies('mystery: 1');
      assert.fail('expected a throw');
    } catch (error) {
      assert.equal(error instanceof KerberosImportError, true);
      assert.equal(error.name, 'KerberosImportError');
    }
  });

  it('should prefix CEL errors with the document location', () => {
    assert.throws(
      () =>
        importCerbosPolicies(
          `resourcePolicy:\n  version: default\n  resource: doc\n  rules:\n    - actions: ['view']\n      effect: EFFECT_ALLOW\n      roles: ['USER']\n      condition:\n        match:\n          expr: globals.x == 1`,
        ),
      { code: 'ALX_ERR_IMPORT_UNSUPPORTED', message: /document\.resourcePolicy\.rules\[0\].*globals/ },
    );
  });
});

describe('importCerbosPolicies — nesting limits', () => {
  const DEEP = 20_000;
  const unsupported = {
    name: 'KerberosImportError',
    code: 'ALX_ERR_IMPORT_UNSUPPORTED',
    message: /deeper than|chained/,
  };

  it('should refuse deep YAML instead of overflowing the stack', () => {
    const flow = `a: ${'['.repeat(DEEP)}${']'.repeat(DEEP)}`;
    assert.throws(() => parseYamlDocuments(flow), unsupported);
    assert.throws(() => parseYamlDocuments(`${'- '.repeat(DEEP)}a`), unsupported);
    const blocks = [];
    for (let i = 0; i < 500; i++) blocks.push(`${' '.repeat(i)}a:`);
    assert.throws(() => parseYamlDocuments(blocks.join('\n')), unsupported);
  });

  it('should refuse deep CEL instead of overflowing the stack', () => {
    const wrong = [
      `${'('.repeat(DEEP)}true${')'.repeat(DEEP)}`,
      `${'!'.repeat(DEEP)}true`,
      `true${' || true'.repeat(DEEP)}`,
      `R${'.a'.repeat(DEEP)}`,
      `${'true ? true : '.repeat(DEEP)}true`,
    ];
    for (const source of wrong) {
      assert.throws(
        () => celToExpr(source),
        (error) => {
          assert.equal(error.code, unsupported.code);
          assert.match(error.message, unsupported.message);
          assert.ok(error.message.length < 500);
          return true;
        },
      );
    }
  });

  it('should refuse deep conditions of a parsed document', () => {
    let match = { expr: 'true' };
    for (let i = 0; i < DEEP; i++) match = { all: { of: [match] } };
    const rule = { actions: ['*'], effect: 'EFFECT_ALLOW', roles: ['*'], condition: { match } };
    const document = { resourcePolicy: { resource: 'doc', version: 'default', rules: [rule] } };
    assert.throws(() => importCerbosPolicies(document), unsupported);
  });

  it('should take what real policies nest', () => {
    const chain = `true${' || true'.repeat(500)}`;
    assert.equal(celToExpr(chain), chain);
    assert.equal(celToExpr(`${'('.repeat(50)}true${')'.repeat(50)}`), 'true');
    assert.deepEqual(parseYamlDocuments(`a: ${'['.repeat(50)}${']'.repeat(50)}`).length, 1);
  });

  it('should see a key called __proto__', () => {
    const text = 'resourcePolicy:\n  resource: doc\n  version: default\n  __proto__: { rules: [] }\n  rules: []\n';
    assert.throws(() => importCerbosPolicies(text), { message: /unrecognized key `__proto__`/ });
  });
});

describe('importCerbosPolicies — conformance corpus round-trip', () => {
  it('should import every corpus policy document', () => {
    const dir = path.join(__dirname, '..', '..', 'conformance', 'policies');
    let policies = 0;
    let derivedRoles = 0;
    for (const file of fs.readdirSync(dir).sort()) {
      if (!/\.ya?ml$/.test(file)) continue;
      const result = importCerbosPolicies(fs.readFileSync(path.join(dir, file), 'utf8'));
      policies += result.policies.length;
      derivedRoles += result.derivedRoles.length;
    }
    // The corpus is the living definition of "Cerbos-shaped": every document
    // in it must go through the public importer without loss.
    assert.ok(policies >= 25, `expected the corpus policies to import, got ${policies}`);
    assert.ok(derivedRoles >= 1, `expected the corpus derived roles to import, got ${derivedRoles}`);
  });
});

describe('celToExpr re-export', () => {
  it('should be exposed on the /cerbos subpath', () => {
    assert.equal(celToExpr('R.attr.owner == P.id'), 'R.attr.owner === P.id');
  });
});
