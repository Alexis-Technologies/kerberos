const { describe, it } = require('node:test');
const { strict: assert } = require('node:assert');

const { Effect, Kerberos } = require('../../src/index.js');

/**
 * Resource-policy conflict resolution: deny overrides allow WITHIN a principal
 * role, allow overrides deny ACROSS roles (Cerbos >= 0.41 semantics).
 *
 * The cross-role case is invisible to any single-role fixture, which is exactly
 * how it stayed wrong for so long — every test here that involves two roles is
 * load-bearing. `conformance/suites/ticket_test.yaml` pins the same shapes
 * against a real Cerbos PDP.
 */

const RULES = [
  { name: 'support-allow', actions: ['close'], effect: Effect.Allow, roles: ['SUPPORT'] },
  { name: 'auditor-deny', actions: ['close'], effect: Effect.Deny, roles: ['AUDITOR'] },
];

const engine = (rules, { derivedRoles = [], ...options } = {}) => {
  const resourcePolicy = { version: 'default', resource: 'ticket', rules };
  if (derivedRoles.length) resourcePolicy.importDerivedRoles = derivedRoles.map((set) => set.name);
  return new Kerberos([{ resourcePolicy }], derivedRoles, options);
};

const decide = async (kerberos, roles, action = 'close', attr = {}) => {
  const { results } = await kerberos.checkResources({
    principal: { id: 'p1', roles },
    resources: [{ resource: { kind: 'ticket', id: 't1', attr }, actions: [action] }],
  });
  return results[0].actions[action];
};

describe('resource policy conflict resolution', () => {
  describe('across roles — allow wins (anti-lockout)', () => {
    it('should not let a DENY scoped to another role veto the allowing role', async () => {
      assert.equal(await decide(engine(RULES), ['SUPPORT', 'AUDITOR']), Effect.Allow);
    });

    it('should be independent of rule order', async () => {
      const reversed = [RULES[1], RULES[0]];
      assert.equal(await decide(engine(reversed), ['SUPPORT', 'AUDITOR']), Effect.Allow);
    });

    it('should be independent of the order the principal lists its roles', async () => {
      assert.equal(await decide(engine(RULES), ['AUDITOR', 'SUPPORT']), Effect.Allow);
    });

    it('should still deny when only the denying role is held', async () => {
      assert.equal(await decide(engine(RULES), ['AUDITOR']), Effect.Deny);
    });

    it('should still allow when only the allowing role is held', async () => {
      assert.equal(await decide(engine(RULES), ['SUPPORT']), Effect.Allow);
    });

    it('should name the surviving ALLOW rule in the decision trace', async () => {
      const kerberos = engine(RULES);
      const { results } = await kerberos.checkResources({
        principal: { id: 'p1', roles: ['SUPPORT', 'AUDITOR'] },
        resources: [{ resource: { kind: 'ticket', id: 't1' }, actions: ['close'] }],
        includeMeta: true,
      });
      assert.equal(results[0].meta.actions.close.matchedRule, 'resource.ticket.vdefault#support-allow');
    });
  });

  describe('within a role — deny wins', () => {
    it('should deny when both rules target the same role', async () => {
      const rules = [
        { actions: ['close'], effect: Effect.Allow, roles: ['SUPPORT'] },
        { actions: ['close'], effect: Effect.Deny, roles: ['SUPPORT'] },
      ];
      assert.equal(await decide(engine(rules), ['SUPPORT']), Effect.Deny);
    });

    it('should deny when the ALLOW is listed after the DENY', async () => {
      const rules = [
        { actions: ['close'], effect: Effect.Deny, roles: ['SUPPORT'] },
        { actions: ['close'], effect: Effect.Allow, roles: ['SUPPORT'] },
      ];
      assert.equal(await decide(engine(rules), ['SUPPORT']), Effect.Deny);
    });

    it('should apply a conditional DENY only when its condition holds', async () => {
      const rules = [
        { actions: ['close'], effect: Effect.Allow, roles: ['SUPPORT'] },
        {
          actions: ['close'],
          effect: Effect.Deny,
          roles: ['SUPPORT'],
          condition: { match: ({ R }) => R.attr.locked === true },
        },
      ];
      const kerberos = engine(rules);
      assert.equal(await decide(kerberos, ['SUPPORT'], 'close', { locked: true }), Effect.Deny);
      assert.equal(await decide(kerberos, ['SUPPORT'], 'close', { locked: false }), Effect.Allow);
    });
  });

  describe('denies that reach every role still win', () => {
    it('should cover the allowing role with a wildcard DENY', async () => {
      const rules = [
        { actions: ['close'], effect: Effect.Allow, roles: ['SUPPORT'] },
        { actions: ['close'], effect: Effect.Deny, roles: ['*'] },
      ];
      assert.equal(await decide(engine(rules), ['SUPPORT', 'AUDITOR']), Effect.Deny);
      assert.equal(await decide(engine(rules), ['SUPPORT']), Effect.Deny);
    });

    it('should cover the allowing role with a DENY that also enumerates it', async () => {
      const rules = [
        { actions: ['close'], effect: Effect.Allow, roles: ['SUPPORT'] },
        { actions: ['close'], effect: Effect.Deny, roles: ['SUPPORT', 'AUDITOR'] },
      ];
      assert.equal(await decide(engine(rules), ['SUPPORT', 'AUDITOR']), Effect.Deny);
    });

    it('should carry a wildcard ALLOW by every role the principal holds', async () => {
      const rules = [
        { actions: ['close'], effect: Effect.Allow, roles: ['*'] },
        { actions: ['close'], effect: Effect.Deny, roles: ['AUDITOR'] },
      ];
      // SUPPORT carries the wildcard allow and is not denied.
      assert.equal(await decide(engine(rules), ['SUPPORT', 'AUDITOR']), Effect.Allow);
      // With AUDITOR alone the only role carrying the allow is also denied.
      assert.equal(await decide(engine(rules), ['AUDITOR']), Effect.Deny);
    });
  });

  describe('derived roles collapse into the role that activated them', () => {
    const derivedRoles = [
      {
        name: 'ticket_roles',
        definitions: [
          { name: 'OWNER', parentRoles: ['SUPPORT'], condition: { match: ({ P, R }) => R.attr.ownerId === P.id } },
          { name: 'REVIEWER', parentRoles: ['AUDITOR'], condition: { match: () => true } },
        ],
      },
    ];
    const rules = [
      { actions: ['close'], effect: Effect.Allow, derivedRoles: ['OWNER'] },
      { actions: ['close'], effect: Effect.Deny, derivedRoles: ['REVIEWER'] },
    ];

    it('should not let a DENY via a derived role bound to another parent role veto', async () => {
      const kerberos = engine(rules, { derivedRoles });
      assert.equal(await decide(kerberos, ['SUPPORT', 'AUDITOR'], 'close', { ownerId: 'p1' }), Effect.Allow);
    });

    it('should deny once the denying derived role shares the allowing parent role', async () => {
      const shared = [
        {
          name: 'ticket_roles',
          definitions: [
            { name: 'OWNER', parentRoles: ['SUPPORT'], condition: { match: ({ P, R }) => R.attr.ownerId === P.id } },
            { name: 'REVIEWER', parentRoles: ['SUPPORT', 'AUDITOR'], condition: { match: () => true } },
          ],
        },
      ];
      const kerberos = engine(rules, { derivedRoles: shared });
      assert.equal(await decide(kerberos, ['SUPPORT', 'AUDITOR'], 'close', { ownerId: 'p1' }), Effect.Deny);
    });

    it('should not let a role-scoped DENY veto an allow carried by a derived role', async () => {
      const mixed = [
        { actions: ['close'], effect: Effect.Allow, derivedRoles: ['OWNER'] },
        { actions: ['close'], effect: Effect.Deny, roles: ['AUDITOR'] },
      ];
      const kerberos = engine(mixed, { derivedRoles });
      assert.equal(await decide(kerberos, ['SUPPORT', 'AUDITOR'], 'close', { ownerId: 'p1' }), Effect.Allow);
    });
  });

  describe('both evaluation drivers agree', () => {
    // The engine uses a synchronous driver when neither a cache nor a relations
    // resolver is configured, and an async one otherwise. Conflict resolution
    // lives in ResourcePolicy and is shared, but pin it anyway.
    const alwaysMiss = { get: async () => undefined };

    for (const [label, options] of [
      ['sync driver', {}],
      ['async driver', { cache: alwaysMiss }],
    ]) {
      it(`should allow across roles and deny within a role: ${label}`, async () => {
        const kerberos = engine(RULES, options);
        assert.equal(await decide(kerberos, ['SUPPORT', 'AUDITOR']), Effect.Allow);
        assert.equal(await decide(kerberos, ['AUDITOR']), Effect.Deny);
      });
    }
  });

  describe('a principal with no roles', () => {
    it('should be still reached by wildcard rules', async () => {
      // Rejected by every validation backend, but the engine runs without one
      // by default — a `*` rule must not silently stop applying.
      const allow = [{ actions: ['close'], effect: Effect.Allow, roles: ['*'] }];
      assert.equal(await decide(engine(allow), []), Effect.Allow);
      const denied = [...allow, { actions: ['close'], effect: Effect.Deny, roles: ['*'] }];
      assert.equal(await decide(engine(denied), []), Effect.Deny);
    });
  });

  describe('role policies narrow the resource layer', () => {
    // Role policies are a filter, not a granting layer: they union across the
    // principal's roles, never grant what the resource policy withholds, and a
    // role with no applicable role policy imposes no restriction at all.
    const openReport = {
      resourcePolicy: {
        version: 'default',
        resource: 'report',
        rules: [{ actions: ['view', 'edit', 'delete'], effect: Effect.Allow, roles: ['*'] }],
      },
    };
    const reader = {
      rolePolicy: { role: 'READER', version: 'default', rules: [{ resource: 'report', allowActions: ['view'] }] },
    };
    const writer = {
      rolePolicy: { role: 'WRITER', version: 'default', rules: [{ resource: 'report', allowActions: ['edit'] }] },
    };

    const decideReport = async (kerberos, roles, actions = ['view', 'edit', 'delete']) => {
      const { results } = await kerberos.checkResources({
        principal: { id: 'p1', roles },
        resources: [{ resource: { kind: 'report', id: 'r1' }, actions }],
      });
      return results[0].actions;
    };

    it('should narrow the resource policy to the allowlist', async () => {
      const kerberos = new Kerberos([openReport, reader, writer], []);
      assert.deepEqual(await decideReport(kerberos, ['READER']), {
        view: Effect.Allow,
        edit: Effect.Deny,
        delete: Effect.Deny,
      });
    });

    it('should union across roles instead of intersecting them', async () => {
      const kerberos = new Kerberos([openReport, reader, writer], []);
      // READER alone permits only view, WRITER alone only edit — holding both
      // must permit both, and must not permit `delete`, which neither lists.
      assert.deepEqual(await decideReport(kerberos, ['READER', 'WRITER']), {
        view: Effect.Allow,
        edit: Effect.Allow,
        delete: Effect.Deny,
      });
    });

    it('should impose no restriction when a role has no applicable role policy', async () => {
      const kerberos = new Kerberos([openReport, reader, writer], []);
      // PLAIN is unconstrained, so the union permits everything.
      assert.deepEqual(await decideReport(kerberos, ['READER', 'PLAIN']), {
        view: Effect.Allow,
        edit: Effect.Allow,
        delete: Effect.Allow,
      });
    });

    it('should permit nothing for a kind the role policy never targets', async () => {
      // Holding a role that HAS a role policy restricts that role everywhere,
      // not only for the kinds its rules happen to mention.
      const elsewhere = {
        rolePolicy: { role: 'READER', version: 'default', rules: [{ resource: 'invoice', allowActions: ['view'] }] },
      };
      const kerberos = new Kerberos([openReport, elsewhere], []);
      assert.deepEqual(await decideReport(kerberos, ['READER']), {
        view: Effect.Deny,
        edit: Effect.Deny,
        delete: Effect.Deny,
      });
      // ...but pairing it with a role that has no role policy lifts the filter.
      assert.deepEqual(await decideReport(kerberos, ['READER', 'PLAIN']), {
        view: Effect.Allow,
        edit: Effect.Allow,
        delete: Effect.Allow,
      });
    });

    it('should not be able to grant what the resource policy does not allow', async () => {
      const archiver = {
        rolePolicy: {
          role: 'READER',
          version: 'default',
          rules: [{ resource: 'report', allowActions: ['view', 'archive'] }],
        },
      };
      const kerberos = new Kerberos([openReport, archiver], []);
      assert.deepEqual(await decideReport(kerberos, ['READER'], ['archive']), { archive: Effect.Deny });
    });

    it('should grant nothing at all without a resource policy', async () => {
      const kerberos = new Kerberos([reader], []);
      assert.deepEqual(await decideReport(kerberos, ['READER'], ['view']), { view: Effect.Deny });
    });

    it('should not narrow an explicit principal-policy allow', async () => {
      const principalPolicy = {
        principalPolicy: {
          principal: 'p1',
          version: 'default',
          rules: [{ resource: 'report', actions: [{ action: 'delete', effect: Effect.Allow }] }],
        },
      };
      const kerberos = new Kerberos([openReport, reader, principalPolicy], []);
      // READER's allowlist excludes `delete`, but the principal policy overrides.
      assert.deepEqual(await decideReport(kerberos, ['READER'], ['delete']), { delete: Effect.Allow });
    });

    it('should keep the parentRoles intersection inside a single role', async () => {
      const child = {
        rolePolicy: {
          role: 'EDITOR',
          version: 'default',
          parentRoles: ['READER'],
          rules: [{ resource: 'report', allowActions: ['view', 'edit'] }],
        },
      };
      const kerberos = new Kerberos([openReport, child, reader], []);
      // EDITOR allowlists edit, but its parent READER does not.
      assert.deepEqual(await decideReport(kerberos, ['EDITOR']), {
        view: Effect.Allow,
        edit: Effect.Deny,
        delete: Effect.Deny,
      });
    });

    it('should agree between the sync and async drivers', async () => {
      const inMemory = new Kerberos([openReport, reader, writer], []);
      const cached = new Kerberos([openReport, reader, writer], [], { cache: { get: async () => undefined } });
      assert.deepEqual(
        await decideReport(inMemory, ['READER', 'WRITER']),
        await decideReport(cached, ['READER', 'WRITER']),
      );
      assert.deepEqual(
        await decideReport(inMemory, ['READER', 'PLAIN']),
        await decideReport(cached, ['READER', 'PLAIN']),
      );
    });
  });

  describe('query plans follow the same rule', () => {
    it('should plan ALLOWED for a role combination the runtime allows', async () => {
      const kerberos = engine(RULES);
      const plan = await kerberos.planResources({
        principal: { id: 'p1', roles: ['SUPPORT', 'AUDITOR'] },
        resource: { kind: 'ticket' },
        action: 'close',
      });
      assert.equal(plan.filter.kind, 'KIND_ALWAYS_ALLOWED');
    });

    it('should plan DENIED when only the denying role is held', async () => {
      const kerberos = engine(RULES);
      const plan = await kerberos.planResources({
        principal: { id: 'p1', roles: ['AUDITOR'] },
        resource: { kind: 'ticket' },
        action: 'close',
      });
      assert.equal(plan.filter.kind, 'KIND_ALWAYS_DENIED');
    });
  });
});
