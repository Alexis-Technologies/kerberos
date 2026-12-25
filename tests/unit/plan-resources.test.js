const { describe, it } = require('node:test');
const { strict: assert } = require('node:assert');
const { Keyv } = require('keyv');

const { Effect, Kerberos } = require('../../src/index.js');

const jsepModule = require('jsep');
const { createTelemetry } = require('../../telemetry.js');
const { createLogger } = require('../../logging.js');
const { createPolicyCache } = require('../../caching.js');
const { createSafeExprCodec, deserializePolicy, serializePolicy } = require('../../codec.js');
const { PlanKind, expandRelationOperands, planner } = require('../../planning.js');
const jsep = jsepModule.default || jsepModule;
jsep.plugins.register(require('@jsep-plugin/object'), require('@jsep-plugin/ternary'), require('@jsep-plugin/new'));
jsep.addUnaryOp('typeof');

const codec = createSafeExprCodec({ jsep });

const user = { id: 'u1', roles: ['USER'] };
const docKind = { kind: 'document' };

// The runtime PlanKind enum members are the canonical Cerbos strings.
const ALLOWED = PlanKind.AlwaysAllowed;
const DENIED = PlanKind.AlwaysDenied;
const CONDITIONAL = PlanKind.Conditional;

const dynamicPolicy = (shape) => deserializePolicy(shape, codec);

const planOf = async (kerberos, overrides = {}) => {
  const args = { principal: user, resource: docKind, action: 'view', ...overrides };
  if (overrides.actions) delete args.action;
  return kerberos.planResources(args);
};

describe('planResources', () => {
  describe('resource layer', () => {
    it('should return ALWAYS_DENIED when no policy exists at all', async () => {
      const kerberos = new Kerberos([], [], { planner });
      const plan = await planOf(kerberos);
      assert.deepStrictEqual(plan.filter, { kind: DENIED });
      assert.strictEqual(plan.resourceKind, 'document');
      assert.strictEqual(plan.policyVersion, 'default');
      assert.strictEqual(plan.action, 'view');
      assert.ok(plan.kerberosCallId);
    });

    it('should return ALWAYS_ALLOWED for an unconditional allow rule', async () => {
      const kerberos = new Kerberos(
        [
          {
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
            },
          },
        ],
        [],
        { planner },
      );
      assert.deepStrictEqual((await planOf(kerberos)).filter, { kind: ALLOWED });
    });

    it('should emit a residual condition for $expr rules and fold known attrs', async () => {
      const kerberos = new Kerberos(
        [
          dynamicPolicy({
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              rules: [
                {
                  actions: ['view'],
                  effect: Effect.Allow,
                  roles: ['USER'],
                  condition: { match: { $expr: "R.attr.status === 'OPEN'" } },
                },
              ],
            },
          }),
        ],
        [],
        { planner },
      );

      const plan = await planOf(kerberos);
      assert.strictEqual(plan.filter.kind, CONDITIONAL);
      assert.deepStrictEqual(plan.filter.condition, {
        expression: { operator: 'eq', operands: [{ variable: 'request.resource.attr.status' }, { value: 'OPEN' }] },
      });

      const known = await planOf(kerberos, { resource: { kind: 'document', attr: { status: 'OPEN' } } });
      assert.deepStrictEqual(known.filter, { kind: ALLOWED });
      const knownDenied = await planOf(kerberos, { resource: { kind: 'document', attr: { status: 'CLOSED' } } });
      assert.deepStrictEqual(knownDenied.filter, { kind: DENIED });
    });

    it('should invert deny rules and honor Deny-over-Allow', async () => {
      const kerberos = new Kerberos(
        [
          dynamicPolicy({
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              rules: [
                { actions: ['*'], effect: Effect.Allow, roles: ['USER'] },
                {
                  actions: ['view'],
                  effect: Effect.Deny,
                  roles: ['*'],
                  condition: { match: { $expr: "R.attr.status === 'ARCHIVED'" } },
                },
              ],
            },
          }),
        ],
        [],
        { planner },
      );
      const plan = await planOf(kerberos);
      assert.deepStrictEqual(plan.filter.condition, {
        expression: {
          operator: 'not',
          operands: [
            {
              expression: {
                operator: 'eq',
                operands: [{ variable: 'request.resource.attr.status' }, { value: 'ARCHIVED' }],
              },
            },
          ],
        },
      });
    });

    it('should treat non-matching roles as ALWAYS_DENIED and wildcard roles as matching', async () => {
      const kerberos = new Kerberos(
        [
          {
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              rules: [
                { actions: ['view'], effect: Effect.Allow, roles: ['ADMIN'] },
                { actions: ['list'], effect: Effect.Allow, roles: ['*'] },
              ],
            },
          },
        ],
        [],
        { planner },
      );
      assert.deepStrictEqual((await planOf(kerberos)).filter, { kind: DENIED });
      assert.deepStrictEqual((await planOf(kerberos, { action: 'list' })).filter, { kind: ALLOWED });
    });

    it('should mark JS-function conditions as opaque operands', async () => {
      const kerberos = new Kerberos(
        [
          {
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              rules: [
                {
                  actions: ['view'],
                  effect: Effect.Allow,
                  roles: ['USER'],
                  condition: { match: (req) => req.R.attr.ownerId === req.P.id },
                },
              ],
            },
          },
        ],
        [],
        { planner },
      );
      const plan = await planOf(kerberos);
      assert.strictEqual(plan.filter.kind, CONDITIONAL);
      assert.strictEqual(plan.filter.condition.expression.operator, 'opaque');
      assert.strictEqual(plan.filter.condition.expression.operands[0].value.reason, 'js-function');
    });
  });

  describe('principal layer', () => {
    const resourcePolicy = {
      resourcePolicy: {
        resource: 'document',
        version: 'default',
        rules: [{ actions: ['*'], effect: Effect.Allow, roles: ['USER'] }],
      },
    };

    it('should short-circuit an unconditional principal ALLOW to ALWAYS_ALLOWED', async () => {
      const kerberos = new Kerberos(
        [
          {
            principalPolicy: {
              principal: 'u1',
              version: 'default',
              rules: [{ resource: 'document', actions: [{ action: 'view', effect: Effect.Allow }] }],
            },
          },
        ],
        [],
        { planner },
      );
      assert.deepStrictEqual((await planOf(kerberos)).filter, { kind: ALLOWED });
    });

    it('should let an unconditional principal DENY beat an unconditional resource ALLOW', async () => {
      const kerberos = new Kerberos(
        [
          resourcePolicy,
          {
            principalPolicy: {
              principal: 'u1',
              version: 'default',
              rules: [{ resource: '*', actions: [{ action: 'view', effect: Effect.Deny }] }],
            },
          },
        ],
        [],
        { planner },
      );
      assert.deepStrictEqual((await planOf(kerberos)).filter, { kind: DENIED });
    });

    it('should compose a residual principal condition with the fallthrough layer', async () => {
      const kerberos = new Kerberos(
        [
          resourcePolicy,
          dynamicPolicy({
            principalPolicy: {
              principal: 'u1',
              version: 'default',
              rules: [
                {
                  resource: 'document',
                  actions: [
                    {
                      action: 'view',
                      effect: Effect.Deny,
                      condition: { match: { $expr: 'R.attr.classified === true' } },
                    },
                  ],
                },
              ],
            },
          }),
        ],
        [],
        { planner },
      );
      // deny wins where classified; resource allows otherwise:
      // OR(AND(FALSE, ...), AND(NOT(FALSE), NOT(classified), TRUE)) → not(classified)
      const plan = await planOf(kerberos);
      assert.deepStrictEqual(plan.filter.condition, {
        expression: {
          operator: 'not',
          operands: [
            {
              expression: {
                operator: 'eq',
                operands: [{ variable: 'request.resource.attr.classified' }, { value: true }],
              },
            },
          ],
        },
      });
    });

    it('should not consult the principal policy of another principal', async () => {
      const kerberos = new Kerberos(
        [
          resourcePolicy,
          {
            principalPolicy: {
              principal: 'u2',
              version: 'default',
              rules: [{ resource: '*', actions: [{ action: '*', effect: Effect.Deny }] }],
            },
          },
        ],
        [],
        { planner },
      );
      assert.deepStrictEqual((await planOf(kerberos)).filter, { kind: ALLOWED });
    });
  });

  describe('role layer', () => {
    // Role policies narrow the resource layer and never grant on their own, so
    // these fixtures pair each role policy with a permissive resource policy —
    // otherwise every plan below is trivially KIND_ALWAYS_DENIED.
    const openDocumentPolicy = {
      resourcePolicy: {
        resource: 'document',
        version: 'default',
        rules: [{ actions: ['*'], effect: Effect.Allow, roles: ['*'] }],
      },
    };

    it('should apply allowlist semantics with implicit deny', async () => {
      const kerberos = new Kerberos(
        [
          {
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              rules: [{ actions: ['*'], effect: Effect.Allow, roles: ['*'] }],
            },
          },
          {
            rolePolicy: { role: 'USER', version: 'default', rules: [{ resource: 'document', allowActions: ['view'] }] },
          },
        ],
        [],
        { planner },
      );
      // Allowlisted action → allowed; unlisted action → implicit deny even
      // though the resource policy would allow it.
      assert.deepStrictEqual((await planOf(kerberos)).filter, { kind: ALLOWED });
      assert.deepStrictEqual((await planOf(kerberos, { action: 'delete' })).filter, { kind: DENIED });
    });

    it('should keep role rule conditions residual', async () => {
      const kerberos = new Kerberos(
        [
          openDocumentPolicy,
          dynamicPolicy({
            rolePolicy: {
              role: 'USER',
              version: 'default',
              rules: [
                {
                  resource: 'document',
                  allowActions: ['view'],
                  condition: { match: { $expr: 'R.attr.public === true' } },
                },
              ],
            },
          }),
        ],
        [],
        { planner },
      );
      const plan = await planOf(kerberos);
      assert.deepStrictEqual(plan.filter.condition, {
        expression: { operator: 'eq', operands: [{ variable: 'request.resource.attr.public' }, { value: true }] },
      });
    });

    it('should union multiple role policies rather than intersecting them', async () => {
      const kerberos = new Kerberos(
        [
          openDocumentPolicy,
          {
            rolePolicy: { role: 'USER', version: 'default', rules: [{ resource: 'document', allowActions: ['view'] }] },
          },
          {
            rolePolicy: {
              role: 'AUDITOR',
              version: 'default',
              rules: [{ resource: 'document', allowActions: ['audit'] }],
            },
          },
        ],
        [],
        { planner },
      );
      const both = { id: 'u1', roles: ['USER', 'AUDITOR'] };
      // AUDITOR does not allowlist 'view', but USER does — holding both roles
      // must not take away what either grants alone.
      assert.deepStrictEqual((await planOf(kerberos, { principal: both })).filter, { kind: ALLOWED });
      assert.deepStrictEqual((await planOf(kerberos, { principal: both, action: 'audit' })).filter, { kind: ALLOWED });
      // Neither role allowlists 'delete'.
      assert.deepStrictEqual((await planOf(kerberos, { principal: both, action: 'delete' })).filter, { kind: DENIED });
    });

    it('should intersect child allows with parent role policies', async () => {
      const child = {
        rolePolicy: {
          role: 'EDITOR',
          version: 'default',
          parentRoles: ['READER'],
          rules: [{ resource: 'document', allowActions: ['view', 'edit'] }],
        },
      };
      const parent = {
        rolePolicy: { role: 'READER', version: 'default', rules: [{ resource: 'document', allowActions: ['view'] }] },
      };
      const kerberos = new Kerberos([openDocumentPolicy, child, parent], [], { planner });
      const editor = { id: 'u1', roles: ['EDITOR'] };

      assert.deepStrictEqual((await planOf(kerberos, { principal: editor })).filter, { kind: ALLOWED });
      // 'edit' is allowlisted by the child but not by the parent → denied.
      assert.deepStrictEqual((await planOf(kerberos, { principal: editor, action: 'edit' })).filter, { kind: DENIED });
    });

    it('should deny when a parent role policy never targets the resource', async () => {
      const kerberos = new Kerberos(
        [
          openDocumentPolicy,
          {
            rolePolicy: {
              role: 'EDITOR',
              version: 'default',
              parentRoles: ['READER'],
              rules: [{ resource: 'document', allowActions: ['view'] }],
            },
          },
          {
            rolePolicy: {
              role: 'READER',
              version: 'default',
              rules: [{ resource: 'invoice', allowActions: ['view'] }],
            },
          },
        ],
        [],
        { planner },
      );
      const plan = await planOf(kerberos, { principal: { id: 'u1', roles: ['EDITOR'] } });
      assert.deepStrictEqual(plan.filter, { kind: DENIED });
    });

    it('should apply every policy of a role inheritance cycle (runtime parity)', async () => {
      const kerberos = new Kerberos(
        [
          {
            rolePolicy: {
              role: 'A',
              version: 'default',
              parentRoles: ['B'],
              rules: [{ resource: 'document', allowActions: ['view'] }],
            },
          },
          {
            rolePolicy: {
              role: 'B',
              version: 'default',
              parentRoles: ['A'],
              rules: [{ resource: 'document', allowActions: ['edit'] }],
            },
          },
          openDocumentPolicy,
        ],
        [],
        { planner },
      );
      // A allows view, B allows edit: together neither is left.
      const principal = { id: 'u1', roles: ['A'] };
      assert.deepEqual((await planOf(kerberos, { principal })).filter, { kind: DENIED });
      const resource = { id: 'd1', kind: 'document', attr: {} };
      assert.equal(await kerberos.isAllowed({ principal, resource, action: 'view' }), false);
    });
  });

  describe('derived roles', () => {
    it('should inline condition-backed definitions gated by parentRoles', async () => {
      const kerberos = new Kerberos(
        [
          dynamicPolicy({
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              importDerivedRoles: ['doc_roles'],
              rules: [{ actions: ['view'], effect: Effect.Allow, derivedRoles: ['OWNER'] }],
            },
          }),
        ],
        [
          dynamicPolicy({
            name: 'doc_roles',
            definitions: [
              { name: 'OWNER', parentRoles: ['USER'], condition: { match: { $expr: 'R.attr.ownerId === P.id' } } },
            ],
          }),
        ],
        { planner },
      );

      const plan = await planOf(kerberos);
      assert.deepStrictEqual(plan.filter.condition, {
        expression: { operator: 'eq', operands: [{ variable: 'request.resource.attr.ownerId' }, { value: 'u1' }] },
      });
      // parentRoles gate is a plan-time constant: a guest can never be OWNER.
      const guest = await planOf(kerberos, { principal: { id: 'u1', roles: ['GUEST'] } });
      assert.deepStrictEqual(guest.filter, { kind: DENIED });
    });

    it('should emit relation operands for relation-backed definitions', async () => {
      const kerberos = new Kerberos(
        [
          {
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              importDerivedRoles: ['doc_roles'],
              rules: [{ actions: ['view'], effect: Effect.Allow, derivedRoles: ['VIEWER'] }],
            },
          },
        ],
        [{ name: 'doc_roles', definitions: [{ name: 'VIEWER', relation: 'viewer' }] }],
        { planner, relations: { check: async () => true } },
      );
      const plan = await planOf(kerberos);
      assert.deepStrictEqual(plan.filter.condition, {
        expression: { operator: 'relation', operands: [{ value: { name: 'VIEWER', relation: 'viewer' } }] },
      });
    });

    it('should fold relation-backed definitions to DENIED without a resolver and trace why', async () => {
      const kerberos = new Kerberos(
        [
          {
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              importDerivedRoles: ['doc_roles'],
              rules: [{ actions: ['view'], effect: Effect.Allow, derivedRoles: ['VIEWER'] }],
            },
          },
        ],
        [{ name: 'doc_roles', definitions: [{ name: 'VIEWER', relation: 'viewer' }] }],
        { planner },
      );
      const plan = await planOf(kerberos, { includeMeta: true });
      assert.deepStrictEqual(plan.filter, { kind: DENIED });
      const entry = plan.meta.resolution.find((item) => item.source === 'relations');
      assert.deepStrictEqual(entry, {
        source: 'relations',
        name: 'VIEWER',
        relation: 'viewer',
        matched: false,
        reason: 'no-relations-resolver',
      });
    });

    it('should materialize relation nodes via the lookup in expandRelationOperands', async () => {
      const kerberos = new Kerberos(
        [
          {
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              importDerivedRoles: ['doc_roles'],
              rules: [{ actions: ['view'], effect: Effect.Allow, derivedRoles: ['VIEWER'] }],
            },
          },
        ],
        [{ name: 'doc_roles', definitions: [{ name: 'VIEWER', relation: 'viewer' }] }],
        { planner, relations: { check: async () => true } },
      );
      const plan = await kerberos.planResources({
        principal: user,
        resource: docKind,
        action: 'view',
        includeMeta: true,
      });

      const calls = [];
      const expanded = await expandRelationOperands(plan, async (args) => {
        calls.push(args);
        return new Set(['d1', 'd2']);
      });
      assert.deepStrictEqual(calls, [{ name: 'VIEWER', relation: 'viewer' }]);
      assert.deepStrictEqual(expanded.filter.condition, {
        expression: { operator: 'in', operands: [{ variable: 'request.resource.id' }, { value: ['d1', 'd2'] }] },
      });
      assert.strictEqual(expanded.meta.filterDebug, '(in request.resource.id ["d1","d2"])');
      // Original response is untouched.
      assert.strictEqual(plan.filter.condition.expression.operator, 'relation');

      const empty = await expandRelationOperands(plan, async () => []);
      assert.deepStrictEqual(empty.filter, { kind: DENIED });

      // Plans without a condition pass through unchanged.
      const denied = await planOf(new Kerberos([], [], { planner }), {});
      assert.strictEqual(await expandRelationOperands(denied, async () => []), denied);
      await assert.rejects(expandRelationOperands(plan, null), {
        code: 'ALX_ERR_INVALID_ARGUMENT',
        name: 'KerberosConfigError',
      });

      // A truncated lookup degrades to `opaque` instead of baking an
      // incomplete id list into the plan (which would silently drop
      // authorized rows from the translated query).
      const truncated = await expandRelationOperands(plan, async () => ({ ids: ['d1'], truncated: true }));
      assert.strictEqual(truncated.filter.condition.expression.operator, 'opaque');

      // The `{ ids, truncated: false }` envelope behaves like a plain list.
      const enveloped = await expandRelationOperands(plan, async () => ({ ids: ['d1'], truncated: false }));
      assert.deepStrictEqual(enveloped.filter.condition, {
        expression: { operator: 'in', operands: [{ variable: 'request.resource.id' }, { value: ['d1'] }] },
      });
    });
  });

  describe('scopes, versions and cache-backed policies', () => {
    it('should resolve the most specific scoped policy (first-match-wins)', async () => {
      const kerberos = new Kerberos(
        [
          {
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
            },
          },
          {
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              scope: 'acme',
              rules: [{ actions: ['view'], effect: Effect.Deny, roles: ['*'] }],
            },
          },
        ],
        [],
        { planner },
      );
      const base = await planOf(kerberos, { includeMeta: true });
      assert.deepStrictEqual(base.filter, { kind: ALLOWED });
      assert.strictEqual(base.meta.matchedScopes.resource, '');

      const scoped = await planOf(kerberos, { resource: { kind: 'document', scope: 'acme.team' }, includeMeta: true });
      assert.deepStrictEqual(scoped.filter, { kind: DENIED });
      assert.strictEqual(scoped.meta.matchedScopes.resource, 'acme');
      const lookup = scoped.meta.resolution.find((entry) => entry.source === 'resource');
      assert.deepStrictEqual(lookup.scopesSearched, ['acme.team', 'acme', '']);
      assert.strictEqual(lookup.matchedScope, 'acme');
    });

    it('should honor policyVersion and echo it in the response', async () => {
      const kerberos = new Kerberos(
        [
          {
            resourcePolicy: {
              resource: 'document',
              version: 'v2',
              rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'] }],
            },
          },
        ],
        [],
        { planner },
      );
      assert.deepStrictEqual((await planOf(kerberos)).filter, { kind: DENIED });
      const versioned = await planOf(kerberos, { resource: { kind: 'document', policyVersion: 'v2' } });
      assert.deepStrictEqual(versioned.filter, { kind: ALLOWED });
      assert.strictEqual(versioned.policyVersion, 'v2');
    });

    it('should plan cache-backed $expr policies (origin: cache in the trace)', async () => {
      const keyv = new Keyv();
      await keyv.set(
        'resource:document:default:',
        serializePolicy(
          {
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              importDerivedRoles: ['doc_roles'],
              rules: [{ actions: ['view'], effect: Effect.Allow, derivedRoles: ['OWNER'] }],
            },
          },
          { jsep },
        ),
      );
      await keyv.set(
        'derivedRoles:doc_roles',
        serializePolicy(
          {
            name: 'doc_roles',
            definitions: [
              { name: 'OWNER', parentRoles: ['USER'], condition: { match: { $expr: 'R.attr.ownerId === P.id' } } },
            ],
          },
          { jsep },
        ),
      );

      const kerberos = new Kerberos([], [], {
        planner,
        cache: createPolicyCache(keyv, { codec: createSafeExprCodec({ jsep }) }),
      });
      const plan = await planOf(kerberos, { includeMeta: true });
      assert.deepStrictEqual(plan.filter.condition, {
        expression: { operator: 'eq', operands: [{ variable: 'request.resource.attr.ownerId' }, { value: 'u1' }] },
      });
      const lookup = plan.meta.resolution.find((entry) => entry.source === 'resource');
      assert.strictEqual(lookup.origin, 'cache');
    });
  });

  describe('multiple actions (AND semantics)', () => {
    it('should plan the conjunction of the per-action plans', async () => {
      const kerberos = new Kerberos(
        [
          dynamicPolicy({
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              rules: [
                { actions: ['view'], effect: Effect.Allow, roles: ['USER'] },
                {
                  actions: ['edit'],
                  effect: Effect.Allow,
                  roles: ['USER'],
                  condition: { match: { $expr: 'R.attr.ownerId === P.id' } },
                },
              ],
            },
          }),
        ],
        [],
        { planner },
      );
      const plan = await planOf(kerberos, { actions: ['view', 'edit'] });
      assert.deepStrictEqual(plan.actions, ['view', 'edit']);
      assert.strictEqual(plan.action, undefined);
      // view is unconditionally allowed → the conjunction reduces to edit's condition.
      assert.deepStrictEqual(plan.filter.condition, {
        expression: { operator: 'eq', operands: [{ variable: 'request.resource.attr.ownerId' }, { value: 'u1' }] },
      });

      const denied = await planOf(kerberos, { actions: ['view', 'delete'] });
      assert.deepStrictEqual(denied.filter, { kind: DENIED });
    });
  });

  describe('argument validation', () => {
    const kerberos = new Kerberos([], [], { planner });

    it('should require exactly one of action / actions', async () => {
      await assert.rejects(kerberos.planResources({ principal: user, resource: docKind }), {
        code: 'ALX_ERR_VALIDATION',
        name: 'KerberosValidationError',
      });
      await assert.rejects(
        kerberos.planResources({ principal: user, resource: docKind, action: 'view', actions: ['view'] }),
        { code: 'ALX_ERR_VALIDATION', name: 'KerberosValidationError' },
      );
      await assert.rejects(kerberos.planResources({ principal: user, resource: docKind, actions: [] }), {
        code: 'ALX_ERR_VALIDATION',
        name: 'KerberosValidationError',
      });
      await assert.rejects(kerberos.planResources({ principal: user, resource: docKind, actions: [42] }), {
        code: 'ALX_ERR_VALIDATION',
        name: 'KerberosValidationError',
      });
    });

    it('should reject the wildcard action', async () => {
      await assert.rejects(kerberos.planResources({ principal: user, resource: docKind, action: '*' }), {
        code: 'ALX_ERR_VALIDATION',
        message: /wildcard action/,
      });
    });
  });

  describe('without a planner', () => {
    it('should reject whatever onError says, and run nothing', async () => {
      const seen = [];
      const hooks = { beforeRequest: () => seen.push('beforeRequest') };
      const engine = new Kerberos([], [], { onError: 'deny', hooks });
      engine.on('request:start', () => seen.push('request:start'));
      const refusal = { name: 'KerberosConfigError', code: 'ALX_ERR_INVALID_OPTION', message: /kerberos\/planning/ };
      await assert.rejects(engine.planResources({ principal: user, resource: docKind, action: 'view' }), refusal);
      assert.deepEqual(seen, []);
    });

    it('should refuse anything that is not the planner', () => {
      for (const wrong of [true, {}, { plan() {} }, () => {}]) {
        assert.throws(() => new Kerberos([], [], { planner: wrong }), { code: 'ALX_ERR_INVALID_OPTION' });
      }
    });
  });

  describe('error semantics and observability', () => {
    const badPolicy = () =>
      dynamicPolicy({
        resourcePolicy: {
          resource: 'document',
          version: 'default',
          rules: [
            {
              actions: ['view'],
              effect: Effect.Allow,
              roles: ['USER'],
              condition: { match: { $expr: 'R.attr.obj.x === 1' } },
            },
          ],
        },
      });
    const badResource = { kind: 'document', attr: { obj: null } };

    it('should propagate evaluation errors by default (onError: throw)', async () => {
      const kerberos = new Kerberos([badPolicy()], [], { planner });
      await assert.rejects(planOf(kerberos, { resource: badResource }), {
        code: 'ALX_ERR_EXPR_TYPE',
        name: 'KerberosExprError',
      });
    });

    it('should fail closed with onError: deny', async () => {
      const kerberos = new Kerberos([badPolicy()], [], { planner, onError: 'deny' });
      const plan = await planOf(kerberos, { resource: badResource, reqId: 'req-9' });
      assert.deepStrictEqual(plan.filter, { kind: DENIED });
      assert.strictEqual(plan.reqId, 'req-9');
      assert.strictEqual(plan.action, 'view');
      assert.strictEqual(plan.resourceKind, 'document');
      assert.ok(plan.kerberosCallId);
    });

    it('should always rethrow validation errors even with onError: deny', async () => {
      const kerberos = new Kerberos([], [], { planner, onError: 'deny' });
      await assert.rejects(kerberos.planResources({ principal: user, resource: docKind }), {
        code: 'ALX_ERR_VALIDATION',
        name: 'KerberosValidationError',
      });
    });

    it('should plan safely with circular principal attributes (wire guard, no throw)', async () => {
      const kerberos = new Kerberos(
        [
          dynamicPolicy({
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              rules: [
                {
                  actions: ['view'],
                  effect: Effect.Allow,
                  roles: ['USER'],
                  condition: { match: { $expr: 'R.attr.owner === P.attr.loop' } },
                },
              ],
            },
          }),
        ],
        [],
        { planner },
      );
      const attr = {};
      attr.loop = attr; // circular — JSON.stringify would throw
      const plan = await kerberos.planResources({
        principal: { id: 'u1', roles: ['USER'], attr },
        resource: docKind,
        action: 'view',
      });
      // The circular fold degrades to opaque; the plan (and its JSON form) stay valid.
      assert.strictEqual(plan.filter.kind, CONDITIONAL);
      assert.strictEqual(plan.filter.condition.expression.operator, 'opaque');
      JSON.stringify(plan); // must not throw
    });

    it('should emit PlanResources start/result/finish audit events to a structured logger', async () => {
      const entries = [];
      const logger = {
        info: (entry) => entries.push(entry),
        debug: (entry) => entries.push(entry),
        error: (entry) => entries.push(entry),
      };
      const kerberos = new Kerberos([], [], { planner, logger: createLogger(logger) });
      await planOf(kerberos, { reqId: 'req-1' });
      const events = entries.map((entry) => entry.event);
      assert.ok(events.includes('PlanResources.start'));
      assert.ok(events.includes('PlanResources.finish'));
      const start = entries.find((entry) => entry.event === 'PlanResources.start');
      assert.strictEqual(start.reqId, 'req-1');
      assert.ok(start.callId);
      // Decision-level audit: the plan outcome is visible to operators.
      const result = entries.find((entry) => entry.event === 'PlanResources.result');
      assert.ok(result);
      assert.strictEqual(result.filterKind, DENIED);
      assert.strictEqual(result.resourceKind, 'document');
      assert.deepStrictEqual(result.actions, ['view']);
      assert.strictEqual(result.opaqueCount, 0);
      assert.strictEqual(result.relationCount, 0);
    });

    it('should record the plan outcome on the span and the kerberos.plans counter', async () => {
      const spans = [];
      const counters = new Map();
      const telemetry = {
        tracer: {
          startSpan(name) {
            const span = { name, attributes: {}, ended: false };
            span.setAttribute = (key, value) => {
              span.attributes[key] = value;
            };
            span.end = () => {
              span.ended = true;
            };
            spans.push(span);
            return span;
          },
        },
        meter: {
          createCounter(name) {
            const calls = [];
            counters.set(name, calls);
            return { add: (value, attributes) => calls.push({ value, attributes }) };
          },
          createHistogram: () => ({ record: () => {} }),
        },
      };

      const kerberos = new Kerberos(
        [
          {
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              importDerivedRoles: ['doc_roles'],
              rules: [
                { actions: ['view'], effect: Effect.Allow, derivedRoles: ['VIEWER'] },
                {
                  actions: ['view'],
                  effect: Effect.Allow,
                  roles: ['USER'],
                  condition: { match: (req) => req.R.attr.public === true },
                },
              ],
            },
          },
        ],
        [{ name: 'doc_roles', definitions: [{ name: 'VIEWER', relation: 'viewer' }] }],
        { planner, telemetry: createTelemetry(telemetry), relations: { check: async () => true } },
      );
      const plan = await planOf(kerberos);
      assert.strictEqual(plan.filter.kind, CONDITIONAL);

      const span = spans.find((entry) => entry.name === 'Kerberos.planResources');
      assert.ok(span);
      assert.ok(span.ended);
      assert.strictEqual(span.attributes['kerberos.plan.kind'], CONDITIONAL);
      assert.strictEqual(span.attributes['kerberos.resource.kind'], 'document');
      assert.strictEqual(span.attributes['kerberos.plan.actions_count'], 1);
      assert.strictEqual(span.attributes['kerberos.plan.opaque_count'], 1);
      assert.strictEqual(span.attributes['kerberos.plan.relation_count'], 1);
      assert.strictEqual(span.attributes['kerberos.principal.id'], 'u1');

      const plans = counters.get('kerberos.plans');
      assert.deepStrictEqual(plans, [
        { value: 1, attributes: { 'kerberos.plan.kind': CONDITIONAL, 'kerberos.resource.kind': 'document' } },
      ]);
    });
  });

  describe('includeMeta', () => {
    it('should return filterDebug, matchedScopes and the resolution trace', async () => {
      const kerberos = new Kerberos(
        [
          dynamicPolicy({
            resourcePolicy: {
              resource: 'document',
              version: 'default',
              rules: [
                {
                  actions: ['view'],
                  effect: Effect.Allow,
                  roles: ['USER'],
                  condition: { match: { $expr: 'R.attr.qty > 5' } },
                },
              ],
            },
          }),
          {
            rolePolicy: {
              role: 'AUDITOR',
              version: 'default',
              rules: [{ resource: 'invoice', allowActions: ['audit'] }],
            },
          },
        ],
        [],
        { planner },
      );
      const plan = await planOf(kerberos, { principal: { id: 'u1', roles: ['USER', 'AUDITOR'] }, includeMeta: true });
      assert.strictEqual(plan.meta.filterDebug, '(gt request.resource.attr.qty 5)');
      assert.deepStrictEqual(plan.meta.matchedScopes, {
        principal: null,
        resource: '',
        roles: { USER: null, AUDITOR: '' },
      });
      const sources = plan.meta.resolution.map((entry) => entry.source);
      assert.ok(sources.includes('principal'));
      assert.ok(sources.includes('role'));
      assert.ok(sources.includes('resource'));
    });

    it('should omit meta without includeMeta', async () => {
      const kerberos = new Kerberos([], [], { planner });
      assert.strictEqual((await planOf(kerberos)).meta, undefined);
    });
  });
});
