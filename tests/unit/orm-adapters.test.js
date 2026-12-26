const { describe, it } = require('node:test');
const { strict: assert } = require('node:assert');

const jsep = require('jsep');
jsep.plugins.register(require('@jsep-plugin/object'), require('@jsep-plugin/ternary'), require('@jsep-plugin/new'));
jsep.addUnaryOp('typeof');

// Both Cerbos ORM adapters are CommonJS but depend on the ESM-only
// @cerbos/core, so merely LOADING them needs Node's require(esm) support
// (>=20.19 / >=22.12; present-but-flagged on 22.10-22.11). That is a constraint
// of those third-party packages, not of Kerberos — `toCerbosQueryPlan` itself is
// version-neutral, and its own suite below runs on every supported Node.
// Feature-detect instead of parsing versions, so a flagged runtime is read
// correctly too.
const ormSkip = process.features.require_module
  ? false
  : 'the @cerbos/orm-* chain needs Node require(esm) support (>=20.19)';

const { queryPlanToPrisma, PlanKind: PrismaPlanKind } = ormSkip ? {} : require('@cerbos/orm-prisma');
const { queryPlanToDrizzle } = ormSkip ? {} : require('@cerbos/orm-drizzle');
const { sqliteTable, text, integer } = require('drizzle-orm/sqlite-core');
const { SQLiteSyncDialect } = require('drizzle-orm/sqlite-core');

const { Kerberos } = require('../../index.js');
const { createSafeExprCodec, deserializePolicy } = require('../../codec.js');
const { PlanKind, expandRelationOperands, planner, toCerbosQueryPlan } = require('../../planning.js');

// The README's claim that Cerbos's ORM adapters "accept the filter" — made
// executable: real @cerbos/orm-prisma and @cerbos/orm-drizzle translate
// Kerberos planResources output (via toCerbosQueryPlan) into Prisma where
// objects and Drizzle SQL. The Kerberos-only operators are covered too:
// `relation` is materialized by expandRelationOperands first, `opaque` is
// rejected with a post-filtering directive instead of being mistranslated.

const codec = createSafeExprCodec({ jsep });

const buildEngine = (rules, options = {}) => {
  const policy = deserializePolicy(
    {
      resourcePolicy: {
        version: 'default',
        resource: 'document',
        ...(options.importDerivedRoles && { importDerivedRoles: options.importDerivedRoles }),
        rules,
      },
    },
    codec,
  );
  return new Kerberos([policy], options.derivedRoles?.map((doc) => deserializePolicy(doc, codec)) ?? [], {
    planner,
    ...options.engine,
  });
};

const principal = { id: 'u1', roles: ['USER'] };

describe('toCerbosQueryPlan', () => {
  it('should flatten HTTP-shaped operands into the SDK shape', async () => {
    const kerberos = buildEngine([
      {
        actions: ['view'],
        effect: 'EFFECT_ALLOW',
        roles: ['USER'],
        condition: { match: { $expr: 'R.attr.ownerId === P.id && R.attr.status === "OPEN"' } },
      },
    ]);
    const plan = await kerberos.planResources({ principal, resource: { kind: 'document' }, action: 'view' });
    assert.deepEqual(toCerbosQueryPlan(plan), {
      kind: 'KIND_CONDITIONAL',
      condition: {
        operator: 'and',
        operands: [
          { operator: 'eq', operands: [{ name: 'request.resource.attr.ownerId' }, { value: 'u1' }] },
          { operator: 'eq', operands: [{ name: 'request.resource.attr.status' }, { value: 'OPEN' }] },
        ],
      },
    });
    // The bare filter works too.
    assert.equal(toCerbosQueryPlan(plan.filter).kind, 'KIND_CONDITIONAL');
  });

  it('should pass non-conditional kinds through', () => {
    assert.deepEqual(toCerbosQueryPlan({ filter: { kind: PlanKind.AlwaysAllowed } }), { kind: 'KIND_ALWAYS_ALLOWED' });
    assert.deepEqual(toCerbosQueryPlan({ kind: PlanKind.AlwaysDenied }), { kind: 'KIND_ALWAYS_DENIED' });
  });

  it('should reject malformed input', () => {
    assert.throws(() => toCerbosQueryPlan(null), {
      code: 'ALX_ERR_PLAN_NOT_TRANSLATABLE',
      name: 'KerberosValidationError',
    });
    assert.throws(() => toCerbosQueryPlan({ kind: 'KIND_CONDITIONAL' }), {
      code: 'ALX_ERR_PLAN_NOT_TRANSLATABLE',
      name: 'KerberosValidationError',
    });
  });
});

describe('@cerbos/orm-prisma accepts Kerberos plans', { skip: ormSkip }, () => {
  const mapper = {
    'request.resource.attr.ownerId': { field: 'ownerId' },
    'request.resource.attr.status': { field: 'status' },
    'request.resource.id': { field: 'id' },
  };

  it('should translate a conditional plan into a Prisma where object', async () => {
    const kerberos = buildEngine([
      {
        actions: ['view'],
        effect: 'EFFECT_ALLOW',
        roles: ['USER'],
        condition: { match: { $expr: 'R.attr.ownerId === P.id && R.attr.status === "OPEN"' } },
      },
    ]);
    const plan = await kerberos.planResources({ principal, resource: { kind: 'document' }, action: 'view' });
    const result = queryPlanToPrisma({ queryPlan: toCerbosQueryPlan(plan), mapper });
    assert.equal(result.kind, PrismaPlanKind.CONDITIONAL);
    assert.deepEqual(result.filters, {
      AND: [{ ownerId: { equals: 'u1' } }, { status: { equals: 'OPEN' } }],
    });
  });

  it('should translate membership (`in`) conditions', async () => {
    const kerberos = buildEngine([
      {
        actions: ['view'],
        effect: 'EFFECT_ALLOW',
        roles: ['USER'],
        condition: { match: { $expr: '["OPEN", "REVIEW"].includes(R.attr.status)' } },
      },
    ]);
    const plan = await kerberos.planResources({ principal, resource: { kind: 'document' }, action: 'view' });
    const result = queryPlanToPrisma({ queryPlan: toCerbosQueryPlan(plan), mapper });
    assert.equal(result.kind, PrismaPlanKind.CONDITIONAL);
    assert.deepEqual(result.filters, { status: { in: ['OPEN', 'REVIEW'] } });
  });

  it('should pass ALWAYS_ALLOWED / ALWAYS_DENIED through', async () => {
    const allowAll = buildEngine([{ actions: ['view'], effect: 'EFFECT_ALLOW', roles: ['USER'] }]);
    const allowedPlan = await allowAll.planResources({ principal, resource: { kind: 'document' }, action: 'view' });
    assert.equal(
      queryPlanToPrisma({ queryPlan: toCerbosQueryPlan(allowedPlan), mapper }).kind,
      PrismaPlanKind.ALWAYS_ALLOWED,
    );

    const deniedPlan = await allowAll.planResources({ principal, resource: { kind: 'document' }, action: 'delete' });
    assert.equal(
      queryPlanToPrisma({ queryPlan: toCerbosQueryPlan(deniedPlan), mapper }).kind,
      PrismaPlanKind.ALWAYS_DENIED,
    );
  });

  it('should translate a relation plan after expandRelationOperands', async () => {
    const kerberos = buildEngine([{ actions: ['view'], effect: 'EFFECT_ALLOW', derivedRoles: ['viewer'] }], {
      importDerivedRoles: ['document_roles'],
      derivedRoles: [{ name: 'document_roles', definitions: [{ name: 'viewer', relation: 'view' }] }],
      engine: { relations: { check: async () => ({ matched: false }) } },
    });
    const plan = await kerberos.planResources({ principal, resource: { kind: 'document' }, action: 'view' });

    // Unexpanded: the converter refuses, pointing at expandRelationOperands.
    assert.throws(() => toCerbosQueryPlan(plan), {
      code: 'ALX_ERR_PLAN_NOT_TRANSLATABLE',
      message: /expandRelationOperands/,
    });

    const expanded = await expandRelationOperands(plan, async () => ['d1', 'd2']);
    const result = queryPlanToPrisma({ queryPlan: toCerbosQueryPlan(expanded), mapper });
    assert.equal(result.kind, PrismaPlanKind.CONDITIONAL);
    assert.deepEqual(result.filters, { id: { in: ['d1', 'd2'] } });
  });

  it('should reject opaque plans with a post-filtering directive', async () => {
    // A live-function condition cannot be planned statically → opaque.
    const kerberos = new Kerberos(
      [
        {
          resourcePolicy: {
            version: 'default',
            resource: 'document',
            rules: [
              {
                actions: ['view'],
                effect: 'EFFECT_ALLOW',
                roles: ['USER'],
                condition: { match: ({ R }) => R.attr.entropy > 0.5 },
              },
            ],
          },
        },
      ],
      [],
      { planner },
    );
    const plan = await kerberos.planResources({ principal, resource: { kind: 'document' }, action: 'view' });
    assert.throws(() => toCerbosQueryPlan(plan), { code: 'ALX_ERR_PLAN_NOT_TRANSLATABLE', message: /post-filter/ });
  });
});

describe('@cerbos/orm-drizzle accepts Kerberos plans', { skip: ormSkip }, () => {
  const documents = sqliteTable('documents', {
    id: text('id'),
    ownerId: text('owner_id'),
    status: text('status'),
    amount: integer('amount'),
  });
  const mapper = {
    'request.resource.attr.ownerId': documents.ownerId,
    'request.resource.attr.status': documents.status,
    'request.resource.attr.amount': documents.amount,
    'request.resource.id': documents.id,
  };
  const dialect = new SQLiteSyncDialect();

  it('should translate a conditional plan into Drizzle SQL', async () => {
    const kerberos = buildEngine([
      {
        actions: ['view'],
        effect: 'EFFECT_ALLOW',
        roles: ['USER'],
        condition: { match: { $expr: 'R.attr.ownerId === P.id && R.attr.amount < 1000' } },
      },
    ]);
    const plan = await kerberos.planResources({ principal, resource: { kind: 'document' }, action: 'view' });
    const result = queryPlanToDrizzle({ queryPlan: toCerbosQueryPlan(plan), mapper });
    assert.equal(result.kind, PrismaPlanKind.CONDITIONAL);
    const query = dialect.sqlToQuery(result.filter);
    assert.match(query.sql, /"documents"\."owner_id" = \?/);
    assert.match(query.sql, /"documents"\."amount" < \?/);
    assert.deepEqual(query.params, ['u1', 1000]);
  });

  it('should pass ALWAYS_ALLOWED through', async () => {
    const allowAll = buildEngine([{ actions: ['view'], effect: 'EFFECT_ALLOW', roles: ['USER'] }]);
    const plan = await allowAll.planResources({ principal, resource: { kind: 'document' }, action: 'view' });
    assert.equal(
      queryPlanToDrizzle({ queryPlan: toCerbosQueryPlan(plan), mapper }).kind,
      PrismaPlanKind.ALWAYS_ALLOWED,
    );
  });
});
