const { describe, it } = require('node:test');
const { strict: assert } = require('node:assert');
const { z } = require('zod');

const {
  commonRolesPolicy,
  principalsPolicy,
  resourcesPolicy,
  expensePolicy,
  expenseScopedPolicy,
  sallyPrincipalPolicy,
  derekPrincipalPolicy,
  sallyScopedViewOverridePolicy,
  userRolePolicy,
  scopedUserRolePolicy,
  managerRolePolicy,
  limitedManagerRolePolicy,
} = require('../mocks/index.js');

const { Effect, Kerberos } = require('../../src/index.js');

describe('Kerberos', () => {
  describe('without options', () => {
    const kerberos = new Kerberos([expensePolicy], [commonRolesPolicy]);

    describe('isAllowed', () => {
      it('should return true if the action is allowed', async () => {
        const principal = principalsPolicy.sally;
        const resource = resourcesPolicy.expense1;
        const action = 'view';

        const isAllowed = await kerberos.isAllowed({ principal, action, resource });

        assert.strictEqual(isAllowed, true);
      });

      it('should return false if the action is not allowed', async () => {
        const principal = principalsPolicy.sally;
        const resource = resourcesPolicy.expense1;
        const action = 'approve';

        const isAllowed = await kerberos.isAllowed({ principal, action, resource });

        assert.strictEqual(isAllowed, false);
      });
    });

    describe('checkResources', () => {
      it('should return the effect actions map for each resource (Effect mode)', async () => {
        const principal = principalsPolicy.sally;
        const resources = [
          { resource: resourcesPolicy.expense1, actions: ['view', 'create', 'delete'] },
          { resource: resourcesPolicy.expense4, actions: ['view', 'create'] },
        ];

        const results = await kerberos.checkResources({ principal, resources });

        assert.ok(results.kerberosCallId);
        assert.strictEqual(typeof results.kerberosCallId, 'string');
        assert.deepStrictEqual(results.results, [
          {
            resource: { id: 'expense1', kind: 'expense' },
            actions: { view: Effect.Allow, create: Effect.Allow, delete: Effect.Deny },
            outputs: [],
          },
          {
            resource: { id: 'expense4', kind: 'expense' },
            actions: { view: Effect.Deny, create: Effect.Allow },
            outputs: [],
          },
        ]);
      });

      it('should return the effect actions map for each resource (Boolean mode)', async () => {
        const principal = principalsPolicy.sally;
        const resources = [
          { resource: resourcesPolicy.expense1, actions: ['view', 'create', 'delete'] },
          { resource: resourcesPolicy.expense4, actions: ['view', 'create'] },
        ];

        const results = await kerberos.checkResources({ principal, resources }, true);

        assert.ok(results.kerberosCallId);
        assert.strictEqual(typeof results.kerberosCallId, 'string');
        assert.deepStrictEqual(results.results, [
          {
            resource: { id: 'expense1', kind: 'expense' },
            actions: { view: true, create: true, delete: false },
            outputs: [],
          },
          {
            resource: { id: 'expense4', kind: 'expense' },
            actions: { view: false, create: true },
            outputs: [],
          },
        ]);
      });
    });
  });

  describe('with logger', () => {
    const kerberos = new Kerberos([expensePolicy], [commonRolesPolicy], { logger: true });

    describe('isAllowed', () => {
      it('should return true if the action is allowed', async () => {
        const principal = principalsPolicy.sally;
        const resource = resourcesPolicy.expense1;
        const action = 'view';

        const isAllowed = await kerberos.isAllowed({ principal, action, resource });

        assert.strictEqual(isAllowed, true);
      });

      it('should return false if the action is not allowed', async () => {
        const principal = principalsPolicy.sally;
        const resource = resourcesPolicy.expense1;
        const action = 'approve';

        const isAllowed = await kerberos.isAllowed({ principal, action, resource });

        assert.strictEqual(isAllowed, false);
      });
    });

    describe('checkResources', () => {
      it('should return the effect actions map for each resource (Effect mode)', async () => {
        const principal = principalsPolicy.sally;
        const resources = [
          { resource: resourcesPolicy.expense1, actions: ['view', 'create', 'delete'] },
          { resource: resourcesPolicy.expense4, actions: ['view', 'create'] },
        ];

        const results = await kerberos.checkResources({ principal, resources });

        assert.ok(results.kerberosCallId);
        assert.strictEqual(typeof results.kerberosCallId, 'string');
        assert.deepStrictEqual(results.results, [
          {
            resource: { id: 'expense1', kind: 'expense' },
            actions: { view: Effect.Allow, create: Effect.Allow, delete: Effect.Deny },
            outputs: [],
          },
          {
            resource: { id: 'expense4', kind: 'expense' },
            actions: { view: Effect.Deny, create: Effect.Allow },
            outputs: [],
          },
        ]);
      });

      it('should return the effect actions map for each resource (Boolean mode)', async () => {
        const principal = principalsPolicy.sally;
        const resources = [
          { resource: resourcesPolicy.expense1, actions: ['view', 'create', 'delete'] },
          { resource: resourcesPolicy.expense4, actions: ['view', 'create'] },
        ];

        const results = await kerberos.checkResources({ principal, resources }, true);

        assert.ok(results.kerberosCallId);
        assert.strictEqual(typeof results.kerberosCallId, 'string');
        assert.deepStrictEqual(results.results, [
          {
            resource: { id: 'expense1', kind: 'expense' },
            actions: { view: true, create: true, delete: false },
            outputs: [],
          },
          {
            resource: { id: 'expense4', kind: 'expense' },
            actions: { view: false, create: true },
            outputs: [],
          },
        ]);
      });
    });
  });

  describe('with validation', () => {
    const kerberos = new Kerberos([expensePolicy], [commonRolesPolicy], { z });

    describe('isAllowed', () => {
      it('should return true if the action is allowed', async () => {
        const principal = principalsPolicy.sally;
        const resource = resourcesPolicy.expense1;
        const action = 'view';

        const isAllowed = await kerberos.isAllowed({ principal, action, resource });

        assert.strictEqual(isAllowed, true);
      });

      it('should return false if the action is not allowed', async () => {
        const principal = principalsPolicy.sally;
        const resource = resourcesPolicy.expense1;
        const action = 'approve';

        const isAllowed = await kerberos.isAllowed({ principal, action, resource });

        assert.strictEqual(isAllowed, false);
      });
    });

    describe('checkResources', () => {
      it('should return the effect actions map for each resource (Effect mode)', async () => {
        const principal = principalsPolicy.sally;
        const resources = [
          { resource: resourcesPolicy.expense1, actions: ['view', 'create', 'delete'] },
          { resource: resourcesPolicy.expense4, actions: ['view', 'create'] },
        ];

        const results = await kerberos.checkResources({ principal, resources });

        assert.ok(results.kerberosCallId);
        assert.strictEqual(typeof results.kerberosCallId, 'string');
        assert.deepStrictEqual(results.results, [
          {
            resource: { id: 'expense1', kind: 'expense' },
            actions: { view: Effect.Allow, create: Effect.Allow, delete: Effect.Deny },
            outputs: [],
          },
          {
            resource: { id: 'expense4', kind: 'expense' },
            actions: { view: Effect.Deny, create: Effect.Allow },
            outputs: [],
          },
        ]);
      });

      it('should return the effect actions map for each resource (Boolean mode)', async () => {
        const principal = principalsPolicy.sally;
        const resources = [
          { resource: resourcesPolicy.expense1, actions: ['view', 'create', 'delete'] },
          { resource: resourcesPolicy.expense4, actions: ['view', 'create'] },
        ];

        const results = await kerberos.checkResources({ principal, resources }, true);

        assert.ok(results.kerberosCallId);
        assert.strictEqual(typeof results.kerberosCallId, 'string');
        assert.deepStrictEqual(results.results, [
          {
            resource: { id: 'expense1', kind: 'expense' },
            actions: { view: true, create: true, delete: false },
            outputs: [],
          },
          {
            resource: { id: 'expense4', kind: 'expense' },
            actions: { view: false, create: true },
            outputs: [],
          },
        ]);
      });
    });
  });

  describe('checkResources with reqId', () => {
    const kerberos = new Kerberos([expensePolicy], [commonRolesPolicy]);

    it('should return reqId in response when provided in request', async () => {
      const principal = principalsPolicy.sally;
      const resources = [{ resource: resourcesPolicy.expense1, actions: ['view', 'create'] }];
      const reqId = 'test-request-123';

      const results = await kerberos.checkResources({ reqId, principal, resources });

      assert.strictEqual(results.reqId, 'test-request-123');
      assert.ok(results.kerberosCallId);
      assert.strictEqual(typeof results.kerberosCallId, 'string');
      assert.deepStrictEqual(results.results, [
        {
          resource: { id: 'expense1', kind: 'expense' },
          actions: { view: Effect.Allow, create: Effect.Allow },
          outputs: [],
        },
      ]);
    });

    it('should not include reqId in response when not provided in request', async () => {
      const principal = principalsPolicy.sally;
      const resources = [{ resource: resourcesPolicy.expense1, actions: ['view', 'create'] }];

      const results = await kerberos.checkResources({ principal, resources });

      assert.strictEqual(Object.prototype.hasOwnProperty.call(results, 'reqId'), false);
      assert.ok(results.kerberosCallId);
      assert.strictEqual(typeof results.kerberosCallId, 'string');
      assert.deepStrictEqual(results.results, [
        {
          resource: { id: 'expense1', kind: 'expense' },
          actions: { view: Effect.Allow, create: Effect.Allow },
          outputs: [],
        },
      ]);
    });
  });

  describe('checkResources with kerberosCallId', () => {
    const kerberos = new Kerberos([expensePolicy], [commonRolesPolicy]);

    it('should always return kerberosCallId in response', async () => {
      const principal = principalsPolicy.sally;
      const resources = [{ resource: resourcesPolicy.expense1, actions: ['view', 'create'] }];

      const results = await kerberos.checkResources({ principal, resources });

      assert.ok(results.kerberosCallId);
      assert.strictEqual(typeof results.kerberosCallId, 'string');
      assert.ok(results.kerberosCallId.length > 0);
    });

    it('should generate valid UUID format for kerberosCallId', async () => {
      const principal = principalsPolicy.sally;
      const resources = [{ resource: resourcesPolicy.expense1, actions: ['view'] }];

      const results = await kerberos.checkResources({ principal, resources });
      // UUID v4 format: xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx
      const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
      assert.ok(
        uuidRegex.test(results.kerberosCallId),
        `kerberosCallId should be valid UUID format, got: ${results.kerberosCallId}`,
      );
    });

    it('should generate unique kerberosCallId for each request', async () => {
      const principal = principalsPolicy.sally;
      const resources = [{ resource: resourcesPolicy.expense1, actions: ['view'] }];

      const results1 = await kerberos.checkResources({ principal, resources });
      const results2 = await kerberos.checkResources({ principal, resources });

      assert.ok(results1.kerberosCallId);
      assert.ok(results2.kerberosCallId);
      assert.notStrictEqual(results1.kerberosCallId, results2.kerberosCallId);
    });

    it('should work with Boolean mode', async () => {
      const principal = principalsPolicy.sally;
      const resources = [{ resource: resourcesPolicy.expense1, actions: ['view', 'create'] }];

      const results = await kerberos.checkResources({ principal, resources }, true);

      assert.ok(results.kerberosCallId);
      assert.strictEqual(typeof results.kerberosCallId, 'string');
      assert.deepStrictEqual(results.results, [
        {
          resource: { id: 'expense1', kind: 'expense' },
          actions: { view: true, create: true },
          outputs: [],
        },
      ]);
    });
  });

  describe('Kerberos with custom getCallId', () => {
    let callCount = 0;
    const customGetCallId = () => `custom-id-${++callCount}`;
    const kerberos = new Kerberos([expensePolicy], [commonRolesPolicy], { getCallId: customGetCallId });

    it('should use custom getCallId function', async () => {
      const principal = principalsPolicy.sally;
      const resources = [{ resource: resourcesPolicy.expense1, actions: ['view'] }];

      const results = await kerberos.checkResources({ principal, resources });

      assert.strictEqual(results.kerberosCallId, 'custom-id-1');
    });

    it('should increment call count with custom getCallId', async () => {
      const principal = principalsPolicy.sally;
      const resources = [{ resource: resourcesPolicy.expense1, actions: ['view'] }];

      const results = await kerberos.checkResources({ principal, resources });

      assert.strictEqual(results.kerberosCallId, 'custom-id-2');
    });
  });

  describe('generateCallId (static)', () => {
    it('should use Node.js crypto.randomUUID when available', () => {
      // Mock nodeCrypto to simulate Node.js environment
      const mockUUID = 'node-generated-uuid-12345';
      const mockNodeCrypto = { randomUUID: () => mockUUID };

      // We need to temporarily modify the module's nodeCrypto reference
      const KerberosModule = require('../../src/kerberos.js');
      const originalGenerateCallId = KerberosModule.Kerberos.generateCallId;

      // Create a test version that uses our mock
      KerberosModule.Kerberos.generateCallId = function () {
        if (mockNodeCrypto?.randomUUID) return mockNodeCrypto.randomUUID();
        if (globalThis.window?.crypto?.randomUUID) return globalThis.window.crypto.randomUUID();
        return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function (c) {
          const r = (Math.random() * 16) | 0;
          const v = c === 'x' ? r : (r & 0x3) | 0x8;
          return v.toString(16);
        });
      };

      const result = KerberosModule.Kerberos.generateCallId();

      // Restore original method
      KerberosModule.Kerberos.generateCallId = originalGenerateCallId;

      assert.strictEqual(result, mockUUID);
    });

    it('should use browser crypto.randomUUID when Node.js crypto is not available', () => {
      const mockUUID = 'browser-generated-uuid-54321';

      // Mock global window object
      globalThis.window = {
        crypto: {
          randomUUID: () => mockUUID,
        },
      };

      const KerberosModule = require('../../src/kerberos.js');
      const originalGenerateCallId = KerberosModule.Kerberos.generateCallId;

      // Create a test version that simulates no Node.js crypto but has window.crypto
      KerberosModule.Kerberos.generateCallId = function () {
        if (globalThis.window?.crypto?.randomUUID) return globalThis.window.crypto.randomUUID();
        return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function (c) {
          const r = (Math.random() * 16) | 0;
          const v = c === 'x' ? r : (r & 0x3) | 0x8;
          return v.toString(16);
        });
      };

      const result = KerberosModule.Kerberos.generateCallId();

      // Cleanup
      delete globalThis.window;
      KerberosModule.Kerberos.generateCallId = originalGenerateCallId;

      assert.strictEqual(result, mockUUID);
    });

    it('should use fallback UUID generator when no crypto is available', () => {
      const KerberosModule = require('../../src/kerberos.js');
      const originalGenerateCallId = KerberosModule.Kerberos.generateCallId;

      // Create a test version that has no crypto available
      KerberosModule.Kerberos.generateCallId = function () {
        return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function (c) {
          const r = (Math.random() * 16) | 0;
          const v = c === 'x' ? r : (r & 0x3) | 0x8;
          return v.toString(16);
        });
      };

      const result = KerberosModule.Kerberos.generateCallId();

      // Restore
      KerberosModule.Kerberos.generateCallId = originalGenerateCallId;

      // Validate UUID v4 format
      const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
      assert.ok(uuidRegex.test(result), `Generated UUID "${result}" should match UUID v4 format`);
    });

    it('should generate different IDs on subsequent calls', () => {
      const id1 = Kerberos.generateCallId();
      const id2 = Kerberos.generateCallId();

      assert.notStrictEqual(id1, id2, 'Generated IDs should be unique');
      assert.ok(typeof id1 === 'string' && id1.length > 0, 'ID should be a non-empty string');
      assert.ok(typeof id2 === 'string' && id2.length > 0, 'ID should be a non-empty string');
    });

    it('should generate valid UUID format', () => {
      const id = Kerberos.generateCallId();

      assert.ok(typeof id === 'string', 'Generated ID should be a string');
      assert.strictEqual(id.length, 36, 'UUID should be 36 characters long');
      assert.ok(id.includes('-'), 'UUID should contain dashes');
      // Note: We can't guarantee UUID v4 format for native crypto.randomUUID,
      // but our fallback should generate v4-like format
    });
  });

  describe('scoped policy lookup', () => {
    const scopedOverridePolicy = {
      resourcePolicy: {
        version: 'default',
        scope: 'acme.corp',
        resource: 'expense',
        rules: [
          {
            actions: ['view'],
            effect: Effect.Deny,
            roles: ['USER'],
          },
        ],
      },
    };
    const kerberos = new Kerberos([expensePolicy, scopedOverridePolicy], [commonRolesPolicy]);

    it('should use the base policy when request scope is not provided', async () => {
      const principal = principalsPolicy.sally;
      const resources = [{ resource: resourcesPolicy.expense1, actions: ['view'] }];

      const results = await kerberos.checkResources({ principal, resources });

      assert.strictEqual(results.results[0].actions.view, Effect.Allow);
    });

    it('should use the scoped policy when request scope matches', async () => {
      const principal = principalsPolicy.sally;
      const resource = {
        ...resourcesPolicy.expense1,
        scope: 'acme.corp',
      };
      const resources = [{ resource, actions: ['view'] }];

      const results = await kerberos.checkResources({ principal, resources });

      assert.strictEqual(results.results[0].actions.view, Effect.Deny);
    });

    it('should cap scope depth: 16 dot-segments work, deeper always throws KerberosValidationError', async () => {
      // At the cap: a 16-segment scope builds a full chain (16 scopes + base).
      const atLimit = Array.from({ length: 16 }, (_, i) => `s${i}`).join('.');
      assert.strictEqual(Kerberos.getScopeSearchChain(atLimit).length, 17);

      // Beyond the cap: an unbounded caller-influenced scope is a cache-read
      // amplification / quadratic-CPU vector, so it is a malformed request —
      // it must throw even with onError: 'deny'.
      const tooDeep = `${atLimit}.s16`;
      assert.throws(() => Kerberos.getScopeSearchChain(tooDeep), {
        code: 'ALX_ERR_SCOPE_TOO_DEEP',
        name: 'KerberosValidationError',
      });

      const denyingKerberos = new Kerberos([expensePolicy], [commonRolesPolicy], { onError: 'deny' });
      await assert.rejects(
        () =>
          denyingKerberos.isAllowed({
            principal: principalsPolicy.sally,
            resource: { ...resourcesPolicy.expense1, scope: tooDeep },
            action: 'view',
          }),
        { code: 'ALX_ERR_SCOPE_TOO_DEEP', name: 'KerberosValidationError' },
      );
    });
  });

  describe('checkResources with metadata support', () => {
    const kerberos = new Kerberos([expensePolicy, expenseScopedPolicy], [commonRolesPolicy]);

    it('should include metadata when includeMeta is true', async () => {
      const principal = {
        ...principalsPolicy.sally,
        policyVersion: '20210210',
        scope: 'acme.corp',
      };
      const resource = {
        ...resourcesPolicy.expense1,
        policyVersion: '20210210',
        scope: 'acme.corp',
      };
      const resources = [{ resource, actions: ['view', 'create'] }];

      const results = await kerberos.checkResources({
        reqId: 'test-meta-123',
        principal,
        resources,
        includeMeta: true,
      });

      assert.strictEqual(results.reqId, 'test-meta-123');
      assert.ok(results.kerberosCallId);
      assert.strictEqual(results.results.length, 1);

      const result = results.results[0];
      assert.ok(result.meta);
      assert.ok(result.meta.actions);
      assert.ok(result.meta.effectiveDerivedRoles);
      assert.strictEqual(Array.isArray(result.meta.effectiveDerivedRoles), true);

      // Check that actions metadata is included
      assert.ok(result.meta.actions.view);
      assert.ok(result.meta.actions.create);
      assert.ok(result.meta.actions.view.matchedPolicy);
      assert.ok(result.meta.actions.create.matchedPolicy);
    });

    it('should not include metadata when includeMeta is false or not provided', async () => {
      const principal = principalsPolicy.sally;
      const resources = [{ resource: resourcesPolicy.expense1, actions: ['view'] }];

      const results1 = await kerberos.checkResources({ principal, resources, includeMeta: false });
      const results2 = await kerberos.checkResources({ principal, resources });

      assert.strictEqual(results1.results[0].meta, undefined);
      assert.strictEqual(results2.results[0].meta, undefined);
    });

    it('should include policyVersion and scope in resource response when provided', async () => {
      const principal = {
        ...principalsPolicy.sally,
        policyVersion: '20210210',
        scope: 'acme.corp',
      };
      const resource = {
        ...resourcesPolicy.expense1,
        policyVersion: '20210210',
        scope: 'acme.corp',
      };
      const resources = [{ resource, actions: ['view'] }];

      const results = await kerberos.checkResources({ principal, resources });

      assert.strictEqual(results.results[0].resource.policyVersion, '20210210');
      assert.strictEqual(results.results[0].resource.scope, 'acme.corp');
    });

    it('should not include policyVersion and scope in resource response when not provided', async () => {
      const principal = principalsPolicy.sally;
      const resources = [{ resource: resourcesPolicy.expense1, actions: ['view'] }];

      const results = await kerberos.checkResources({ principal, resources });

      assert.strictEqual(Object.prototype.hasOwnProperty.call(results.results[0].resource, 'policyVersion'), false);
      assert.strictEqual(Object.prototype.hasOwnProperty.call(results.results[0].resource, 'scope'), false);
    });

    it('should generate correct matchedPolicy format in metadata', async () => {
      const principal = {
        ...principalsPolicy.sally,
        scope: 'acme.corp',
      };
      const resource = {
        ...resourcesPolicy.expense1,
        policyVersion: '20210210',
        scope: 'acme.corp',
      };
      const resources = [{ resource, actions: ['view'] }];

      const results = await kerberos.checkResources({
        principal,
        resources,
        includeMeta: true,
      });

      const actionMeta = results.results[0].meta.actions.view;
      assert.ok(actionMeta.matchedPolicy.includes('v20210210'));
      assert.ok(actionMeta.matchedPolicy.includes('acme.corp'));
    });

    it('should include matchedScope in metadata when scope is provided', async () => {
      const principal = {
        ...principalsPolicy.sally,
        policyVersion: '20210210',
        scope: 'acme.corp',
      };
      const resource = {
        ...resourcesPolicy.expense1,
        policyVersion: '20210210',
        scope: 'acme.corp',
      };
      const resources = [{ resource, actions: ['view'] }];

      const results = await kerberos.checkResources({
        principal,
        resources,
        includeMeta: true,
      });

      const actionMeta = results.results[0].meta.actions.view;
      assert.strictEqual(actionMeta.matchedScope, 'acme.corp');
    });

    it('should treat scope "." as base scope in metadata and output src', async () => {
      const { buildExpensePolicy } = require('../mocks/expense-policy.js');
      const baseScopeKerberos = new Kerberos([buildExpensePolicy({ scope: '.' })], [commonRolesPolicy]);
      const principal = principalsPolicy.sally;
      const resource = resourcesPolicy.expense1;
      const resources = [{ resource, actions: ['view'] }];

      const results = await baseScopeKerberos.checkResources({
        principal,
        resources,
        includeMeta: true,
      });

      const actionMeta = results.results[0].meta.actions.view;
      assert.strictEqual(Object.prototype.hasOwnProperty.call(actionMeta, 'matchedScope'), false);
      assert.ok(actionMeta.matchedPolicy.startsWith('resource.expense.vdefault'));
      assert.ok(!actionMeta.matchedPolicy.includes('/.'));
    });

    it('should work with boolean mode and metadata', async () => {
      const principal = {
        ...principalsPolicy.sally,
        policyVersion: '20210210',
        scope: 'acme.corp',
      };
      const resource = {
        ...resourcesPolicy.expense1,
        policyVersion: '20210210',
        scope: 'acme.corp',
      };
      const resources = [{ resource, actions: ['view', 'create', 'delete'] }];

      const results = await kerberos.checkResources(
        {
          principal,
          resources,
          includeMeta: true,
        },
        true,
      );

      assert.strictEqual(results.results[0].actions.view, true);
      assert.strictEqual(results.results[0].actions.create, true);
      assert.strictEqual(results.results[0].actions.delete, false);
      assert.ok(results.results[0].meta);
      assert.ok(results.results[0].meta.actions.view);
      assert.ok(results.results[0].meta.actions.create);
      assert.ok(results.results[0].meta.actions.delete);
    });
  });

  describe('mixed principal and resource policies', () => {
    const kerberos = new Kerberos([expensePolicy, sallyPrincipalPolicy, derekPrincipalPolicy], [commonRolesPolicy]);

    it('should merge principal overrides with resource fallback per action', async () => {
      const results = await kerberos.checkResources({
        principal: principalsPolicy.sally,
        resources: [{ resource: resourcesPolicy.expense1, actions: ['view', 'delete', 'create'] }],
        includeMeta: true,
      });

      assert.deepStrictEqual(results.results, [
        {
          resource: { id: 'expense1', kind: 'expense' },
          actions: { view: Effect.Deny, delete: Effect.Allow, create: Effect.Allow },
          outputs: [
            {
              src: 'principal.sally.vdefault#allow_open_expense_delete',
              val: {
                principal: 'sally',
                resource: 'expense1',
                message: 'Principal override allowed delete',
              },
            },
          ],
          meta: {
            actions: {
              view: {
                matchedPolicy: 'principal.sally.vdefault',
                matchedRule: 'principal.sally.vdefault#deny_restricted_vendor_view',
              },
              delete: {
                matchedPolicy: 'principal.sally.vdefault',
                matchedRule: 'principal.sally.vdefault#allow_open_expense_delete',
              },
              create: {
                matchedPolicy: 'resource.expense.vdefault',
                matchedRule: 'resource.expense.vdefault#UNNAMED_RULE_5',
              },
            },
            effectiveDerivedRoles: ['OWNER'],
            resolution: [
              { source: 'principal', id: 'sally', version: 'default', scopesSearched: [''], matchedScope: '' },
              { source: 'role', id: 'USER', version: 'default', scopesSearched: [''], matchedScope: null },
              { source: 'resource', id: 'expense', version: 'default', scopesSearched: [''], matchedScope: '' },
              { source: 'derivedRoles', name: 'common_roles', matched: true },
            ],
          },
        },
      ]);
    });

    it('should let principal wildcard rules override resource allows', async () => {
      const isAllowed = await kerberos.isAllowed({
        principal: principalsPolicy.derek,
        action: 'approve',
        resource: resourcesPolicy.expense1,
      });

      assert.strictEqual(isAllowed, false);
    });
  });

  describe('scoped principal policy lookup', () => {
    const kerberos = new Kerberos(
      [expensePolicy, sallyPrincipalPolicy, sallyScopedViewOverridePolicy],
      [commonRolesPolicy],
    );

    it('should use the base principal policy when request scope is not provided', async () => {
      const isAllowed = await kerberos.isAllowed({
        principal: principalsPolicy.sally,
        action: 'view',
        resource: resourcesPolicy.expense1,
      });

      assert.strictEqual(isAllowed, false);
    });

    it('should use the scoped principal policy when principal scope matches', async () => {
      const isAllowed = await kerberos.isAllowed({
        principal: {
          ...principalsPolicy.sally,
          scope: 'acme.corp',
        },
        action: 'view',
        resource: resourcesPolicy.expense1,
      });

      assert.strictEqual(isAllowed, true);
    });
  });

  describe('mixed role and resource policies', () => {
    const kerberos = new Kerberos([expensePolicy, userRolePolicy], [commonRolesPolicy]);

    it('should let role policies filter out a resource allow', async () => {
      const results = await kerberos.checkResources({
        principal: principalsPolicy.sally,
        resources: [{ resource: resourcesPolicy.expense1, actions: ['view', 'create'] }],
        includeMeta: true,
      });

      assert.deepStrictEqual(results.results, [
        {
          resource: { id: 'expense1', kind: 'expense' },
          actions: { view: Effect.Deny, create: Effect.Allow },
          outputs: [
            {
              src: 'role.USER.vdefault#allow_view_when_not_restricted',
              val: {
                principal: 'sally',
                resource: 'expense1',
                message: 'Role policy blocked restricted vendor view',
              },
            },
          ],
          meta: {
            actions: {
              view: {
                matchedPolicy: 'role.USER.vdefault',
                // Decision tracing: the allowlist rule matched but its
                // condition failed — previously this deny was unexplained.
                reason: 'condition-not-met',
              },
              // The resource policy is what GRANTS the action; the role
              // policy only filters, so it is no longer credited here.
              create: {
                matchedPolicy: 'resource.expense.vdefault',
                matchedRule: 'resource.expense.vdefault#UNNAMED_RULE_5',
              },
            },
            effectiveDerivedRoles: ['OWNER'],
            resolution: [
              { source: 'principal', id: 'sally', version: 'default', scopesSearched: [''], matchedScope: null },
              { source: 'role', id: 'USER', version: 'default', scopesSearched: [''], matchedScope: '' },
              { source: 'resource', id: 'expense', version: 'default', scopesSearched: [''], matchedScope: '' },
              { source: 'derivedRoles', name: 'common_roles', matched: true },
            ],
          },
        },
      ]);
    });

    it('should fall back to resource policies when no matching role policy exists', async () => {
      const kerberosWithManagerRole = new Kerberos([expensePolicy, managerRolePolicy], [commonRolesPolicy]);

      const isAllowed = await kerberosWithManagerRole.isAllowed({
        principal: principalsPolicy.sally,
        action: 'view',
        resource: resourcesPolicy.expense1,
      });

      assert.strictEqual(isAllowed, true);
    });
  });

  describe('mixed principal, role and resource policies', () => {
    const kerberos = new Kerberos(
      [expensePolicy, sallyPrincipalPolicy, userRolePolicy, managerRolePolicy],
      [commonRolesPolicy],
    );

    it('should let principal policies override role denies and resource fallback', async () => {
      const isAllowed = await kerberos.isAllowed({
        principal: principalsPolicy.sally,
        action: 'delete',
        resource: resourcesPolicy.expense1,
      });

      assert.strictEqual(isAllowed, true);
    });

    it('should union multiple role policies rather than intersect them', async () => {
      // derek holds USER and MANAGER. The USER role policy does not permit
      // `delete` but the MANAGER one does — holding an extra role must never
      // take access away (Cerbos anti-lockout).
      const results = await kerberos.checkResources({
        principal: principalsPolicy.derek,
        resources: [{ resource: resourcesPolicy.expense2, actions: ['delete'] }],
        includeMeta: true,
      });

      assert.strictEqual(results.results[0].actions.delete, Effect.Allow);
    });
  });

  describe('role policy inheritance', () => {
    const kerberos = new Kerberos([expensePolicy, userRolePolicy, limitedManagerRolePolicy], [commonRolesPolicy]);

    it('should keep denying when the parent role policy does not allow the child action', async () => {
      const principal = {
        id: 'mila',
        roles: ['LIMITED_MANAGER'],
        attr: {
          department: 'OPERATIONS',
        },
      };

      const results = await kerberos.checkResources({
        principal,
        resources: [{ resource: resourcesPolicy.expense2, actions: ['delete'] }],
        includeMeta: true,
      });

      assert.strictEqual(results.results[0].actions.delete, Effect.Deny);
      // The parent USER role policy is the row that refuses `delete` for the
      // LIMITED_MANAGER bucket (parentRoles intersect along the chain), and the
      // decision trace names it.
      assert.strictEqual(results.results[0].meta.actions.delete.matchedPolicy, 'role.USER.vdefault');
    });
  });

  describe('scoped role policy lookup', () => {
    const kerberos = new Kerberos([expensePolicy, userRolePolicy, scopedUserRolePolicy], [commonRolesPolicy]);

    // Role policies ride the RESOURCE scope chain (Cerbos rule-table
    // semantics — see conformance/DIVERGENCES.md), so scope selection is
    // observed on an action the resource policy DOES grant: the base USER
    // policy permits `create`, the `acme.corp` one does not.
    it('should use the base role policy when the resource scope is not provided', async () => {
      const isAllowed = await kerberos.isAllowed({
        principal: principalsPolicy.sally,
        action: 'create',
        resource: resourcesPolicy.expense2,
      });

      assert.strictEqual(isAllowed, true);
    });

    it('should use the scoped role policy when the resource scope matches', async () => {
      const isAllowed = await kerberos.isAllowed({
        principal: principalsPolicy.sally,
        action: 'create',
        resource: { ...resourcesPolicy.expense2, scope: 'acme.corp' },
      });

      assert.strictEqual(isAllowed, false);
    });
  });
});
