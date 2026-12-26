// Compiled the way an ESM project with `module: nodenext` compiles it, with no
// DOM and no `@types/node`: the declarations must stand on their own.
import { Effect, Kerberos, KerberosConfigError } from '@alexify/kerberos';
import type { KerberosErrorCode, KerberosHooks, KerberosOptions } from '@alexify/kerberos';
import { createPolicyCache } from '@alexify/kerberos/caching';
import { importCerbosPolicies } from '@alexify/kerberos/cerbos';
import { createSafeExprCodec } from '@alexify/kerberos/codec';
import { loadPolicyBundle } from '@alexify/kerberos/loader';
import { createLogger } from '@alexify/kerberos/logging';
import { PlanKind, planner } from '@alexify/kerberos/planning';
import { RelationResolver } from '@alexify/kerberos/relations';
import { createSchemas } from '@alexify/kerberos/schemas';
import { createTelemetry } from '@alexify/kerberos/telemetry';
import { KerberosTests } from '@alexify/kerberos/tests';

const { policies, derivedRoles } = importCerbosPolicies('');
const bundle = loadPolicyBundle('./bundle.json', { expectedVersion: 'abc' });
const hooks: KerberosHooks = {
  beforeRequest(_ctx, { signal }) {
    if (signal.aborted) throw signal.reason;
  },
};
const codec = createSafeExprCodec({ jsep: (expression) => ({ expression }) });
const options: KerberosOptions = {
  hooks,
  planner,
  cache: createPolicyCache(new Map(), { codec }),
  logger: createLogger(),
  telemetry: createTelemetry({}),
  relations: new RelationResolver({ schema: { relationSchema: { definitions: { user: {} } } } }),
};

const kerberos = new Kerberos([...policies, ...bundle.policies] as never[], derivedRoles as never[], options);
const allowed: boolean = await kerberos.isAllowed({
  principal: { id: 'sally', roles: ['USER'] },
  action: 'view',
  resource: { id: 'e1', kind: 'expense' },
});
const code: KerberosErrorCode = new KerberosConfigError('wrong').code;

export { Effect, KerberosTests, PlanKind, allowed, code, createSchemas };
