# Migrating from 4.x

5.0 splits the package. The main entry is the engine: 25 KB min+gzip instead of 38 in 4.3. The planner, the codec, the cache, telemetry and logging moved to subpaths and connect through options. The engine checks shapes itself, so the Zod, Ajv and TypeBox backends are gone.

Every change below fails loudly: an option of 4.x is refused at construction, and the message names what took its place. Decisions do not change, except where 4.3 allowed something because a policy was broken. Those cases are in the [CHANGELOG](https://github.com/Alexis-Technologies/kerberos/blob/main/CHANGELOG.md#security).

If you use none of `logger`, `telemetry`, `cache`, `codec`, `z`, `ajv`, `typebox` and `planResources`, only [stricter arguments](#stricter-arguments-and-policies) concern you.

## Parts

### Logger

```javascript
// 4.x
new Kerberos(policies, derivedRoles, { logger: true });
new Kerberos(policies, derivedRoles, { logger: pino() });

// 5.0
import { createLogger } from '@alexify/kerberos/logging';

new Kerberos(policies, derivedRoles, { logger: createLogger() });
new Kerberos(policies, derivedRoles, { logger: createLogger(pino()) });
```

`logger: false` stays: it silences the console warnings about failing observers.

### Telemetry

```javascript
// 4.x
new Kerberos(policies, derivedRoles, { telemetry: { api } });

// 5.0
import { createTelemetry } from '@alexify/kerberos/telemetry';

new Kerberos(policies, derivedRoles, { telemetry: createTelemetry({ api }) });
```

### Cache and codec

What were separate options of the engine are the arguments of one factory:

```javascript
// 4.x
new Kerberos([], [], {
  cache: keyv,
  codec: { jsep },
  cacheKeyPrefix: 'authz:',
  cacheRetry: { attempts: 3, onExhausted: 'miss' },
});

// 5.0
import { createPolicyCache } from '@alexify/kerberos/caching';
import { createSafeExprCodec } from '@alexify/kerberos/codec';

new Kerberos([], [], {
  cache: createPolicyCache(keyv, {
    codec: createSafeExprCodec({ jsep }),
    keyPrefix: 'authz:',
    retry: { attempts: 3, onExhausted: 'miss' },
  }),
});
```

| 4.x | 5.0 |
| --- | --- |
| `cache: store` | `cache: createPolicyCache(store)` |
| `codec: { jsep, ...limits }` | `codec: createSafeExprCodec({ jsep, ...limits })` inside `createPolicyCache` |
| `codec: { deserialize }` | the same, inside `createPolicyCache` |
| `cacheKeyPrefix` | `keyPrefix` |
| `cacheRetry` | `retry` |

A stored document that cannot be read raises `KerberosCodecError` now, where 4.3 skipped it. `onCorruptPolicy: 'last-valid'` keeps the last good version, `'miss'` is the old behaviour.

### Query plans

```javascript
// 4.x
const kerberos = new Kerberos(policies, derivedRoles);

// 5.0
import { planner } from '@alexify/kerberos/planning';

const kerberos = new Kerberos(policies, derivedRoles, { planner });
await kerberos.planResources({ principal, resource: { kind: 'expense' }, action: 'view' });
```

Without `planner` the method rejects with `KerberosConfigError`, also under `onError: 'deny'`.

### The relation resolver

It takes the same `logger` and `telemetry` values as the engine, and you may pass one value to both. Its `cache` has a factory of its own, because relationships have no degraded mode:

```javascript
// 4.x
new RelationResolver({ schema, cache: keyv, cacheRetry: { attempts: 3 } });

// 5.0
import { createCacheReader } from '@alexify/kerberos/caching';

new RelationResolver({ schema, cache: createCacheReader(keyv, { attempts: 3 }) });
```

### Imports

| Name | From |
| ---- | ---- |
| `createSafeExprCodec`, `serializePolicy`, `deserializePolicy` | `@alexify/kerberos/codec` |
| `PlanKind`, `expandRelationOperands`, `toCerbosQueryPlan` | `@alexify/kerberos/planning` |
| `createCacheReader` | `@alexify/kerberos/caching`. It returns the `cache` option of a resolver; `connect()` gives the reader it returned in 4.x. |
| `KerberosTelemetryOptions` and the OpenTelemetry types | `@alexify/kerberos/telemetry` |
| `KerberosLogger`, `KerberosAuditLogEntry` and the other log types | `@alexify/kerberos/logging` |
| `KerberosCacheRetry`, `CacheLike` | `@alexify/kerberos/caching` |

## Validation

### `z`, `ajv` and `typebox`

Delete them. What they checked is checked always:

```javascript
// 4.x
new Kerberos(policies, derivedRoles, { z });

// 5.0
new Kerberos(policies, derivedRoles);
```

The schema builders (`KerberosZodSchemas`, `ResourcePolicyJsonSchemas`, `JsonSchemas`, …) and the helpers around them (`registerAjvKeywords`, `createAjvAdapter`, `parseWithValidation`, …) are gone. To check documents or request bodies yourself, use [`createSchemas`](/guide/schema-validation#schemas-for-documents-and-endpoints) of the `/schemas` subpath with metaschema, which exports to JSON Schema too.

The classes lost the parameter that carried a backend: `new ResourcePolicy(shape)`, `new Conditions(shape)`, `new KerberosTest(shape, kerberos)`. So did `Kerberos.parsePolicy` and the other static `parse…` methods.

### Attribute schemas

Zod schemas and functions work as before (Zod from 3.24). Any other [Standard Schema](https://standardschema.dev) works now too. A JSON Schema needs the `compile` hook in place of the `ajv` option:

```javascript
// 4.x
new Kerberos(policies, derivedRoles, { ajv, schemas: { definitions: { 'expense.json': jsonSchema } } });

// 5.0
new Kerberos(policies, derivedRoles, {
  schemas: { definitions: { 'expense.json': jsonSchema }, compile: (schema) => ajv.compile(schema) },
});
```

### Stricter arguments and policies

Without a backend 4.x accepted most shapes. These throw now:

| You see | Do this |
| ------- | ------- |
| `/principal/roles must be a non-empty array` | Give everybody a role. For a visitor who is not signed in, use one of your own, such as `roles: ['anonymous']`. Rules for `'*'` reach it. |
| `/resource/id must be a string` | A check needs an id. For an object that does not exist yet, pass a placeholder: `{ kind: 'expense', id: 'new' }`. |
| `/resources must be a non-empty array` | Skip the call when the list is empty. |
| `unknown condition operator "…"` | The operator was skipped before. Fix its name: `all`, `any` or `none`. |
| `An $expr stands alone` | What stood beside `$expr` was dropped. Put both into `all`. |
| `"definitions" must be a non-empty list` | Remove the empty derived-roles set and its import. |
| `"when" needs one of ruleActivated, conditionNotMet` | Remove the empty output. |
| a `KerberosRelationsError` about an unknown key | A key of a relation schema or a tuple was ignored before. A misspelled `caveat` granted without it. |

```javascript
// A button of a form that creates an expense: there is no id yet.
await kerberos.isAllowed({
  principal,
  action: 'create',
  resource: { kind: 'expense', id: 'new', attr: draft },
});
```

## Everything else

Waits have limits, errors have codes, and some broken policies are refused instead of skipped. The table in [Upgrading from 4.3](https://github.com/Alexis-Technologies/kerberos/blob/main/CHANGELOG.md#upgrading-from-43) goes through what you may see and what to do.
