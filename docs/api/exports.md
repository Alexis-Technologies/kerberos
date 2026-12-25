# Exports

The full public surface of the package, by entry point.

## Main entry — `@alexify/kerberos`

| Export | Purpose |
| ------ | ------- |
| `Kerberos` | Main authorization engine. |
| `Effect` | `{ Allow: 'EFFECT_ALLOW', Deny: 'EFFECT_DENY' }` — a frozen const object, [not an `enum`](/guide/typescript#effect-and-plankind-are-const-objects). |
| `ResourcePolicy`, `PrincipalPolicy`, `RolePolicy`, `DerivedRoles` | Policy classes (rarely constructed directly). |
| `Conditions`, `Variables`, `Constants`, `Outputs` | DSL building blocks. |
| `KerberosConfigError`, `KerberosPolicyError`, `KerberosValidationError`, `KerberosCacheError`, `KerberosCodecError`, `KerberosExprError`, `KerberosRelationsError`, `KerberosHookError` | Typed [error classes](/api/errors). |
| `ALL_ACTIONS`, `ALL_ROLES`, `ALL_RESOURCES`, `DEFAULT_VERSION`, `BASE_SCOPE` | Wildcard/default tokens (`'*'`, `'default'`, `''`). |

Type-only exports for [typed authoring](/guide/typescript) (erased at runtime):

| Type | Purpose |
| ---- | ------- |
| `KerberosSchema`, `AnySchema`, `KerberosResourceContract` | Shape of an application authorization schema, and the permissive default. |
| `ResourceKindOf<S>`, `ActionOf<S, K>`, `ResourceAttrOf<S, K>` | Projections of the declared resource kinds. |
| `PrincipalRoleOf<S>`, `PrincipalAttrOf<S>` | Projections of the declared principal. |
| `RequestPrincipal<S>`, `RequestResource<S, K>`, `BaseRequest<S, K>`, `PolicyEvalRequest<S, K>` | Request shapes, including the `{ P, R, V, C }` callback envelope. |
| `KerberosPolicy<S>`, `ResourcePolicySchema<S>`, `PrincipalPolicySchema<S>`, `RolePolicySchema<S>`, `DerivedRolesSchema<S>` | Policy document shapes. |
| `CheckResourcesArgs<S>`, `CheckResourcesEntry<S>`, `CheckResourcesResult<S, E>`, `CheckResourcesResponse<S, E>` | `checkResources` arguments and response. |
| `PlanResourcesArgs<S, K>`, `PlanResourcesResponse<S>`, `PlanFilter`, `PlanExpressionOperand` | `planResources` arguments and response. |
| `KerberosHooks<S>`, `KerberosHookContext<S>`, `KerberosRequestSummary`, `KerberosResourceHookInfo<S>`, `KerberosResourceHookResult`, `KerberosEvents` | [Hooks & events](/guide/hooks) contracts (the resolver's live in `relations.d.ts`: `RelationResolverHooks`, `RelationResolverEvents`). |

## `@alexify/kerberos/planning`

[query plans](/guide/query-plans):

| Export | Purpose |
| ------ | ------- |
| `planner` | The value of the `planner` option; `planResources` needs it. |
| `PlanKind` | `{ AlwaysAllowed, AlwaysDenied, Conditional }` — filter kinds (a const object, not an `enum`). |
| `expandRelationOperands` | Materializes ReBAC `relation` operands of a plan into id filters. |
| `toCerbosQueryPlan` | Converts a plan to the `@cerbos/core` SDK shape for the [official Cerbos ORM adapters](/guide/query-plans#using-the-official-cerbos-orm-adapters). |

## `@alexify/kerberos/caching`

[policies and relationships in a store](/guide/caching):

| Export | Purpose |
| ------ | ------- |
| `createPolicyCache` | Makes the `cache` option of an engine out of any store with `get(key)`: codec, key prefix, retries, circuit breaker. |
| `createCacheReader` | Makes the `cache` option of a `RelationResolver`. |

## `@alexify/kerberos/codec`

[`$expr` conditions](/guide/serialization):

| Export | Purpose |
| ------ | ------- |
| `createSafeExprCodec` | The eval-free codec: an AST allowlist interpreter over your `jsep`. |
| `serializePolicy`, `deserializePolicy` | One document to JSON and back. |

## `@alexify/kerberos/telemetry`

[OpenTelemetry](/guide/telemetry):

| Export | Purpose |
| ------ | ------- |
| `createTelemetry` | Makes the `telemetry` option of an engine or a resolver out of `{ api }` or `{ tracer, meter }`. |

## `@alexify/kerberos/logging`

[the audit log](/guide/configuration#using-pino-for-production-logging):

| Export | Purpose |
| ------ | ------- |
| `createLogger` | Makes the `logger` option of an engine or a resolver out of Pino, winston, a console-like object, or `console` when called without one. |

## `@alexify/kerberos/schemas`

[metaschema schemas of documents and arguments](/guide/schema-validation#schemas-for-documents-and-endpoints):

| Export | Purpose |
| ------ | ------- |
| `createSchemas` | `createSchemas(metaschema)` → `{ args, documents, policies, meta }`. |

## `@alexify/kerberos/relations`

Opt-in ReBAC — kept out of the main entry so non-ReBAC bundles do not grow:

| Export | Purpose |
| ------ | ------- |
| `RelationResolver` | The built-in [Zanzibar-lite resolver](/guide/relations-resolver) (check / list / lookupSubjects / lookupResources). |
| `RelationSchema` | Compiles the relation-schema DSL standalone (validated schemas reusable across resolvers). |
| `parseObjectRef`, `parseSubjectRef`, `parseTuple` | Standalone parsers for `type:id` refs and tuples. |
| `buildAdmissionKey` | Builds the `type` + `relation` + `subjectType` admission key the compiled schema indexes by. |

## `@alexify/kerberos/cerbos`

The [Cerbos policy importer](/guide/cerbos-import) — kept out of the main entry so bundles that never import Cerbos policies do not grow:

| Export | Purpose |
| ------ | ------- |
| `importCerbosPolicies` | Cerbos YAML/JSON documents → `{ policies, derivedRoles }` serialized Kerberos documents. |
| `celToExpr` | Translates one CEL expression into a `$expr`-compatible JavaScript expression string. |
| `parseYamlDocuments` | The zero-dependency YAML-subset parser, standalone. |
| `KerberosImportError` | Typed error for unsupported constructs (carries `line` for YAML errors). |

## `@alexify/kerberos/loader`

Node-only boot-time [file/directory loader + versioned bundles](/guide/policy-loader) (browser bundlers substitute throwing stubs):

| Export | Purpose |
| ------ | ------- |
| `loadPolicyDirectory`, `loadPolicyFile` | Read Kerberos JSON / Cerbos YAML+JSON policy files (+ `_schemas/`) into constructor inputs. |
| `createPolicyBundle`, `writePolicyBundle`, `loadPolicyBundle` | Hash-stamped (SHA-256, content-addressed) policy bundles with load-time integrity verification. |
| `promises` | The [asynchronous driver](/guide/policy-loader#async-loading-promises) — the same four functions returning promises, reading files concurrently (`concurrency`, default 64). |
| `KerberosLoaderError` | Typed error for I/O, format and bundle-integrity failures (carries `file`). |

## `@alexify/kerberos/tests`

Dev/test only — not loaded by the main entry:

| Export | Purpose |
| ------ | ------- |
| `KerberosTest`, `KerberosTests` | Cerbos-style declarative test runner. |
| `PrincipalMock`, `PrincipalsMock`, `ResourceMock`, `ResourcesMock` | Named fixtures for test suites. |
