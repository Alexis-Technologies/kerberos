# Schema Validation

The engine checks every shape it is given. There is nothing to install and nothing to switch on:

| What | When | Error |
| ---- | ---- | ----- |
| Policies and derived roles | when the engine or a policy class is constructed; a stored document when it is read | `KerberosPolicyError`, `ALX_ERR_INVALID_POLICY` |
| Arguments of `isAllowed`, `checkResources`, `planResources` | on every call | `KerberosValidationError`, `ALX_ERR_VALIDATION` |
| Relation schemas and tuples | when a `RelationResolver` is constructed | `KerberosRelationsError` |

```javascript
new Kerberos([{
  resourcePolicy: {
    resource: 'doc',
    version: 'default',
    rules: [{ actions: ['view'], effect: 'EFFECT_ALLOW', roles: ['USER'], condition: { match: { any: [isOwner], nome: [isBlocked] } } }],
  },
}], []);
// KerberosPolicyError: Invalid policy resource.doc.vdefault rules[0].condition.match: unknown condition operator "nome"

await kerberos.isAllowed({ principal: { id: 'sally', roles: [] }, action: 'view', resource: { id: 'd1', kind: 'doc' } });
// KerberosValidationError: Invalid isAllowed arguments: Validation failed: /principal/roles must be a non-empty array
// error.details: [{ path: '/principal/roles', message: 'must be a non-empty array' }]
```

- **A policy may hold only keys the engine reads.** A misspelled key would be skipped without a word, and when it belongs to a DENY rule or a condition, the skipped part is a protection. Where a shape could be read more strictly than Cerbos reads it, Cerbos decides: a rule may name both `roles` and `derivedRoles`, and a policy may have no rules.
- **A request may hold anything else you put on it**, but what the engine reads must be right: non-empty `roles`, an `id` and a `kind` on the resource (a plan needs only the `kind`), `attr` as an object. `null` in an optional field means "not set".
- **Malformed arguments always throw**, whatever [`onError`](/guide/configuration#options) says: they are a programming error, not a decision.

What the engine cannot know is **your data**: which attributes a principal and a resource carry. That is what [attribute schemas](#attribute-schemas-cerbos-schemas) are for. To check a policy *before* it is stored, or the body of an endpoint, there are [ready-made schemas](#schemas-for-documents-and-endpoints).

## Attribute schemas (Cerbos `schemas`)

Conditions read `P.attr` / `R.attr` — and garbage attributes silently flow into them (an undefined comparison quietly denies or allows). Cerbos guards this with per-kind attribute schemas; Kerberos implements the same model with the schema library you already use:

```javascript
import { z } from 'zod';
import { Schema } from '@alexify/metaschema';

const kerberos = new Kerberos(
  [{
    resourcePolicy: {
      version: 'default',
      resource: 'expense',
      schemas: {
        principalSchema: { ref: 'principal' },
        resourceSchema: { ref: 'expense', ignoreWhen: { actions: ['create'] } },
      },
      rules: [/* ... */],
    },
  }],
  [],
  {
    schemas: {
      enforcement: 'reject', // 'reject' | 'warn' | 'none'
      definitions: {
        principal: z.object({ department: z.string() }),
        expense: Schema.from({ Struct: { unknown: 'ignore' }, amount: 'number' }),
      },
    },
  },
);
```

A definition is one of:

- **a [Standard Schema](https://standardschema.dev)** of any library: [metaschema](https://metaschema.vercel.app), Zod 3.24+ (and `zod/mini`), Valibot, ArkType and others;
- **a function** that returns error messages, as strings or `{ path, message }` (nothing or an empty list means valid), or `false` with the reasons in its `errors` property, which is what a compiled Ajv schema does;
- **a JSON Schema**, which the `compile` hook turns into one of the two. The files of a Cerbos `_schemas/` directory are JSON Schemas:

```javascript
import Ajv from 'ajv';

const ajv = new Ajv({ allErrors: true });
const { policies, derivedRoles, schemas } = loadPolicyDirectory('./policies', { codec });

const kerberos = new Kerberos(policies, derivedRoles, {
  schemas: { definitions: schemas, compile: (schema) => ajv.compile(schema) },
});
// or, without Ajv: compile: (schema) => fromJSONSchema(schema, { as: 'schema' })  from '@alexify/metaschema/generators'
```

Semantics (mirroring Cerbos):

- **`reject`** — a request whose attributes fail validation is denied for **every** action (a principal policy cannot rescue it), with the failures reported as `validationErrors: [{ path, message, source: 'SOURCE_PRINCIPAL' | 'SOURCE_RESOURCE' }]` on the `checkResources` result and `reason: 'invalid-attributes'` under `includeMeta`.
- **`warn`** — `validationErrors` are reported (response + audit log) but decisions are unaffected.
- **`none`** / option absent — schema references in policies are inert, matching Cerbos's own default.
- **`ignoreWhen.actions`** (Cerbos globs) skips validation only when **every** requested action matches — one non-matching action in the batch entry re-enables it.
- With scoped policies, the **most specific** policy in the resource scope chain that declares `schemas` wins.
- A policy referencing a ref missing from `definitions` throws `KerberosValidationError` (always — a configuration error never reads as valid *or* invalid).

Three things to know:

- **Only the verdict is used.** Conditions see the attributes of the request, not the output of the schema, so defaults, coercion and transforms of the schema have no effect here.
- **Validation is synchronous.** It is work for the processor, so a promise would not free the event loop, only delay the answer. Load what has to be waited for (a database, another service) before the call and pass it as an attribute. A schema that answers with a promise (an async `refine`) throws `KerberosValidationError`: a promise is never read as valid.
- **The cost follows the size of the attributes.** 70 KB take about 0.1 ms and 750 KB about 1 ms, less than `JSON.parse` of the same data. Pass the attributes your policies read rather than whole documents, and limit the size of a body in the HTTP server. `checkResources` validates the principal once per call and every resource once. With a [per-resource hook](/guide/hooks) the principal is validated for every resource, because the hook can change it.

::: tip
Libraries differ in what they do with an attribute the schema does not name. Zod ignores it, metaschema refuses it unless the schema says `{ Struct: { unknown: 'ignore' } }`. Under `reject` that difference is a denied request.
:::

The [Cerbos importer](/guide/cerbos-import) translates `schemas:` blocks verbatim, so an imported policy repo enforces the same rules once you wire its schema files into `definitions`.

## Schemas for documents and endpoints

The engine refuses a malformed policy when it meets one. An admin panel or an API wants to know earlier, before the document is stored. The opt-in **`@alexify/kerberos/schemas`** subpath describes the shapes of the package as [metaschema](https://metaschema.vercel.app) schemas; you pass the module in, Kerberos does not depend on it:

```javascript
import * as metaschema from '@alexify/metaschema'; // 4.0 or later
import { toJSONSchema } from '@alexify/metaschema/generators';
import { createSchemas } from '@alexify/kerberos/schemas';

const { args, documents, policies, meta } = createSchemas(metaschema);

documents.rolePolicy.check(body).errors;
// ['Field "RolePolicyDocument.rolePolicy.rules[0].condition.match.all[0]" has unexpected keys: $exp']

toJSONSchema(documents.resourcePolicy); // for a policy editor or OpenAPI
```

| Group | What it describes |
| ----- | ----------------- |
| `args` | `isAllowed`, `checkResources` and `planResources` arguments, for the body of an endpoint. |
| `documents` | `resourcePolicy`, `principalPolicy`, `rolePolicy`, `derivedRoles` and `relationSchema` as data, with `{ $expr }` conditions. Export to JSON Schema. |
| `policies` | The same five in code, with functions. JSON Schema cannot express a function, so those fields are open in an export. |
| `meta` | The `meta` of a `checkResources` result. |

Each is also a Standard Schema, so any framework that takes one can validate with it. They give the verdict the engine gives; what spans several documents stays with the engine: imports that resolve, duplicate policies, the syntax of an expression ([`serializePolicy`](/guide/serialization) checks that one).
