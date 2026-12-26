# Kerberos.js

[![npm](https://img.shields.io/npm/v/%40alexify%2Fkerberos)](https://www.npmjs.com/package/@alexify/kerberos)
[![CI](https://github.com/Alexis-Technologies/kerberos/actions/workflows/ci.yml/badge.svg)](https://github.com/Alexis-Technologies/kerberos/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/%40alexify%2Fkerberos)](#installation)
[![dependencies](https://img.shields.io/badge/runtime_dependencies-0-brightgreen)](#bundle-size)
[![license](https://img.shields.io/npm/l/%40alexify%2Fkerberos)](./LICENSE)

An **embedded, zero-dependency authorization engine** for Node.js and the browser: Cerbos-style policies (RBAC + ABAC), a SpiceDB-inspired "Zanzibar-lite" resolver (ReBAC) and Cerbos-compatible query plans — all in-process, no server to deploy, [~25 KB min+gzip](#bundle-size). The API deliberately stays as close to Cerbos as possible: if you know Cerbos, you already know Kerberos.js.

```javascript
import { Kerberos, Effect } from '@alexify/kerberos';

const kerberos = new Kerberos([{
  resourcePolicy: {
    resource: 'expense',
    version: 'default',
    rules: [{ actions: ['view'], effect: Effect.Allow, roles: ['USER'],
              condition: { match: ({ P, R }) => R.attr.ownerId === P.id } }],
  },
}], []);

await kerberos.isAllowed({
  principal: { id: 'sally', roles: ['USER'] },
  action: 'view',
  resource: { id: 'expense1', kind: 'expense', attr: { ownerId: 'sally' } },
}); // → true
```

### Why in-process?

**Authorization as a library, not a service.** Cerbos and SpiceDB are excellent engines, but each runs as a separate Go server: another deployment, another network hop on every check, another thing that can be down. In a JavaScript stack, Kerberos.js gives you the same policy models with zero infrastructure — decisions are a function call, policies ship (and roll back) atomically with your code, and there is no PDP to keep in sync. A centralized service remains the right choice for polyglot stacks — see [When NOT to use it](#when-not-to-use-kerberosjs).

**Policies are data plus the full power of JavaScript.** In-process policies use plain JS functions for conditions, variables and outputs — no expression-language ceiling. Policies stored in a cache/database use the same shapes with safe, eval-free [`$expr` expressions](#caching--storing-policies). Local testing needs no emulator: the [`/tests` subpath](#testing) runs Cerbos-style declarative test suites against the real engine.

**One engine everywhere.** The [browser build](#browser-usage) contains zero Node builtins, so the same policies that guard your API also gate your UI (hide buttons, filter menus) — without maintaining a second source of truth. Serverless and edge runtimes get the same benefit: no cold-start dependency on an external PDP.

### Compared with the alternatives

How Kerberos.js compares with the policy engines (Cerbos, SpiceDB, OPA) and the JavaScript authorization libraries it is [benchmarked against](#benchmarks). ✅ built in · ⚠️ partial or with a caveat · ❌ not built in · — does not apply. A ❌ means the feature is not built in; most of them can still be written by hand on top.

| Architecture | **Kerberos.js** | Cerbos | SpiceDB | OPA | CASL | casbin | AccessControl | easy-rbac | @rbac/rbac |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Runs as | library | service (PDP) | service + database | service, Go library or WASM | library | library | library | library | library |
| Languages | JS / TS | 8 SDKs | 6 SDKs + HTTP | any (REST), Go | JS / TS | 10+ ports | JS / TS | JS / TS | JS / TS |
| In the browser | ✅ | ⚠️ WASM, Hub-built bundles | ❌ | ⚠️ WASM SDK + compiled `.wasm` | ✅ | ⚠️ needs Node polyfills¹ | ⚠️ bundles, not documented | ⚠️ bundles, not documented | ⚠️ default logger needs `process` |
| Runtime dependencies | 0 | — (server) | — (server) | 2 (WASM SDK) | 4 | 10 | 2 | 0 | 1 (`zod`)² |
| Check API | async | async (network) | async (network) | async (REST) · sync (WASM) | sync | async + `enforceSync` | sync + async | async | async |
| License | MIT | Apache-2.0 | Apache-2.0 | Apache-2.0 | MIT | Apache-2.0 | MIT | MIT | MIT |

| Policy model | **Kerberos.js** | Cerbos | SpiceDB | OPA | CASL | casbin | AccessControl | easy-rbac | @rbac/rbac |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Policy format | Cerbos-style documents | YAML / JSON documents | schema DSL + relationship tuples | Rego | JS builder / JSON rules | model `.conf` + policy rows | builder / grants JSON | role map | role map |
| Roles with inheritance | ✅ `parentRoles` | ✅ `parentRoles` | ✅ modeled as relations | ⚠️ written in Rego | ⚠️ no roles: map them to rules | ✅ role hierarchy | ✅ `extend` | ✅ `inherits` | ✅ `inherits` |
| Attribute conditions | ✅ JS functions / `$expr` | ✅ CEL | ✅ CEL caveats | ✅ Rego | ✅ MongoDB-style, resource only | ✅ matcher expressions | ✅ `.where()` expressions | ✅ JS `when` | ✅ JS `when` |
| Relationships (ReBAC) | ✅ built-in resolver | ❌ pass them as attributes | ✅ the core model | ⚠️ `graph.reachable`, model it yourself | ❌ | ⚠️ via role links | ❌ | ❌ | ❌ |
| Derived roles | ✅ | ✅ | ⚠️ computed permissions | ❌ plain Rego rules | ❌ | ❌ | ❌ `own` ownership only | ❌ | ❌ |
| Explicit deny | ✅ deny beats allow | ✅ deny beats allow | ⚠️ exclusion operator | ⚠️ precedence written in Rego | ⚠️ `cannot`, rule order decides | ✅ configurable effect | ✅ within a role chain³ | ❌ allow-only | ❌ allow-only |
| Field-level permissions | ⚠️ per-field actions or outputs | ⚠️ per-field actions or outputs | ❌ | ⚠️ column masks (server) | ✅ `fields` | ❌ | ✅ attribute filtering | ❌ | ❌ |
| Scopes / tenants | ✅ scope chain⁴ | ✅ scope chain | ❌ model tenants as objects | ❌ structure packages yourself | ❌ | ✅ domains | ⚠️ groups and categories | ❌ | ⚠️ one role map per tenant |
| Policy versions | ✅ | ✅ | ❌ | ⚠️ bundle revisions | ❌ | ❌ | ❌ | ❌ | ❌ |
| Outputs with the decision | ✅ | ✅ | ❌ | ✅ any JSON | ❌ reason string only | ❌ | ❌ | ❌ | ❌ |

| Queries and data | **Kerberos.js** | Cerbos | SpiceDB | OPA | CASL | casbin | AccessControl | easy-rbac | @rbac/rbac |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Policies as data, changed at runtime | ✅ any cache, eval-free `$expr` | ✅ disk, git, blob, DB, Hub | ✅ schema + relationships via API | ✅ bundles, policy API (WASM: rebuild) | ✅ JSON rules | ✅ DB adapters + watchers | ✅ grants from DB rows | ⚠️ loaded once at start | ⚠️ `updateRoles`; `when` stays code |
| Batch checks | ✅ `checkResources` | ✅ `CheckResources` | ✅ `CheckBulkPermissions` | ⚠️ design it into the policy | ❌ | ✅ `batchEnforce` | ❌ | ❌ | ❌ |
| Database filtering | ✅ `planResources` + Cerbos ORM adapters | ✅ `PlanResources` + ORM adapters | ⚠️ `LookupResources` returns ids | ✅ Compile API → SQL (server) | ✅ `rulesToCondition`, Prisma, Mongoose | ❌ | ❌ | ❌ | ❌ |
| "Who can access this?" | ⚠️ relations only (`lookupSubjects`) | ❌ | ✅ `LookupSubjects` | ⚠️ via partial evaluation | ⚠️ one user's rules | ✅ implicit-permission APIs | ⚠️ a role's actions | ❌ | ❌ |
| Explains a decision | ✅ `includeMeta` | ✅ `includeMeta` | ✅ debug trace | ✅ explain / trace (server) | ✅ `relevantRuleFor` | ✅ `enforceEx` | ⚠️ deny reason code | ❌ | ❌ |
| Consistency tokens | ❌ | — (stateless) | ✅ ZedTokens | — | — | — | — | — | — |

| Tooling and operations | **Kerberos.js** | Cerbos | SpiceDB | OPA | CASL | casbin | AccessControl | easy-rbac | @rbac/rbac |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Policy test runner | ✅ test DSL + CLI (Cerbos suite format) | ✅ `cerbos compile` | ✅ `zed validate` | ✅ `opa test` | ❌ | ❌ | ❌ | ❌ | ❌ |
| Attribute schema validation | ✅ any Standard Schema, JSON Schema | ✅ JSON Schema | ⚠️ typed relations and caveats | ⚠️ static type checks | ❌ | ❌ | ❌ | ❌ | ❌ |
| Audit / decision logs | ✅ structured logger + events | ✅ | ⚠️ paid tiers only | ✅ decision logs (server) | ❌ | ⚠️ console logger | ✅ `access` events | ❌ | ⚠️ logger callback |
| OpenTelemetry | ✅ traces + metrics | ✅ | ✅ traces | ✅ (server) | ❌ | ❌ | ❌ | ❌ | ❌ |
| Integrations | ⚠️ Cerbos ORM adapters, no middleware | ✅ React, ORM adapters | — (clients) | ⚠️ REST client SDK | ✅ React, Vue, Angular, Prisma, Mongoose | ✅ server middlewares, Casbin.js | ⚠️ NestJS (separate package) | ⚠️ Express middleware | ✅ Express, NestJS, Fastify |
| Managed control plane | — | ✅ Cerbos Hub (free tier + paid) | ✅ AuthZed Cloud (paid) | ⚠️ OPA Control Plane (no UI) | — | — | — | — | — |
| Reads Cerbos policies | ✅ YAML + CEL importer | ✅ native | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |

1. casbin's README shows a browser import, but its main entry does not bundle for the browser without Node polyfills ([`pnpm size:compare`](#compared-with-other-libraries)). Casbin.js is its separate frontend package.
2. @rbac/rbac describes itself as zero-dependency but depends on `zod`.
3. AccessControl's deny wins within a role and the roles it inherits. When a check names several roles, a grant from one of them beats a deny from another.
4. Kerberos.js implements Cerbos's `OVERRIDE_PARENT` scope behaviour. The parental-consent mode and the other gaps are listed in [DIVERGENCES.md](./conformance/DIVERGENCES.md).

"OPA" covers both the server and the WebAssembly SDK (`@open-policy-agent/opa-wasm`): rows marked "(server)" are not available in the SDK. Cerbos runs in the browser through `@cerbos/embedded-client`, whose WebAssembly bundles are built by Cerbos Hub. Compared versions: Kerberos.js 5.0, Cerbos 0.55, SpiceDB 1.56, OPA 1.21 with opa-wasm 1.10, CASL 7.0, casbin 5.51 (Node), AccessControl 3.1, easy-rbac 4.0 and @rbac/rbac 2.2, checked in October 2026 against each project's documentation and installed package. Throughput, cold start and bundle size of the same libraries are on the [benchmarks](#benchmarks) page.

Where each one fits:

- **Kerberos.js** — a JS/TS stack with no authorization infrastructure, decisions in the browser or at the edge, Cerbos-style policies and query plans.
- **Cerbos** — polyglot backends and centrally governed policies, with Cerbos Hub as the control plane.
- **SpiceDB** — large relationship graphs that need Zanzibar-grade consistency.
- **OPA** — one general-purpose policy language across your stack, not only application authorization.
- **CASL** — permissions defined in code and shared with the UI, with field-level rules and ORM filtering.
- **casbin** — the same access model across many languages, with storage adapters.
- **AccessControl, easy-rbac, @rbac/rbac** — a role map with a few conditions, without policy documents.

> [!NOTE]
> Compatibility with Cerbos is checked in CI by a [conformance suite](./conformance/) that runs one corpus against both engines — every decision and every query plan is compared to a real Cerbos PDP. Features Kerberos deliberately does not implement (native CEL evaluation — the importer translates CEL instead — `scopePermissions` parental consent, `auxData`, globals and the Admin API) are catalogued in [DIVERGENCES.md](./conformance/DIVERGENCES.md).

### When NOT to use Kerberos.js

- **Polyglot backends** — if Go/Python/Java services need the same decisions, a central PDP (Cerbos) beats reimplementing policies per language.
- **Zanzibar-grade consistency** — the built-in ReBAC resolver reads current in-memory/cache state and deliberately has no revision tokens; if the [New Enemy Problem](https://authzed.com/docs/spicedb/concepts/consistency) matters for your threat model, use SpiceDB.
- **Non-engineering policy ownership** — policies here live in code/storage you control; if compliance teams need a managed policy workflow and UI, that is Cerbos Hub's territory.

### Features

| Area | What you get |
| ---- | ------------ |
| **Policy engine** | [Resource / principal / role policies](#policy-types) (with `parentRoles` inheritance), [derived roles](#quick-start), conditions, variables & constants, [outputs](#outputs), [scopes & policy versions](#scopes-and-policy-versions) |
| **APIs** | [`isAllowed`](#kerberosisallowedargs--promiseboolean), [`checkResources`](#kerberoscheckresourcesargs-effectasboolean--false--promisecheckresourcesresponse), [`planResources`](#query-plans-planresources) (Cerbos-compatible query plans) |
| **Dynamic policies** | [Cache-agnostic storage](#caching--storing-policies) with a safe, eval-free `$expr` codec (jsep AST allowlist) |
| **ReBAC** | [Relation-backed derived roles](#rebac-relations) + a built-in Zanzibar-lite resolver (`@alexify/kerberos/relations`) |
| **Observability** | [Audit logs](#options) (console / structured / Pino), [OpenTelemetry](#opentelemetry) traces + metrics, [decision metadata](#decision-metadata-includemeta) |
| **DX** | [Built-in validation](#schema-validation), attribute schemas of any [Standard Schema](https://standardschema.dev) library, [testing DSL](#testing) (`/tests`), [typed authoring](#typescript) via an optional app schema, [browser build](#browser-usage), [live playground](https://kerberosjs.vercel.app/playground) |
| **Compatibility** | A [conformance suite](./conformance/) runs one corpus — written in Cerbos's own policy and test formats — against both Kerberos and a real Cerbos PDP in CI; known gaps are listed in [DIVERGENCES.md](./conformance/DIVERGENCES.md) |

> **Version 5.x** — see the [CHANGELOG](./CHANGELOG.md) for everything that changed since `3.1.0`: verified Cerbos compatibility (a conformance corpus replayed against a live PDP, plus the `/cerbos` YAML + CEL policy importer), attribute-schema enforcement, policy-as-code tooling (the `/loader` subpath and the `kerberos` CLI), typed policy authoring, and the code-review hardening waves — a `Conditions` fail-open fix, restored Node-ESM named exports, and a synchronous evaluation driver (~2.5× on simple `isAllowed`). `4.2.0` closes the parity gaps a differential campaign against a live PDP turned up — CEL-style strict comparisons and Cerbos's resource-kind sanitization — see its upgrade notes. `4.3.0` is a performance release: rules indexed by action and role, derived roles and the scope walk evaluated only as far as the decision needs (which also aligns unreached-scope behaviour with Cerbos), and ReBAC batches that share unfinished subproblems. `5.0.0` makes the main entry 25 KB: the planner, the codec, the cache, telemetry and logging are subpaths, and the engine checks shapes itself instead of through Zod or Ajv. It is a hardening release too: policies, options and lookups that are broken are refused instead of skipped, every error has an `ALX_ERR_*` code and every wait has a limit; read [Upgrading from 4.3](./CHANGELOG.md#upgrading-from-43).

## Table of Contents

- [Installation](#installation)
  - [Bundle size](#bundle-size) · [Browser usage](#browser-usage)
- [Quick Start](#quick-start)
- [Policy Types](#policy-types)
  - [ResourcePolicy](#resourcepolicy) · [PrincipalPolicy](#principalpolicy) · [RolePolicy](#rolepolicy) · [Mixed Policy Evaluation](#mixed-policy-evaluation)
- [Scopes and Policy Versions](#scopes-and-policy-versions)
- [API Reference](#api-reference)
  - [`new Kerberos(...)`](#new-kerberospolicies-derivedroles-options) · [`isAllowed`](#kerberosisallowedargs--promiseboolean) · [`checkResources`](#kerberoscheckresourcesargs-effectasboolean--false--promisecheckresourcesresponse) · [`planResources`](#kerberosplanresourcesargs--promiseplanresourcesresponse) · [Events](#events-kerberosonevent-listener--this) · [Errors](#errors) · [Exports](#exports)
- [TypeScript](#typescript)
  - [Declaring a schema](#declaring-a-schema) · [What it buys you](#what-it-buys-you) · [Schema helper types](#schema-helper-types)
- [Configuration Options](#configuration-options)
  - [Options](#options) · [Pino logging](#using-pino-for-production-logging) · [Call ID generation](#call-id-generation)
- [Outputs](#outputs)
- [Decision metadata (includeMeta)](#decision-metadata-includemeta)
- [Caching / Storing Policies](#caching--storing-policies)
  - [How it works](#how-it-works-fallback-layer) · [`codec` modes](#the-codec--three-modes) · [Dynamic policy format](#dynamic-policy-format) · [Safe builtins](#allowed-safe-builtins) · [Serialization mechanism](#serialization-mechanism-security--performance)
- [Importing Cerbos Policies](#importing-cerbos-policies)
  - [What is translated](#what-is-translated) · [CEL → `$expr`](#the-cel--expr-translation) · [How this is verified](#how-the-importer-is-verified)
- [Loading Policies from Files](#loading-policies-from-files)
- [ReBAC (Relations)](#rebac-relations)
  - [Relation-backed derived roles](#relation-backed-derived-roles) · [Zanzibar-lite resolver](#the-built-in-zanzibar-lite-resolver) · [Dynamic tuples](#dynamic-tuples-cache-backed) · [Consistency](#consistency-honest-limitations)
- [Query Plans (planResources)](#query-plans-planresources)
  - [How a plan is composed](#how-a-plan-is-composed) · [Operators](#operators) · [Writing plannable policies](#writing-plannable-policies) · [ORM adapters](#using-the-official-cerbos-orm-adapters) · [Translating a plan](#translating-a-plan)
- [Testing](#testing)
  - [CLI](#policy-testing-from-the-command-line)
- [Schema Validation](#schema-validation)
  - [Attribute schemas](#attribute-schemas-cerbos-schemas) · [Schemas for documents and endpoints](#schemas-for-documents-and-endpoints)
- [OpenTelemetry](#opentelemetry)
- [Hooks & events](#hooks--events)
  - [Hooks](#hooks) · [Events](#events) · [Hooks vs events](#hooks-vs-events)
- [Benchmarks](#benchmarks)
  - [Compared with other libraries](#compared-with-other-libraries) · [Hot paths](#kerberosjs-hot-paths) · [Release over release](#release-over-release)
- [Changelog](#changelog) · [License](#license) · [Used by](#used-by)

## Installation

```bash
npm install @alexify/kerberos
```

Requires **Node.js ≥ 18** (or any modern browser through a bundler). The package is CommonJS; both `require('@alexify/kerberos')` and `import { Kerberos } from '@alexify/kerberos'` (via Node/bundler ESM interop) work — the examples below use `import`.

### Bundle size

Zero runtime dependencies. Measured with `pnpm size` (esbuild browser bundle, fully minified with identifier mangling, then gzipped):

| Entry | min | min+gzip |
| ----- | ---:| --------:|
| `@alexify/kerberos` (main entry) | 74.8 KB | **25.0 KB** |
| `@alexify/kerberos/relations` (opt-in [ReBAC resolver](#rebac-relations)) | 53.3 KB | 17.7 KB |
| `@alexify/kerberos/planning` ([query plans](#query-plans-planresources)) | 35.3 KB | 12.6 KB |
| `@alexify/kerberos/cerbos` (opt-in [Cerbos importer](#importing-cerbos-policies)) | 37.3 KB | 12.1 KB |
| `@alexify/kerberos/schemas` ([schemas of documents and arguments](#schemas-for-documents-and-endpoints)) | 16.2 KB | 5.8 KB |
| `@alexify/kerberos/codec` ([`$expr` conditions](#serialization-mechanism-security--performance)) | 13.9 KB | 4.8 KB |
| `@alexify/kerberos/caching` ([policies in a store](#caching--storing-policies)) | 11.4 KB | 4.5 KB |
| `@alexify/kerberos/telemetry` ([OpenTelemetry](#opentelemetry)) | 11.9 KB | 4.1 KB |
| `@alexify/kerberos/logging` ([audit log](#using-pino-for-production-logging)) | 8.0 KB | 3.0 KB |
| `@alexify/kerberos/loader` (Node-only; browser bundlers get a throwing stub) | 1.1 KB | 0.5 KB |

Each row is that entry on its own. Next to the main entry a subpath costs less, because they share modules: the main entry with the codec is 28.5 KB, with the planner (which brings the codec) 34.2 KB, with every part of the engine 39.2 KB. A subpath is only bundled if you import it, and what you pass in (`jsep`, a schema library, `@opentelemetry/api`) is never included.

The parts connect through options, the same way in Node.js and in the browser:

```javascript
import { Kerberos } from '@alexify/kerberos';
import { createPolicyCache } from '@alexify/kerberos/caching';
import { createSafeExprCodec } from '@alexify/kerberos/codec';
import { createLogger } from '@alexify/kerberos/logging';
import { planner } from '@alexify/kerberos/planning';
import { createTelemetry } from '@alexify/kerberos/telemetry';

const kerberos = new Kerberos(policies, derivedRoles, {
  planner, // planResources()
  logger: createLogger(pino()),
  telemetry: createTelemetry({ api }),
  cache: createPolicyCache(keyv, { codec: createSafeExprCodec({ jsep }) }),
});
```

### Browser usage

The package ships two entrypoints: a Node.js entry (`index.js`, uses `node:crypto` and the monotonic `process.hrtime` clock directly) and a browser entry (`browser.js`) declared via the package.json `browser` field and the `browser` condition in `exports`. Browser bundlers pick the browser build automatically — **no configuration needed** for webpack 5, Vite, esbuild (`platform: 'browser'`), Parcel or Bun. Rollup users need [`@rollup/plugin-node-resolve`](https://github.com/rollup/plugins/tree/master/packages/node-resolve) with `browser: true`.

The browser build contains **zero Node.js builtins** — the only platform-specific code (`generateCallId`, `getNow`) is swapped to a browser implementation backed by `globalThis.crypto.randomUUID` and `globalThis.performance`.

Notes:

- In insecure contexts (plain HTTP), where `crypto.randomUUID` is unavailable, call IDs fall back to a `Math.random`-based pseudo UUID. Call IDs are **correlation identifiers, not security tokens**, so this is safe.
- The package is CommonJS, so browser usage requires a bundler (no bare `<script>` tag).
- Node.js itself ignores the `browser` field entirely — server-side usage (with or without a bundler) always resolves the Node entry.

## Quick Start

A resource policy with a **derived role** (a role computed per request — here, "the owner of this expense"), checked through both public APIs:

```javascript
import { Kerberos, Effect } from '@alexify/kerberos';

const expensePolicy = {
  resourcePolicy: {
    resource: 'expense', // applies to resources of kind 'expense'
    version: 'default',
    importDerivedRoles: ['common_roles'],
    rules: [
      { actions: ['*'], effect: Effect.Allow, roles: ['ADMIN'] },
      { actions: ['view', 'delete'], effect: Effect.Allow, derivedRoles: ['OWNER'] },
      {
        actions: ['view'],
        effect: Effect.Allow,
        roles: ['USER'],
        condition: { match: ({ R }) => R.attr.status === 'OPEN' },
      },
    ],
  },
};

const commonRoles = {
  name: 'common_roles',
  definitions: [
    { name: 'OWNER', parentRoles: ['USER'], condition: { match: ({ P, R }) => R.attr.ownerId === P.id } },
  ],
};

const kerberos = new Kerberos([expensePolicy], [commonRoles]);

// Single decision:
await kerberos.isAllowed({
  principal: { id: 'sally', roles: ['USER'] },
  action: 'delete',
  resource: { id: 'expense1', kind: 'expense', attr: { ownerId: 'sally', status: 'OPEN' } },
}); // → true (OWNER derived role)

// Batch decisions:
const response = await kerberos.checkResources({
  principal: { id: 'frank', roles: ['USER'] },
  resources: [
    { resource: { id: 'expense1', kind: 'expense', attr: { ownerId: 'sally', status: 'OPEN' } }, actions: ['view', 'delete'] },
  ],
});
// {
//   kerberosCallId: 'b9c4362d-…', // generated UUID for audit correlation
//   results: [{
//     resource: { id: 'expense1', kind: 'expense' },
//     actions: { view: 'EFFECT_ALLOW', delete: 'EFFECT_DENY' },
//     outputs: [],
//   }],
// }
```

From here: [principal and role policies](#policy-types) for overrides and allowlists, [`planResources`](#query-plans-planresources) for "which resources can this principal access" filters, [dynamic policies](#caching--storing-policies) for cache-stored rules, and [ReBAC](#rebac-relations) for relationship-based access.

## Policy Types

Kerberos.js supports three policy types:

- **`resourcePolicy`**: selected by `resource.kind`, `resource.policyVersion`, and `resource.scope`
- **`principalPolicy`**: selected by `principal.id`, `principal.policyVersion`, and `principal.scope`
- **`rolePolicy`**: selected by each `principal.roles[]`, and — like resource policies — `resource.policyVersion` and `resource.scope`

You can pass either type on its own or mix them in the same constructor call:

```javascript
const kerberos = new Kerberos(
  [
    expenseResourcePolicy,
    sallyPrincipalPolicy,
    userRolePolicy,
  ],
  [commonRoles]
);
```

### ResourcePolicy

`ResourcePolicy` is the workhorse policy type, selected by `resource.kind`. Rules are matched by action, then by `roles` or `derivedRoles`, and may also use `conditions`, `variables`, `constants`, `outputs`, versions, and scopes — see the [Quick Start](#quick-start) for a complete example.

#### Conflict resolution

Conflicts are resolved **per principal role**, matching Cerbos: `EFFECT_DENY` overrides `EFFECT_ALLOW` **within** a role, and an `EFFECT_ALLOW` from **any** role wins across roles. Rule order never decides the outcome.

This is deliberate anti-lockout behaviour — picking up an extra, less privileged role can never take away access another role grants:

```javascript
rules: [
  { actions: ['close'], effect: Effect.Allow, roles: ['SUPPORT'] },
  { actions: ['close'], effect: Effect.Deny, roles: ['AUDITOR'] },
];
// principal roles ['SUPPORT', 'AUDITOR'] -> EFFECT_ALLOW
```

A deny that is meant to hold regardless has to cover the role carrying the allow — either with the `'*'` wildcard or by naming it:

```javascript
{ actions: ['close'], effect: Effect.Deny, roles: ['*'] }                 // always denies
{ actions: ['close'], effect: Effect.Deny, roles: ['SUPPORT', 'AUDITOR'] } // denies both roles
```

Derived roles do not form a dimension of their own: a rule reached through `derivedRoles` counts for the principal roles listed in that definition's `parentRoles`.

### PrincipalPolicy

`PrincipalPolicy` follows the Cerbos-style model for principal-specific overrides. It is bound to a single principal and targets `resource + action` directly instead of `roles` / `derivedRoles`.

```javascript
const sallyPrincipalPolicy = {
  principalPolicy: {
    principal: 'sally',
    version: 'default',
    scope: 'acme.corp',
    constants: {
      restrictedVendor: 'Flux Water Gear',
    },
    variables: {
      isRestrictedVendor: ({ R, C }) => R.attr.vendor === C.restrictedVendor,
    },
    rules: [
      {
        resource: 'expense',
        actions: [
          {
            name: 'deny-restricted-vendor-view',
            action: 'view',
            effect: Effect.Deny,
            condition: {
              match: ({ V }) => V.isRestrictedVendor,
            },
          },
          {
            name: 'allow-delete-override',
            action: 'delete',
            effect: Effect.Allow,
          },
        ],
      },
    ],
  },
};
```

### RolePolicy

`RolePolicy` follows the Cerbos-style role-centric model. It is bound to a single role, targets `resource + allowActions`, and acts as a **narrowing filter over the [`ResourcePolicy`](#resourcepolicy)** — it never grants on its own. Three consequences worth internalising:

- **A role policy cannot allow what the resource policy withholds.** The resource policy is always what grants; a role policy only takes away. With no matching `ResourcePolicy` at all, nothing is allowed.
- **Multiple role policies union.** A principal may do what **any** of its roles permits — provided the resource policy's allow reaches that same role (another role's allowlist cannot revive it). Holding an extra role can widen access, never narrow it.
- **A role without any role policy is unrestricted.** Its decisions come straight from the resource policy. A role that *has* a role policy, however, is constrained for **every** resource kind wherever that policy sits on the scope chain — a kind its rules never mention gets nothing for that role.

```javascript
// resourcePolicy `report` allows view + edit + delete for roles: ['*']
rolePolicy READER: allowActions: ['view']
rolePolicy WRITER: allowActions: ['edit']

roles: ['READER']            -> view                    (filtered to the allowlist)
roles: ['READER', 'WRITER']  -> view, edit              (union, not intersection)
roles: ['READER', 'PLAIN']   -> view, edit, delete      (PLAIN is unconstrained)
```

```javascript
const userRolePolicy = {
  rolePolicy: {
    role: 'USER',
    version: 'default',
    scope: 'acme.corp',
    constants: {
      restrictedVendor: 'Flux Water Gear',
    },
    variables: {
      isRestrictedVendor: ({ R, C }) => R.attr.vendor === C.restrictedVendor,
    },
    rules: [
      {
        resource: 'expense',
        allowActions: ['create'],
      },
      {
        resource: 'expense',
        allowActions: ['view'],
        condition: {
          match: ({ V }) => V.isRestrictedVendor === false,
        },
      },
    ],
  },
};
```

`RolePolicy` also supports `parentRoles`. Within a single role, the child keeps only actions that are **also** allowed by each locally defined parent role policy (intersection along the inheritance chain — distinct from the union *across* the principal's roles). Missing parent role policies are treated as external IdP roles and do not impose extra constraints inside Kerberos.

### Mixed Policy Evaluation

When mixed policy types are present, Kerberos resolves each action in this order:

1. **Principal policies first.** Walk the principal's scope chain: the first `PrincipalPolicy` whose rule fires for the action decides it (`EFFECT_DENY` beats `EFFECT_ALLOW` within a policy; a rule whose condition fails decides nothing and falls through to the parent scope). That decision is final — role policies never narrow a principal-policy override.
2. **Then one decision walk over resource and role policies**, run per principal role and down the resource's scope chain. At each scope a role sees the `ResourcePolicy` rules that fired and reach it — through `roles`, or through a derived role whose `parentRoles` cover it — plus a deny for every action that a `RolePolicy` at that scope (for the role or one of its `parentRoles` ancestors) does not allowlist. `EFFECT_DENY` beats `EFFECT_ALLOW` within a scope, the first scope that decides seals that role, and an `EFFECT_ALLOW` reached by **any** role wins.
3. Imported **derived roles are resolved lazily**: a condition-backed definition is evaluated only when a rule of the requested actions asks about it (once per request, however many scopes import it), and a relation-backed definition (the `relation:` field) resolves through the configured [`relations` resolver](#rebac-relations) (ReBAC) only when such a rule references it — `list`-first with parallel `check` fallback, one shared memo per request.
4. If nothing decides the action, return `EFFECT_DENY`.

The decision is computed **per action** — different actions in the same request may be resolved by different policy layers. Each lookup (principal / role / resource) walks the [scope search chain](#scopes-and-policy-versions) at a fixed `policyVersion`, and checks in-memory policies first, then the optional `cache`.

```mermaid
flowchart TD
    A(["Request: principal ·<br/>resource · action"]) --> P{{"PrincipalPolicy chain<br/>principal.id, along the<br/>principal's scope chain"}}
    P -->|"a rule fired:<br/>ALLOW / DENY"| DONE(["Action effect resolved"])
    P -->|"no rule fired"| DR

    subgraph DR ["Derived roles, on demand"]
        SYNC["Condition-backed:<br/>parentRoles + condition,<br/>on first ask"]
        REL["Relation-backed:<br/>relations resolver,<br/>list-first, shared memo"]
    end

    DR --> WALK{{"Decision walk<br/>per principal role,<br/>resource scope chain:<br/>resource rules +<br/>role-policy deny rows"}}
    WALK -->|"an ALLOW reached<br/>some role"| DONE
    WALK -->|"no role allowed"| DEF(["Default: EFFECT_DENY"])
    DEF --> DONE
```

> **Within the role layer:** a role policy only takes away — it denies the actions it does not allowlist, and the allow must still come from a resource rule reaching the same role. Across roles the principal may do what **any** role allows (union); a role with no role policy at all is unrestricted. When a role declares `parentRoles`, the child keeps only the actions that are **also** allowed by each locally defined parent role policy (intersection along the chain). The [architecture guide](https://kerberosjs.vercel.app/guide/architecture#the-decision-walk) walks through the full procedure with a worked example.

This keeps Kerberos.js aligned with the Cerbos-style principal override model described in the [Cerbos principal policies documentation](https://docs.cerbos.dev/cerbos/latest/policies/principal_policies) while extending the runtime with role-centric policy evaluation similar to [Cerbos role policies](https://docs.cerbos.dev/cerbos/latest/policies/role_policies).

## Scopes and Policy Versions

Kerberos.js supports scoped policies and policy versions, allowing you to organize policies for different environments or versions.

Policy selection depends on the policy type:

- **`ResourcePolicy`**
  - `resource.kind`
  - `resource.policyVersion` (defaults to `'default'` when omitted)
  - `resource.scope`
- **`PrincipalPolicy`**
  - `principal.id`
  - `principal.policyVersion` (defaults to `'default'` when omitted)
  - `principal.scope`
- **`RolePolicy`**
  - each `principal.roles[]` entry (plus every `parentRoles` ancestor)
  - `resource.policyVersion` (defaults to `'default'` when omitted)
  - `resource.scope`

Scope behavior follows the Cerbos-style model:

- If `scope` is **not** provided for the relevant side of the lookup, Kerberos.js evaluates only the base policy without a scope.
- If `scope` **is** provided, Kerberos.js searches from the most specific scope to the least specific scope, and finally falls back to the base policy.
- Example search chain for `scope: 'acme.corp'`: `acme.corp -> acme -> ''`

When both policy types are loaded, Kerberos first resolves principal overrides using the principal's scope/version chain, and falls back to the resource layer — resource policies and role policies, both keyed by the resource's version and scope — when no principal policy decides the action.

### Which version applies to what

| Policy            | Looked up by                                          | Version                   | Scope chain       |
| ----------------- | ----------------------------------------------------- | ------------------------- | ----------------- |
| `resourcePolicy`  | `resource.kind`                                       | `resource.policyVersion`  | `resource.scope`  |
| `principalPolicy` | `principal.id`                                        | `principal.policyVersion` | `principal.scope` |
| `rolePolicy`      | each `principal.roles[]` (+ `parentRoles` ancestors)  | `resource.policyVersion`  | `resource.scope`  |
| `derivedRoles`    | name, from the resource policy's `importDerivedRoles` | — (unversioned)           | —                 |

Three consequences:

- The version is **fixed along the whole scope chain** — the walk never crosses versions — and there is **no fallback**: asking for a version no policy carries resolves to nothing rather than to `'default'`.
- A request may mix versions. `principal.policyVersion: 'v2'` with an unversioned resource evaluates the principal policy at `v2` and the resource/role layer at `'default'`.
- In `checkResources` the principal chain is resolved once per batch while every resource uses its own `policyVersion`; `planResources` echoes the resource's version back as `policyVersion`.

Cerbos 0.41+ differs here: it selects principal policies by the **resource's** version, a regression against its own documentation and its pre-0.41 engine. When the same policies are served by both engines, send the same value in both fields. See [DIVERGENCES.md](https://github.com/Alexis-Technologies/kerberos/blob/main/conformance/DIVERGENCES.md).

### How the scope chain is evaluated

Matching Cerbos's `SCOPE_PERMISSIONS_OVERRIDE_PARENT` (its default), the chain is not a lookup for one policy — every policy found along it participates, and evaluation is **per action, per principal role**:

- The first scope whose policy produces a decision (allow or deny) for an action and a role **seals** it; policies further up cannot change it.
- A rule whose condition fails decides nothing — the walk **falls through** to the parent scope for that action.
- A scope the walk never reaches for an action is **not evaluated at all**: its conditions do not run — so an erroring condition there cannot fail the request — and its outputs are not emitted. This is what Cerbos does too (verified on a live PDP).
- The walk runs per principal role, so a deny sealing one role at a specific scope does not stop another role from winning an allow at the base scope (allow from any role wins across roles).
- A scope with no policy at all is simply skipped (Cerbos's `lenientScopeSearch`; Kerberos has no strict mode).

Which scope drives which policy type: **resource policies and role policies** walk the *resource's* scope chain; **principal policies** walk the *principal's*. (Cerbos's docs describe role-policy scope as the principal's, but its engine — and a live PDP — match it against the resource's; see [DIVERGENCES.md](./conformance/DIVERGENCES.md).)

### Wildcards

Name fields glob, exactly as in Cerbos: a bare `*` matches anything; in any other pattern `*` matches within a single `:`-delimited segment (`view:*` matches `view:public` but neither the bare `view` nor `view:a:b`), and `**` crosses segments. Globs work in resource-policy `actions` and `roles`, principal-policy `resource` and `action`, role-policy `resource` and `allowActions`, and derived-role `parentRoles`. `rules[].derivedRoles` references are exact names — Cerbos's schema rejects globs there too.

Resource **kind** names are compared after Cerbos's own sanitization (`namer.SanitizedResource`): for a name shaped like `foo`, `foo:bar`, `foo-bar` or `foo/bar`, every run of characters outside `[A-Za-z0-9_.]` becomes `_` — on the policy field and on `resource.kind` alike. So `gk*` does match the kind `gka:b` (which is `gka_b` at match time), `doc:*` matches no kind at all (a pattern is never sanitized, and no sanitized kind keeps a `:`), and `ka-b`, `ka_b` and `ka/b` are one and the same resource — declaring policies for two of those spellings throws `Duplicate resource policy`. Principal ids and role names are not sanitized.


Example:

```javascript
const results = await kerberos.checkResources({
  reqId: 'test-request',
  principal: {
    id: 'alice',
    policyVersion: '20210210',  // Optional: selects the principal policy version
    scope: 'acme.corp',         // Optional: principal policy scope chain
    roles: ['employee'],
    attr: {
      department: 'accounting',
      geography: 'GB'
    }
  },
  resources: [
    {
      resource: {
        id: 'XX125',
        kind: 'leave_request',
        policyVersion: '20210210', // Optional: specify resource policy version
        scope: 'acme.corp',        // Optional: specify resource scope
        attr: {
          department: 'accounting',
          owner: 'john'
        }
      },
      actions: ['view:public', 'approve', 'create']
    }
  ],
  includeMeta: true  // Optional: include metadata in response
});
```

## API Reference

### `new Kerberos(policies, derivedRoles?, options?)`

| Parameter | Type | Description |
| --------- | ---- | ----------- |
| `policies` | `Array<ResourcePolicy \| PrincipalPolicy \| RolePolicy \| object>` | Static policies loaded into memory. Plain objects are auto-detected by their `resourcePolicy` / `principalPolicy` / `rolePolicy` key. May be empty when policies are resolved from a `cache`. |
| `derivedRoles` | `Array<DerivedRoles \| object>` | Optional derived-role definition sets. |
| `options` | `object` | Optional configuration — see [Configuration Options](#configuration-options). |

### `kerberos.isAllowed(args) => Promise<boolean>`

Evaluates a **single** action against a single resource and returns a boolean.

- `args.principal` — the principal (`id`, `roles`, optional `policyVersion`, `scope`, `attr`).
- `args.action` — the action to check.
- `args.resource` — the resource (`id`, `kind`, optional `policyVersion`, `scope`, `attr`).
- `args.reqId` — optional correlation id echoed in logs.
- `args.includeMeta` — when `true`, enables decision tracing (visible in audit logs).

```javascript
const allowed = await kerberos.isAllowed({
  principal: { id: 'user1', roles: ['USER'], policyVersion: 'default', scope: 'acme.corp' },
  action: 'view',
  resource: { id: 'expense1', kind: 'expense', attr: { amount: 5000, status: 'OPEN' } },
  reqId: 'optional-correlation-id', // optional
});
```

### `kerberos.checkResources(args, effectAsBoolean = false) => Promise<CheckResourcesResponse>`

Evaluates **multiple resources and actions** in a single request.

- `args.principal` — the principal (`id`, `roles`, optional `policyVersion`, `scope`, `attr`).
- `args.resources` — array of `{ resource, actions }` entries.
- `args.reqId` — optional correlation id echoed in the response and logs.
- `args.includeMeta` — when `true`, includes evaluation [metadata](#decision-metadata-includemeta).
- `effectAsBoolean` — when `true`, action results are `true`/`false` instead of `EFFECT_ALLOW`/`EFFECT_DENY`.

```javascript
const response = await kerberos.checkResources({
  principal: { id: 'user1', roles: ['USER'] },
  resources: [{ resource: { id: 'expense1', kind: 'expense' }, actions: ['view', 'create'] }],
});
// {
//   kerberosCallId: 'b9c4362d-…',          // always present, for audit correlation
//   reqId: '…',                            // present only if provided in the request
//   results: [{ resource, actions, outputs, meta? }],
// }
```

### `kerberos.planResources(args) => Promise<PlanResourcesResponse>`

Builds a **resources query plan**: instead of a yes/no decision for one resource, it returns a *filter* describing **which** resources of a kind the principal may act on — ready to translate into a database query. See [Query Plans](#query-plans-planresources). The method needs the `planner` option:

- `args.principal` — the principal (`id`, `roles`, optional `policyVersion`, `scope`, `attr`).
- `args.resource` — the resource **kind** (`kind`, optional `policyVersion`, `scope`, `attr`). No `id`: `attr` carries only the *known* attributes; everything else stays unknown and surfaces in the filter.
- `args.action` **or** `args.actions` — exactly one of them; multiple actions plan the conjunction (Cerbos AND semantics). The wildcard `'*'` cannot be planned.
- `args.reqId` / `args.includeMeta` — as in `checkResources`; `includeMeta` adds `filterDebug`, `matchedScopes` and the `resolution` trace.

```javascript
import { planner } from '@alexify/kerberos/planning';

const kerberos = new Kerberos(policies, derivedRoles, { planner });
const plan = await kerberos.planResources({
  principal: { id: 'user1', roles: ['USER'] },
  resource: { kind: 'expense' },
  action: 'view',
});
// {
//   kerberosCallId: '…', action: 'view', resourceKind: 'expense', policyVersion: 'default',
//   filter: { kind: 'KIND_ALWAYS_ALLOWED' | 'KIND_ALWAYS_DENIED' | 'KIND_CONDITIONAL', condition? },
// }
```

### Events: `kerberos.on(event, listener) => this`

`on`, `once`, `off` and `removeAllListeners(event?)` (all chainable) plus `listenerCount(event)` subscribe to the engine's lifecycle events — `request:start` / `request:end` / `request:error`, `decision`, `plan`, `relations:resolved`, `cache:hit` / `cache:miss` / `cache:error`. Listeners are contained (a throwing listener never affects a decision) and there is no public `emit`. Lifecycle **hooks** (awaited, may veto) are configured through the `hooks` option instead. See [Hooks & events](#events).

```javascript
kerberos.on('decision', ({ callId, resource, actions }) => metrics.record(callId, resource.kind, actions));
```

### Errors

Evaluation-phase errors follow the [`onError`](#options) option; `KerberosValidationError` always throws.

| Class | Thrown for | Exported from |
| ----- | ---------- | ------------- |
| `KerberosConfigError` | A wrong option, event name, listener or helper argument. Extends `TypeError`. | main entry |
| `KerberosPolicyError` | A policy or derived-roles document the engine refuses, or a condition of one that threw. | main entry |
| `KerberosValidationError` | Malformed method arguments (always propagates — a programming error, not a deny). | main entry |
| `KerberosCacheError` | A read of the store that keeps failing after the [`retry`](#options) attempts. | main entry |
| `KerberosCodecError` | A cached policy or tuple document that is corrupt or fails to deserialize (see [Dynamic tuples](#dynamic-tuples-cache-backed)). | main entry |
| `KerberosExprError` | A `{ $expr }` string outside the [safe allowlist](#allowed-safe-builtins), over a codec limit or not parseable. | main entry |
| `KerberosRelationsError` | An invalid relation schema or tuple, a guard hit while resolving, or a resolver that did not answer. | main entry |
| `KerberosHookError` | A lifecycle hook that threw, exceeded `hooksTimeoutMs` (`timedOut: true`) or returned an invalid replacement. `hook` names it. Follows `onError` in the engine, always propagates from the resolver; see [Hooks & events](#error-contract). | main entry |
| `KerberosImportError` | A Cerbos document the importer cannot translate. `line` is set for YAML. | `/cerbos` |
| `KerberosLoaderError` | A policy file or bundle that cannot be read or trusted. `file` names it. | `/loader` |

Every error carries a `code` that starts with `ALX_ERR_`. Branch on `error.code`, never on the message: codes are part of the API. `cause` is what failed underneath, so a missing policy file is `error.cause.code === 'ENOENT'`, and `details` says what is wrong with a shape, as `{ path, message }`. [All codes](https://kerberosjs.vercel.app/api/errors#codes).

### Exports

| Export | Purpose |
| ------ | ------- |
| `Kerberos` | Main authorization engine. |
| `Effect` | `{ Allow: 'EFFECT_ALLOW', Deny: 'EFFECT_DENY' }` — a frozen const object, [not an `enum`](#typescript). |
| `ResourcePolicy`, `PrincipalPolicy`, `RolePolicy`, `DerivedRoles` | Policy classes (rarely constructed directly). |
| `Conditions`, `Variables`, `Constants`, `Outputs` | DSL building blocks. |
| `KerberosConfigError`, `KerberosPolicyError`, `KerberosValidationError`, `KerberosCacheError`, `KerberosCodecError`, `KerberosExprError`, `KerberosRelationsError`, `KerberosHookError` | Typed [error classes](#errors). |
| `ALL_ACTIONS`, `ALL_ROLES`, `ALL_RESOURCES`, `DEFAULT_VERSION`, `BASE_SCOPE` | Wildcard/default tokens (`'*'`, `'default'`, `''`). |

Subpath **`@alexify/kerberos/planning`** ([query plans](#query-plans-planresources)):

| Export | Purpose |
| ------ | ------- |
| `planner` | The value of the `planner` option; `planResources` needs it. |
| `PlanKind` | `{ AlwaysAllowed, AlwaysDenied, Conditional }` — filter kinds (a const object, not an `enum`). |
| `expandRelationOperands` | Materializes ReBAC `relation` operands of a plan into id filters. |
| `toCerbosQueryPlan` | Converts a plan to the `@cerbos/core` SDK shape for the [official Cerbos ORM adapters](#using-the-official-cerbos-orm-adapters). |

Subpath **`@alexify/kerberos/caching`** ([policies and relationships in a store](#caching--storing-policies)):

| Export | Purpose |
| ------ | ------- |
| `createPolicyCache` | Makes the `cache` option of an engine out of any store with `get(key)`: codec, key prefix, retries, circuit breaker. |
| `createCacheReader` | Makes the `cache` option of a `RelationResolver`. |

Subpath **`@alexify/kerberos/codec`** ([`$expr` conditions](#serialization-mechanism-security--performance)):

| Export | Purpose |
| ------ | ------- |
| `createSafeExprCodec` | The eval-free codec: an AST allowlist interpreter over your `jsep`. |
| `serializePolicy`, `deserializePolicy` | One document to JSON and back. |

Subpath **`@alexify/kerberos/telemetry`** ([OpenTelemetry](#opentelemetry)):

| Export | Purpose |
| ------ | ------- |
| `createTelemetry` | Makes the `telemetry` option of an engine or a resolver out of `{ api }` or `{ tracer, meter }`. |

Subpath **`@alexify/kerberos/logging`** ([the audit log](#using-pino-for-production-logging)):

| Export | Purpose |
| ------ | ------- |
| `createLogger` | Makes the `logger` option of an engine or a resolver out of Pino, winston, a console-like object, or `console` when called without one. |

Subpath **`@alexify/kerberos/schemas`** ([metaschema schemas of documents and arguments](#schemas-for-documents-and-endpoints)):

| Export | Purpose |
| ------ | ------- |
| `createSchemas` | `createSchemas(metaschema)` → `{ args, documents, policies, meta }`. |

Subpath **`@alexify/kerberos/relations`** (opt-in ReBAC — kept out of the main entry so non-ReBAC bundles do not grow):

| Export | Purpose |
| ------ | ------- |
| `RelationResolver` | The built-in [Zanzibar-lite resolver](#the-built-in-zanzibar-lite-resolver) (check / list / lookupSubjects / lookupResources). |
| `RelationSchema` | Compiles the relation-schema DSL standalone (validated schemas reusable across resolvers). |
| `parseObjectRef`, `parseSubjectRef`, `parseTuple` | Standalone parsers for `type:id` refs and tuples. |
| `buildAdmissionKey` | Builds the `type` + `relation` + `subjectType` admission key the compiled schema indexes by. |

Subpath **`@alexify/kerberos/tests`** (dev/test only — not loaded by the main entry):

| Export | Purpose |
| ------ | ------- |
| `KerberosTest`, `KerberosTests` | Cerbos-style declarative test runner. |
| `PrincipalMock`, `PrincipalsMock`, `ResourceMock`, `ResourcesMock` | Named fixtures for test suites. |

Subpath **`@alexify/kerberos/loader`** (Node-only [file/directory loader + versioned bundles](#loading-policies-from-files); browser bundlers substitute throwing stubs):

| Export | Purpose |
| ------ | ------- |
| `loadPolicyDirectory`, `loadPolicyFile` | Read Kerberos JSON / Cerbos YAML+JSON policy files (+ `_schemas/`) into constructor inputs. |
| `createPolicyBundle`, `writePolicyBundle`, `loadPolicyBundle` | Hash-stamped (SHA-256, content-addressed) policy bundles with load-time integrity verification. |
| `promises` | The [asynchronous driver](#loading-policies-from-files) — the same four functions returning promises, reading files concurrently (`concurrency`, default 64). |
| `KerberosLoaderError` | Typed error for I/O, format and bundle-integrity failures (carries `file`). |

Subpath **`@alexify/kerberos/cerbos`** (the [Cerbos policy importer](#importing-cerbos-policies) — kept out of the main entry):

| Export | Purpose |
| ------ | ------- |
| `importCerbosPolicies` | Cerbos YAML/JSON documents → `{ policies, derivedRoles }` serialized Kerberos documents. |
| `celToExpr` | Translates one CEL expression into a `$expr`-compatible JavaScript expression string. |
| `parseYamlDocuments` | The zero-dependency YAML-subset parser, standalone. |
| `KerberosImportError` | Typed error for unsupported constructs (carries `line` for YAML errors). |

## TypeScript

Kerberos.js ships hand-maintained types. By default every position is open — `kind` and `action` are `string`, `attr` is `Record<string, unknown>` — which is what you want for policies loaded from a store at runtime.

When your resource kinds are known at compile time, declare them once and the whole surface narrows to them.

### Declaring a schema

```typescript
import { Kerberos, Effect, type KerberosPolicy } from '@alexify/kerberos';

type AppSchema = {
  principal: {
    roles: 'admin' | 'user';
    attr: { department: string; clearance: number };
  };
  resources: {
    document: { actions: 'view' | 'edit' | 'delete'; attr: { ownerId: string; status: 'draft' | 'published' } };
    invoice: { actions: 'view' | 'approve'; attr: { amount: number } };
  };
};

const kerberos = new Kerberos<AppSchema>(policies, derivedRoles);
```

Both keys are optional — declare only `resources` if you do not want to enumerate roles.

### What it buys you

The resource kind drives everything else. `action`, `attr`, and the condition callbacks all narrow to the kind you named:

```typescript
await kerberos.isAllowed({
  principal: { id: 'u1', roles: ['admin'], attr: { department: 'eng', clearance: 3 } },
  resource: { kind: 'document', id: 'd1', attr: { ownerId: 'u1', status: 'draft' } },
  action: 'edit', // ✅ autocompleted from `document`'s actions
});

await kerberos.isAllowed({
  principal: { id: 'u1', roles: ['admin'] },
  resource: { kind: 'document', id: 'd1' },
  action: 'approve', // ❌ 'approve' belongs to `invoice`, not `document`
});
```

Policy documents are checked the same way — `resource:` discriminates the rules, so a typo in an action or a role is a compile error rather than a silent `EFFECT_DENY` at 3am:

```typescript
const policy: KerberosPolicy<AppSchema> = {
  resourcePolicy: {
    version: 'default',
    resource: 'document',
    rules: [
      { actions: ['view', 'edit'], effect: Effect.Allow, roles: ['admin'] },
      {
        actions: ['edit'],
        effect: Effect.Allow,
        roles: ['user'],
        // R.attr is { ownerId: string; status: 'draft' | 'published' }
        condition: { match: ({ R, P }) => R.attr?.ownerId === P.id && R.attr?.status === 'draft' },
      },
    ],
  },
};
```

`checkResources` keeps each batch entry typed independently, so a mixed batch still catches a wrong action per kind:

```typescript
const { results } = await kerberos.checkResources({
  principal: { id: 'u1', roles: ['user'] },
  resources: [
    { resource: { kind: 'document', id: 'd1' }, actions: ['view', 'edit'] },
    { resource: { kind: 'invoice', id: 'i1' }, actions: ['approve'] },
  ],
});
```

The second argument now selects the effect representation through overloads: `checkResources(args)` resolves `results[].actions` to `Effect`, and `checkResources(args, true)` to `boolean` — previously both were typed as the `Effect | boolean` union.

### Schema helper types

Exported so you can build your own typed wrappers (an Express middleware, a React hook) over the same schema:

| Type | Resolves to |
| ---- | ----------- |
| `ResourceKindOf<S>` | Union of declared resource kinds. |
| `ActionOf<S, K>` | Actions for kind `K`; every action across all kinds when `K` is omitted. |
| `ResourceAttrOf<S, K>` | Attribute bag of kind `K`. |
| `PrincipalRoleOf<S>` / `PrincipalAttrOf<S>` | Declared principal roles / attributes. |
| `RequestPrincipal<S>`, `RequestResource<S, K>`, `BaseRequest<S, K>` | Request shapes. |
| `PolicyEvalRequest<S, K>` | The `{ P, R, V, C }` envelope a condition/variable/output callback receives. |
| `CheckResourcesArgs<S>`, `CheckResourcesResponse<S, E>`, `PlanResourcesArgs<S, K>`, `PlanResourcesResponse<S>` | Method arguments and responses. |
| `AnySchema` | The permissive default used when no schema is supplied. |

> [!NOTE]
> Typing is **compile-time only** — there is no runtime cost and no runtime enforcement. A schema constrains the policies and requests you write in TypeScript; it does not validate policies loaded from a cache at runtime. For that, use [schema validation](#schema-validation).

`Effect` and `PlanKind` are const objects rather than TypeScript `enum`s, so the raw wire strings that a stored policy or a serialized plan actually carries stay assignable:

```typescript
const rule = { actions: ['view'], effect: 'EFFECT_ALLOW', roles: ['user'] }; // ✅ no `Effect.Allow` needed
```

## Configuration Options

The Kerberos constructor accepts an optional third parameter with configuration options:

```javascript
const kerberos = new Kerberos(policies, derivedRoles, {
  logger: createLogger(), // Optional: audit log to the console, or createLogger(pino())
  onError: 'deny', // 'throw' (default) or 'deny' — fail-closed evaluation errors
  planner, // Optional: what planResources() needs
  telemetry: createTelemetry({ api }), // Optional: OpenTelemetry traces + metrics
  cache: createPolicyCache(keyv, { codec, retry: { attempts: 3 } }), // Optional: policies in a store
  schemas: { definitions }, // Optional: attribute schemas
  relations, // Optional: ReBAC resolver for relation-backed derived roles
  hooks: { beforeRequest, afterRequest }, // Optional: lifecycle hooks (awaited; throw to veto, return args to enrich)
  hooksTimeoutMs: 500, // Optional (default 5000): how long a hook may take before it fails as KerberosHookError
  maxListeners: 10, // Optional: listener-leak warning threshold per event name (0 disables)
  getCallId: () => `custom-${Date.now()}`, // Custom call ID generator (optional)
});
```

### Options

An option the engine does not know, or one of the wrong type, throws `KerberosConfigError` (`ALX_ERR_INVALID_OPTION`) at construction: `{ onerror: 'deny' }` would otherwise switch a protection off without a word. An option of 4.x that is gone is refused with what took its place.

`logger`, `telemetry`, `cache` and `planner` take a value made by a subpath of the package. The engine does not import those subpaths, so a bundle pays only for the ones you use.

- **`logger`** (`createLogger()` of `/logging`, or `false`): Enable audit logging. Omitted, there is no log. `false` also silences the few `console.warn`s Kerberos prints without a logger (a failing listener or hook, a listener leak).
  - `createLogger()` writes to the console: `group + summary + table + debug(json)`
  - `createLogger(consoleLike)` does the same with an object of your own
  - `createLogger(pino())`, or any structured logger with `info()` / `debug()`, gets one structured audit entry per evaluated action
  - Logging is pure observability: it never changes decisions or error behavior (that is [`onError`](#options)'s job), and a throwing logger is swallowed — it can never affect authorization.
- **`onError`** (`'throw' | 'deny'`, default `'throw'`): What happens when policy **evaluation** fails at runtime (a throwing condition function, a failing cache backend, a ReBAC resolver error).
  - `'throw'` propagates the error to the caller;
  - `'deny'` fails closed: `isAllowed` resolves to `false`, `checkResources` to one all-DENY result per requested resource (positional parity with the request, like the per-resource fail-closed path — entries that cannot be echoed back from malformed arguments are skipped), `planResources` to a `KIND_ALWAYS_DENIED` filter.
  - Malformed **arguments** are programming errors and always throw `KerberosValidationError`, regardless of this option.

  ```javascript
  // Fail-closed setup: evaluation errors deny instead of throwing.
  const kerberos = new Kerberos(policies, derivedRoles, { onError: 'deny' });
  ```

- **`telemetry`** (`createTelemetry()` of `/telemetry`): Enable OpenTelemetry traces and metrics. `createTelemetry` takes `{ api }` (the `@opentelemetry/api` module) or `{ tracer, meter }` instances — see [OpenTelemetry](#opentelemetry).
- **`planner`** (`planner` of `/planning`): What `planResources` needs. Without it the method rejects with `KerberosConfigError`, whatever `onError` says: an answer of `KIND_ALWAYS_DENIED` would hide that nothing was planned.
- **`cache`** (`createPolicyCache()` of `/caching`): Policies and derived roles that live in a store, as a fallback for the ones in memory. `createPolicyCache(store, options)` takes any object with a `get(key)` (keyv, cacheable, cache-manager, a `Map`) and says how to read it. See [Caching / Storing policies](#caching--storing-policies). Its options:
  - **`codec`**: How a stored document becomes a policy. `createSafeExprCodec({ jsep })` of `/codec` evaluates `{ $expr }` conditions without `eval`, `{ deserialize }` plugs in your own logic, and without a codec documents go to the policy classes **as they are**.
  - **`keyPrefix`** (`string`, default `''`): Put before **every** key (policies *and* derived roles). Use it to namespace tenants or environments sharing one store — derived-roles documents are otherwise a single global `derivedRoles:<name>` namespace, so two tenants publishing the same definition name on a shared store would silently overwrite each other.
  - **`retry`** (`{ attempts?, delayMs?, jitter?, timeoutMs?, onExhausted?, breaker? }`, default `{ attempts: 3, delayMs: 25, jitter: true, timeoutMs: 1000 }`): What to do when `get` fails. Attempts are spaced by full-jitter exponential backoff (`delayMs` base, doubling per attempt; `delayMs: 0` restores immediate retries); deterministic adapter errors (`TypeError`/`SyntaxError`) are never retried. `timeoutMs` bounds each read attempt, so a *hung* backend fails instead of hanging authorization (`0` waits without a limit). After the attempts are exhausted the failure surfaces as `KerberosCacheError` (and then follows `onError`) — unless `onExhausted: 'miss'` opts into **degraded mode**: the read counts as a cache miss and evaluation falls through to the remaining static sources, so a cache outage no longer disables statically-resolvable decisions (the degradation stays visible via the `kerberos.cache.requests` `error` metric and a guarded error log entry). A DENY that lives only in the cache is gone while it is down: use this mode when the cache can only add access. `attempts: 1` disables retrying. `breaker: true`, or `{ threshold: 5, resetMs: 30000 }`, adds a **circuit breaker**: after `threshold` failed reads in a row the store is left alone for `resetMs`, reads fail at once with `ALX_ERR_UNAVAILABLE` (or count as a miss under `onExhausted: 'miss'`), then a single trial read decides. Without it every request waits out the retries of a dead backend.
  - **`onCorruptPolicy`** (`'throw' | 'last-valid' | 'miss'`, default `'throw'`): What a stored policy or derived-roles document that cannot be read means. A corrupt document may hold a DENY, so by default it raises `KerberosCodecError` (`ALX_ERR_CORRUPT_DOCUMENT`), which follows `onError`. `'last-valid'` keeps the last version this engine could build, as a Cerbos PDP does when a policy file breaks under it, and raises only when there is none. `'miss'` reads the document as absent and goes on to the parent scope — the behaviour of 4.3 and earlier, which can turn a DENY into an ALLOW.
- **`relationsTimeoutMs`** (`number`, default `5000`, `0` waits without a limit): Bounds each `relations.check` / `relations.list` call; a resolver that does not answer fails as `KerberosRelationsError` (following `onError`) instead of hanging the request. The `signal` in the options of the call is aborted then, so a custom resolver can cancel its query.
- **`audit`** (`{ includeMeta?: boolean }`): Engine-level audit enrichment. With `{ includeMeta: true }` and a logger attached, decision tracing runs for **every** request, so audit entries always carry `meta.resolution` and the `policy-miss` reason — audit completeness stops depending on each call site remembering the per-request `includeMeta` flag. The response stays gated on the request flag.
- **`maxConcurrency`** (`number`, default `64`, `Infinity` lifts it): Caps how many resources of a `checkResources` batch evaluate at once. Without a cap a 10k-resource batch launches 10k concurrent evaluation chains (each issuing its own cache reads) — memory spikes, event-loop saturation and a thundering herd on the cache backend. The built-in `RelationResolver` accepts the same option for its `lookupResources` candidate-verification fan-out.
- **`schemas`** (`{ enforcement?, definitions?, compile? }`): **Attribute schema enforcement** — Cerbos [`schemas`](https://docs.cerbos.dev/cerbos/latest/policies/schemas) parity. Resource policies declare `schemas.principalSchema` / `resourceSchema` refs (with optional `ignoreWhen.actions` globs); this option maps the refs to validators and picks the level: `'reject'` (default when set) denies requests whose attributes fail validation, `'warn'` reports without changing decisions, `'none'` disables (the Cerbos default when unconfigured). Failures are returned as Cerbos-shaped `validationErrors` (`{ path, message, source }`) on `checkResources` results — regardless of `includeMeta` — and reach the audit log. A definition is a Standard Schema of any library, a validator function, or a JSON Schema that the `compile` hook turns into one of the two. See [Attribute schemas](#attribute-schemas-cerbos-schemas).
- **`relations`** (KerberosRelationsResolver): ReBAC resolver used by relation-backed derived roles — any object with a `check(args, opts)` method (and an optional batched `list`). See [ReBAC (Relations)](#rebac-relations).
- **`hooks`** (KerberosHooks): Lifecycle hooks — `beforeRequest`, `afterRequest`, `beforeResource`, `afterResource`, `onError` — awaited inside the request flow. A throwing hook vetoes the request as `KerberosHookError` (following `onError`); `beforeRequest` may return replacement arguments to **enrich** the request (re-validated, marked `enriched` on audit entries, spans and events); `onError`, a failed request's `afterRequest` and a failed resource's `afterResource` are swallowed and never mask the original error. Unknown names / non-functions throw at construction. See [Hooks & events](#hooks--events).
- **`hooksTimeoutMs`** (`number`, default `5000`, `0` waits without a limit): Bounds every awaited hook invocation; a hook that does not settle fails as `KerberosHookError` (`timedOut: true`, then following that hook's throwing/swallowing rule) instead of hanging authorization — the hook counterpart of `relationsTimeoutMs`.
- **`maxListeners`** (`number`, default `10`): Listener-leak detection for the events façade — the first subscription past this count on one event name logs a `console.warn` (subscribe once at startup, not per request). Never a limit; `0` disables the warning. The built-in `RelationResolver` accepts the same option.
- **`getCallId`** (function): Custom function to generate call IDs for audit tracking. 
  - **Default behavior**: Uses `crypto.randomUUID()` in Node.js, `window.crypto.randomUUID()` in browsers, or falls back to a pseudo UUID generator
  - **Custom example**: `() => \`req-\${Date.now()}-\${Math.random()}\``

### Using Pino for Production Logging

If you want machine-readable audit logs in production, make the logger out of a `Pino` instance:

```javascript
import pino from 'pino';
import { Kerberos } from '@alexify/kerberos';
import { createLogger } from '@alexify/kerberos/logging';

const kerberos = new Kerberos(policies, derivedRoles, {
  logger: createLogger(pino({ level: 'info' })),
});
```

With `Pino`, Kerberos emits structured audit entries that include `callId`, `reqId`, `reqKind`, `principalId`, `principalRoles` (the role set the decision was based on — roles change over time, so past entries stay explainable), `resourceId`, `action`, `effect`, `outputs`, and `meta`. Fail-closed denials are part of the stream too: a resource whose evaluation failed inside a `checkResources` batch (and the `onError: 'deny'` fallback of `isAllowed`) logs its DENY decisions marked `reason: 'evaluation-error'`, and `planResources` results (`PlanResources.result`, with the filter kind) go out at **info** level like other decision entries — only lifecycle `*.start`/`*.finish` events sit at debug. This mode is better suited for production ingestion than the default console table output.

It also emits lifecycle logs such as `IsAllowed.start`, `IsAllowed.error`, `IsAllowed.finish`, `CheckResources.start`, `CheckResources.finish` and `PlanResources.*`. Errors are always logged, but whether they are rethrown or converted into a fail-closed response is decided solely by the [`onError`](#options) option — never by the logger.

### Call ID Generation

Every request (`isAllowed` / `checkResources` / `planResources`) automatically generates a unique `kerberosCallId` for audit tracking:

- **Node.js**: Uses `crypto.randomUUID()` 
- **Browser**: Uses `window.crypto.randomUUID()`
- **Fallback**: Pseudo UUID v4 generator if crypto APIs are unavailable
- **Custom**: Provide your own `getCallId` function for custom ID formats

This ID is included in both the response and audit logs for correlation.

## Outputs

Kerberos.js supports outputs functionality similar to Cerbos. You can define output expressions that are evaluated when policy rules are activated or when conditions are not met. These outputs are included in the API response and can be used to provide detailed information about policy decisions.

### Defining Outputs

You can add output functions to your policy rules:

```javascript
const policyWithOutputs = {
  resourcePolicy: {
    version: 'default',
    resource: 'system_access',
    rules: [
      {
        name: 'working-hours-only',
        actions: ['*'],
        effect: Effect.Deny,
        roles: ['*'],
        condition: {
          match: () => {
            const now = new Date();
            return now.getHours() > 18 || now.getHours() < 8;
          }
        },
        output: {
          when: {
            ruleActivated: ({ P, R }) => ({
              principal: P.id,
              resource: R.id,
              timestamp: new Date().toISOString(),
              message: "System can only be accessed between 0800 and 1800"
            }),
            conditionNotMet: ({ P, R }) => ({
              principal: P.id,
              resource: R.id,
              timestamp: new Date().toISOString(),
              message: "System can be accessed at this time"
            })
          }
        }
      },
      {
        name: 'admin-access',
        actions: ['*'],
        effect: Effect.Allow,
        roles: ['admin'],
        output: {
          when: {
            ruleActivated: ({ P }) => ({
              message: "Admin access granted",
              admin: P.id
            })
          }
        }
      }
    ]
  }
};
```

### Using checkResources with Outputs

The `checkResources` method returns outputs in the response:

```javascript
const results = await kerberos.checkResources({
  principal: {
    id: 'john',
    roles: ['user']
  },
  resources: [
    {
      resource: {
        id: 'bastion_002',
        kind: 'system_access'
      },
      actions: ['login']
    }
  ]
});

console.log(results);
// {
//   results: [
//     {
//       resource: { id: 'bastion_002', kind: 'system_access' },
//       actions: { login: 'EFFECT_DENY' },
//       outputs: [
//         {
//           src: 'resource.system_access.vdefault#working-hours-only',
//           val: {
//             principal: 'john',
//             resource: 'bastion_002',
//             timestamp: '2023-06-02T20:53:58.319Z',
//             message: 'System can only be accessed between 0800 and 1800'
//           }
//         }
//       ]
//     }
//   ]
// }
```

### Output Function Syntax

Output functions are JavaScript functions that receive the request context and return any value:

```javascript
// Basic function syntax
({ P, R, V, C }) => {
  // Your logic here
  return {
    principal: P.id,
    resource: R.kind,
    timestamp: new Date().toISOString()
  };
}
```

Available context parameters:

- **P**: Principal object with `id`, `roles`, and `attr`
- **R**: Resource object with `id` and `kind`
- **V**: Variables (computed values)
- **C**: Constants (static values)

Output functions are called when:

- **ruleActivated**: The rule matches and its condition is satisfied
- **conditionNotMet**: The rule matches but its condition is not satisfied

The output `src` field reflects the policy type that produced it:

- Resource policy example: `resource.expense.vdefault#rule-name`
- Principal policy example: `principal.sally.vdefault#rule-name`

## Decision metadata (includeMeta)

When `includeMeta: true` is set, the response includes additional metadata about policy evaluation:

```javascript
const results = await kerberos.checkResources({
  principal: { 
    id: 'alice', 
    scope: 'acme.corp',
    roles: ['employee'] 
  },
  resources: [
    {
      resource: { 
        id: 'XX125', 
        kind: 'leave_request',
        policyVersion: '20210210',
        scope: 'acme.corp' 
      },
      actions: ['view:public', 'approve']
    }
  ],
  includeMeta: true
});

console.log(results);
// {
//   reqId: 'test-request',
//   kerberosCallId: 'b9c4362d-b92a-4c2b-9d49-845f00d7a372',
//   results: [
//     {
//       resource: {
//         id: 'XX125',
//         kind: 'leave_request',
//         policyVersion: '20210210',
//         scope: 'acme.corp'
//       },
//       actions: {
//         'view:public': 'EFFECT_ALLOW',
//         'approve': 'EFFECT_DENY'
//       },
//       outputs: [
//         {
//           src: 'resource.leave_request.v20210210/acme.corp#rule-001',
//           val: 'create_allowed:john'
//         }
//       ],
//       meta: {
//         actions: {
//           'view:public': {
//             matchedPolicy: 'resource.leave_request.v20210210/acme.corp',
//             matchedRule: 'resource.leave_request.v20210210/acme.corp#rule-001',
//             matchedScope: 'acme.corp'
//           },
//           'approve': {
//             matchedPolicy: 'resource.leave_request.v20210210/acme.corp',
//             reason: 'condition-not-met'
//           }
//         },
//         effectiveDerivedRoles: [
//           'employee_that_owns_the_record',
//           'any_employee'
//         ],
//         resolution: [
//           { source: 'principal', id: 'alice', version: 'default',
//             scopesSearched: ['acme.corp', 'acme', ''], matchedScope: null },
//           { source: 'resource', id: 'leave_request', version: '20210210',
//             scopesSearched: ['acme.corp', 'acme', ''], matchedScope: 'acme.corp' }
//         ]
//       }
//     }
//   ]
// }
```

Per action, `meta.actions[action]` includes:

- **matchedPolicy**: The policy source that produced the decision — a resource source such as `resource.expense.vdefault/acme.corp`, a principal source such as `principal.sally.vdefault/acme.corp`, or a role source such as `role.USER.vdefault`
- **matchedRule**: The exact rule that produced the decision
- **matchedScope**: The scope of the matched policy (present for scoped policies)
- **reason** (denied actions only): why nothing allowed the action — `'rule-miss'` (no rule targeted the action / matched the principal's roles), `'condition-not-met'` (a rule targeted it but its condition failed), `'policy-miss'` (no applicable policy existed at all) or `'evaluation-error'` (the resource's evaluation rejected inside a `checkResources` batch and failed closed — paired with `errorName` so an outage is distinguishable from a policy DENY)

At the result level:

- **effectiveDerivedRoles**: derived roles that activated for this resource — every active imported derived role, as Cerbos reports it (relation-backed ones only when a rule of the request references them, since only those are resolved)
- **resolution** (decision trace): every policy lookup that was attempted — `{ source, id, version, scopesSearched, matchedScope, origin? }` entries (with `origin: 'cache'` for cache-resolved policies), `{ source: 'derivedRoles', name, matched, origin? }` entries for every imported derived-roles set (`matched: false` = the import resolved nowhere — e.g. an evicted or corrupt cache document silently stopping rules from matching), plus `{ source: 'relations', name, relation, matched, reason? }` entries for the referenced [relation-backed derived roles](#rebac-relations). The same trace appears in [`planResources` meta](#query-plans-planresources).

## Caching / Storing policies

Kerberos.js can resolve policies dynamically from a remote store (Redis, MongoDB, PostgreSQL, in-memory, ...) instead of loading every policy up front. Following the same delegating philosophy as the `logger` option, Kerberos stays **agnostic**: it does not implement caching, TTL or invalidation logic itself. You wrap your store with `createPolicyCache` of the `/caching` subpath, and Kerberos simply calls its `get(key)` when it needs a policy. Everything else — storage, layering, expiry, and multi-host invalidation — is delegated to dedicated solutions such as [`keyv`](https://keyv.org), [`cacheable`](https://cacheable.org) (`CacheSync`) and [`qified`](https://qified.org).

### How it works (fallback layer)

Static policies passed to the constructor stay in memory; the store is a fallback source. Resolution collects the **whole policy chain** along the scope search chain, with per-scope precedence:

1. For each scope in the chain (most specific → base), look the policy up in memory first, then — only on a miss at that scope, and only if a `cache` is configured — call `await store.get(key)`.
2. On a hit, the JSON document goes through the `codec` (see below).
3. Every policy found participates in [per-action scope evaluation](#scopes-and-policy-versions) — a more specific policy decides first, and actions it does not decide fall through to less specific ones.
4. If nothing matches, the action falls back to `EFFECT_DENY` (unchanged behavior).

> [!NOTE]
> Precedence is **per scope**: an in-memory policy wins at its own scope, but no longer shadows a *more specific* cached policy at a deeper scope. Hybrid deployments (static org-wide defaults in code + per-tenant overrides in the store) resolve the way scope specificity implies.

Cache keys follow this layout:

| Policy type     | Key format                                |
| --------------- | ----------------------------------------- |
| Resource policy | `resource:<kind>:<version>:<scope>`       |
| Principal policy| `principal:<id>:<version>:<scope>`        |
| Role policy     | `role:<role>:<version>:<scope>`           |
| Derived roles   | `derivedRoles:<name>`                     |

`<version>` defaults to `default`, and `<scope>` is empty for unscoped policies (e.g. `resource:expense:default:`).

### The store

The only requirement is a single `get` method, so any cache backend works:

```typescript
type CacheLike = {
  get(key: string): unknown | Promise<unknown>;
};
```

### The `codec` — three modes

The `codec` of `createPolicyCache(store, { codec })` turns a stored value into what the policy classes take:

| `codec` | Behaviour |
| ------- | --------- |
| `createSafeExprCodec({ jsep })` | The **built-in AST allowlist evaluator** of the `/codec` subpath, with the pre-configured `jsep` instance you supply. `{ $expr: "..." }` descriptors are resolved into runtime evaluator functions. |
| `{ deserialize }` | Your own **custom deserialization** function is called on the raw cached value. |
| *(omitted)* | The stored value is **passed as-is** to the policy constructor — no `{ $expr }` transformation. Use this when your stored JSON documents don't contain expression descriptors (e.g. plain rules with static `effect` and `roles`). |

> **`jsep` is not a dependency of `@alexify/kerberos`.** It is deliberately kept out so you only pay for it when you need expression-based policies. Install it (and any plugins) separately and pass the instance to Kerberos.

```bash
npm install jsep @jsep-plugin/object @jsep-plugin/ternary @jsep-plugin/new
```

### Dynamic policy format

Because a remote store can be Redis/Mongo/Postgres/etc., dynamic policies must be **JSON documents**. JSON has no concept of a JavaScript function, so `conditions`, `variables` and `outputs` are authored as **expression descriptors** `{ "$expr": "..." }` instead of JS functions:

```javascript
// In-memory policy (function form):
condition: { match: ({ R, P }) => R.attr.ownerId === P.id }

// Dynamic/stored policy (JSON, $expr form):
"condition": { "match": { "$expr": "R.attr.ownerId == P.id" } }
```

A full stored resource policy document looks like:

```json
{
  "resourcePolicy": {
    "version": "default",
    "resource": "document",
    "importDerivedRoles": ["doc_roles"],
    "variables": { "isOpen": { "$expr": "R.attr.status == 'OPEN'" } },
    "rules": [
      { "actions": ["*"], "effect": "EFFECT_ALLOW", "roles": ["ADMIN"] },
      { "actions": ["view"], "effect": "EFFECT_ALLOW", "derivedRoles": ["OWNER"] },
      {
        "name": "edit-when-open",
        "actions": ["edit"],
        "effect": "EFFECT_ALLOW",
        "derivedRoles": ["OWNER"],
        "condition": { "match": { "$expr": "V.isOpen" } },
        "output": { "when": { "ruleActivated": { "$expr": "({ owner: R.attr.ownerId, by: P.id })" } } }
      }
    ]
  }
}
```

Expressions are evaluated against the same request context as functions: `P` (principal), `R` (resource), `V` (variables), `C` (constants), plus a curated set of **safe language builtins** (see below).

### Allowed safe builtins

The default codec exposes a small, allowlisted subset of JavaScript that is useful in policy conditions without opening an `eval` trust boundary:

| Category | Supported constructs |
| -------- | -------------------- |
| **Math** | `Math.abs`, `Math.min`, `Math.max`, `Math.floor`, `Math.ceil`, `Math.round`, `Math.pow`, ... |
| **Date** | `new Date()`, `new Date(value)`, `Date.now()`, `Date.parse(...)`, `Date.UTC(...)`, and read-only instance methods such as `.getTime()`, `.getHours()`, `.toISOString()` |
| **Coercion / parsing** | `parseInt(...)`, `parseFloat(...)`, `Number(...)`, `String(...)`, `Boolean(...)`, `isNaN(...)`, `isFinite(...)` |
| **Value helpers** | Safe string/array methods such as `.includes()`, `.startsWith()`, `.slice()`, ... |

Anything outside this list — arbitrary constructors (`new Function`, `new Object`, ...), global roots like `process` / `require` / `globalThis`, or member keys such as `constructor` / `__proto__` — is rejected by the AST allowlist interpreter.

Example: a time-window condition (equivalent to the in-memory expense delete rule) in `{ $expr }` form:

```json
{
  "condition": {
    "match": {
      "$expr": "(Date.now() - new Date(R.attr.createdAt).getTime()) < 3600000 && R.attr.status == 'OPEN'"
    }
  }
}
```

### Example 1: a simple Keyv cache

```javascript
import { Keyv } from 'keyv';
import jsep from 'jsep';
import jsepObject from '@jsep-plugin/object';
import jsepTernary from '@jsep-plugin/ternary';
import jsepNew from '@jsep-plugin/new';
import { Kerberos } from '@alexify/kerberos';
import { createPolicyCache } from '@alexify/kerberos/caching';
import { createSafeExprCodec } from '@alexify/kerberos/codec';
import { createPolicyCache } from '@alexify/kerberos/caching';
import { createSafeExprCodec, serializePolicy } from '@alexify/kerberos/codec';

// 1. Configure jsep once — register plugins and any extra unary operators.
jsep.plugins.register(jsepObject, jsepTernary, jsepNew);
jsep.addUnaryOp('typeof');

const keyv = new Keyv();

// 2. Serialize policies into JSON-safe documents (validates $expr ASTs via jsep).
await keyv.set('derivedRoles:doc_roles', serializePolicy({
  name: 'doc_roles',
  definitions: [
    { name: 'OWNER', parentRoles: ['USER'], condition: { match: { $expr: 'R.attr.ownerId == P.id' } } },
  ],
}, { jsep }));

await keyv.set('resource:document:default:', serializePolicy({
  resourcePolicy: {
    version: 'default',
    resource: 'document',
    importDerivedRoles: ['doc_roles'],
    rules: [
      { actions: ['view'], effect: 'EFFECT_ALLOW', derivedRoles: ['OWNER'] },
    ],
  },
}, { jsep }));

// 3. Pass the same jsep instance so Kerberos can evaluate $expr at runtime.
const codec = createSafeExprCodec({ jsep });
const kerberos = new Kerberos([], [], { cache: createPolicyCache(keyv, { codec }) });

const allowed = await kerberos.isAllowed({
  principal: { id: 'u1', roles: ['USER'] },
  action: 'view',
  resource: { id: 'doc1', kind: 'document', attr: { ownerId: 'u1' } },
});
// -> true
```

`serializePolicy(shape, { jsep })` validates every `{ $expr }` string via full AST parse and returns a JSON-safe document. Passing `{ jsep }` is optional — without it the function still rejects raw JS functions but skips AST validation (expressions are validated at deserialize time instead). You can also store hand-written JSON directly.

### Example 2: Keyv + Cacheable + Qified (recommended for multi-host invalidation)

For production deployments running multiple Kerberos instances, the recommended setup combines:

- **`keyv`** — the storage engine (Redis, Mongo, Postgres, ...);
- **`cacheable`** — high-performance layer 1 / layer 2 caching with `CacheSync`;
- **`qified`** — the pub/sub transport that propagates `CacheSync` invalidation messages across hosts.

> **This is the recommended way to invalidate your policies across multiple hosts.** When a policy changes, update the store; `cacheable`'s `CacheSync` broadcasts the invalidation over `qified` pub/sub so every Kerberos instance drops its stale layer-1 copy. Kerberos itself only ever calls `cache.get` — it never has to know about invalidation.

```javascript
import { Cacheable } from 'cacheable';
import { createKeyv } from '@keyv/redis';
import { Qified } from 'qified';
import { createQified } from '@qified/redis';
import jsep from 'jsep';
import jsepObject from '@jsep-plugin/object';
import jsepTernary from '@jsep-plugin/ternary';
import jsepNew from '@jsep-plugin/new';
import { Kerberos } from '@alexify/kerberos';
import { createPolicyCache } from '@alexify/kerberos/caching';
import { createSafeExprCodec } from '@alexify/kerberos/codec';

// Configure jsep once per process.
jsep.plugins.register(jsepObject, jsepTernary, jsepNew);
jsep.addUnaryOp('typeof');

// Layer 2 (distributed) storage + layer 1 (in-process) cache.
const secondary = createKeyv('redis://localhost:6379');

// CacheSync over qified pub/sub keeps every host's layer-1 cache coherent.
const cacheSync = createQified({ uri: 'redis://localhost:6379' });

const cacheable = new Cacheable({
  secondary,
  cacheId: 'kerberos-policies',
  cacheSync, // distributed invalidation via qified pub/sub
});

const codec = createSafeExprCodec({ jsep });
const kerberos = new Kerberos([], [], { cache: createPolicyCache(cacheable, { codec }) });

// Reads transparently use layer 1 -> layer 2; writes/invalidations are handled
// by cacheable + qified, not by Kerberos.
const allowed = await kerberos.isAllowed({
  principal: { id: 'u1', roles: ['USER'] },
  action: 'view',
  resource: { id: 'doc1', kind: 'document', attr: { ownerId: 'u1' } },
});
```

### Serialization mechanism (security & performance)

Kerberos deliberately does **not** serialize raw JavaScript function bodies and **never uses `eval` / `new Function` / `fn.toString()`**. That classic "stringify a function, then eval it back" approach is unsafe and brittle:

- `new Function(body)` is equivalent to `eval(body)`. A denylist of dangerous tokens is weaker than an allowlist by design — it can be bypassed via bracket notation (`P['cons' + 'tructor']`), unicode escapes, `with`, `Reflect`, `Proxy` traps, and so on, with no end to the patches (see the `node-serialize` RCE, CVE-2017-5941).
- `fn.toString()` produces engine/bundler-specific output (V8 vs SpiderMonkey, Babel/esbuild/SWC, `[native code]`), which silently breaks serialization across environments.
- Re-`eval`ing on every cache hit pays a JIT-compilation cost exactly when load is highest.

Instead, the built-in codec (`createSafeExprCodec({ jsep })`) uses an **AST allowlist interpreter** built on the tiny, eval-free [`jsep`](https://ericsmekens.github.io/jsep/) parser. Safe-by-default resource limits are configurable per codec: `createSafeExprCodec({ jsep, maxCachedExprs, maxExprLength, maxDepth, maxBuiltStringLength })` — defaults `1000` cached ASTs (LRU-touched bounded cache), `4096` chars per expression, nesting depth `32` (unrelated to the ReBAC resolver's own `maxDepth: 50` walk limit), and `1_000_000` chars for strings **built** by expressions (`repeat`/`padStart`/`padEnd` — without the cap a tiny expression could allocate a ~0.5GB string per evaluation). How it works:

1. Each `{ $expr }` string is parsed **once** into an AST via your `jsep` instance, which is cached per (jsep instance, expression string) pair (`parse-once`).
2. Evaluation walks the AST per request with a strict allowlist — no `eval`, no `new Function`, no recompilation.
3. Identifiers resolve **only** against the `{ P, R, V, C }` context and curated safe builtins (`Math`, `Date`, `parseInt`, `parseFloat`, ... — so `constructor`, `process`, `require`, `globalThis` simply do not exist as roots). Member keys `__proto__` / `prototype` / `constructor` are blocked at the interpreter level regardless of how they are written. Method calls are limited to a whitelist of safe helpers on string/array/number/`Date` values, plus `Math.*` / `Date.*` static methods. Only `new Date(...)` is permitted as a constructor.
4. This keeps remote policies expressive (comparisons, logic, ternaries, member access, object/array literals, time windows via `Date`, numeric helpers via `Math`, parsing via `parseInt`/`parseFloat`) while remaining non-Turing-complete and safe to load from a shared store.

**Comparisons are strict.** `<`, `<=`, `>` and `>=` compare two numbers, two strings or two booleans; every other pairing throws `KerberosExprError` instead of applying JavaScript's coercion, which would let a wrongly-typed attribute widen access (`"500" < 1000`, `null < 1000`, `[999] < 1000` and `true >= 1` are all `true` in plain JavaScript). This matches CEL, so imported Cerbos policies behave the same in both engines; the error then follows the engine's `onError` option, and inside a `checkResources` batch it is isolated to a fail-closed `EFFECT_DENY` for that resource. Equality and arithmetic are unchanged. Pass `createSafeExprCodec({ jsep, relational: 'js' })` to restore the old coercing behaviour.


**`jsep` is not bundled** — you install it separately and pass the pre-configured instance. This keeps `@alexify/kerberos` itself zero-dependency.

```javascript
// Using the full createSafeExprCodec helper (serialize + deserialize):
import { createPolicyCache } from '@alexify/kerberos/caching';
import { createSafeExprCodec } from '@alexify/kerberos/codec';

const codec = createSafeExprCodec({ jsep });

// Serialize before storing:
await redis.set('resource:document:default:', JSON.stringify(codec.serialize(policyShape)));

// The cache deserializes what it reads:
const kerberos = new Kerberos([], [], { cache: createPolicyCache(store, { codec }) });
```

### Using a custom codec

The codec is fully pluggable. Supply `{ deserialize }` to use your own deserialization logic:

```javascript
const cache = createPolicyCache(store, { codec: { deserialize: myDeserializeFn } });
const kerberos = new Kerberos([], [], { cache });
```

Other eval-free options such as [`jexl`](https://github.com/TomFrost/jexl) or [`cel-js`](https://www.npmjs.com/package/cel-js) (CEL, the same expression language Cerbos uses) are good fits. Function-serializing libraries like `serialize-javascript` can also be wrapped, but only if you fully trust the store and accept the `eval`-based trust boundary they require.

To skip deserialization entirely (e.g. your cached documents are already plain JSON without `{ $expr }` descriptors), simply omit `codec`:

```javascript
const kerberos = new Kerberos([], [], { cache: createPolicyCache(store) }); // values passed as-is to policy constructors
```

## Importing Cerbos Policies

The **`@alexify/kerberos/cerbos`** subpath turns an existing **Cerbos policy repository** — YAML/JSON policy documents with CEL conditions — into Kerberos policies you can evaluate in-process, still with **zero dependencies**: the subpath ships its own parser for the YAML subset Cerbos policies are written in and its own CEL parser + translator.

```javascript
import { importCerbosPolicies } from '@alexify/kerberos/cerbos';
import { Kerberos } from '@alexify/kerberos';
import { createSafeExprCodec, deserializePolicy } from '@alexify/kerberos/codec';

// The importer emits SERIALIZED documents ({ $expr } conditions), so the
// standard dynamic-policy codec setup applies (see "Caching / Storing Policies"):
const codec = createSafeExprCodec({ jsep });

const { policies, derivedRoles } = importCerbosPolicies(yamlTexts); // strings, parsed objects, or arrays

const kerberos = new Kerberos(
  policies.map((doc) => deserializePolicy(doc, codec)),
  derivedRoles.map((doc) => deserializePolicy(doc, codec)),
);
```

Because the output is plain JSON with `{ $expr }` descriptors, it is also exactly what the [cache layer](#caching--storing-policies) stores — import a Cerbos repo once and publish the results to Redis/keyv instead of constructing an engine directly.

**The governing invariant: refuse to guess.** Every Cerbos construct is either translated with faithful semantics or rejected with a `KerberosImportError` naming the construct and its location — nothing is dropped or approximated silently, because a skipped rule or a mistranslated condition would change authorization decisions without a trace. The single opt-in exception: `importCerbosPolicies(input, { drop: ['schemas'] })` discards validation-only `schemas` blocks instead of throwing on them.

### What is translated

All four document kinds (`resourcePolicy`, `principalPolicy`, `rolePolicy` — Cerbos role policies have no version, so `default` is assumed — and `derivedRoles`), including scopes, `importDerivedRoles`, nested `all`/`any`/`none` condition combinators, `variables.local` / `constants.local`, and `output.expr` / `output.when`. Policies with `disabled: true` are skipped, matching Cerbos's own loader; `scopePermissions: SCOPE_PERMISSIONS_OVERRIDE_PARENT` (the Cerbos default, and exactly what Kerberos implements) is accepted. `schemas:` blocks translate verbatim (wire their definitions into the [`schemas` engine option](#attribute-schemas-cerbos-schemas) to enforce them; `drop: ['schemas']` discards them instead). Always rejected: `exportVariables`/`exportConstants` and `variables.import`, `REQUIRE_PARENTAL_CONSENT_FOR_ALLOWS`, script conditions, and unknown keys at any level.

### The CEL → `$expr` translation

`celToExpr` (exported standalone) parses real CEL — full expression grammar with precedence, ternary, raw/triple-quoted strings, hex/uint literals, comments — and emits JavaScript for the [safe interpreter](#serialization-mechanism-security--performance). Highlights:

| CEL | JavaScript (`$expr`) |
| --- | ------------------- |
| `request.principal` / `request.resource` (or `P` / `R` / `V` / `C` shorthand) | `P` / `R` / `V` / `C` |
| `==` / `!=` | `===` / `!==` |
| `x in list` | `list.includes(x)` (a *map* receiver errors at evaluation — fail-loud) |
| `has(R.attr.x)` | `typeof R.attr.x !== "undefined"` (an explicit `null` is *present*, as in CEL) |
| `size(x)` / `x.size()` | `x.length` |
| `timestamp(x)` / `now()` | `Date.parse(x)` / `Date.now()` — timestamps are epoch-ms numbers, so `<`, `==`, `-` work numerically |
| `duration("72h3m")` | constant-folded milliseconds |
| `t.getFullYear()` … | `new Date(t).getUTCFullYear()` … (CEL defaults to UTC; `getDayOfMonth()` gets the `- 1`) |
| `x.replace(a, b)` | `x.split(a).join(b)` (CEL replaces every occurrence) |
| `7 / 2` (int literals) | `Math.trunc(7 / 2)` (CEL integer division truncates) |

Rejected by design, each with a named error: comprehension macros (`exists`/`all`/`filter`/`map`/`exists_one` — the interpreter has no lambdas), `matches()` (RE2), Cerbos extension functions (`hasIntersection`, `hierarchy`, `spiffeID`, …), `globals`, `runtime`, `request.auxData`, bytes literals, message construction, and any identifier the translator does not recognize. Documented deviations: `lowerAscii`/`upperAscii` map to full-Unicode case folding, and `/` with non-literal operands keeps JS numeric semantics (Cerbos attributes arrive as JSON numbers — CEL doubles — where the two agree).

### How the importer is verified

The whole [Cerbos conformance corpus](conformance/README.md) — real Cerbos policy YAML whose expected decisions are pinned against a live Cerbos PDP in CI — additionally runs **through the public importer** (`conformance/importer.test.js`): YAML parsed by this parser, CEL translated by this translator, and every decision and query-plan expectation must still hold. The YAML parser is separately verified differentially against the reference `yaml` package over the same corpus.

## Loading Policies from Files

The core package never touches the filesystem; the **Node-only** **`@alexify/kerberos/loader`** subpath is the boot-time bridge for **policy-as-code repositories** — and the bundle format is the GitOps artifact:

```javascript
import { loadPolicyDirectory, writePolicyBundle, loadPolicyBundle } from '@alexify/kerberos/loader';

// Boot: load a directory (Kerberos JSON and Cerbos YAML/JSON can mix; `_schemas/` included).
const { policies, derivedRoles, schemas } = loadPolicyDirectory('./policies', { codec });
const kerberos = new Kerberos(policies, derivedRoles, {
  schemas: { definitions: schemas, compile: (schema) => ajv.compile(schema) },
});

// CI: bake the repo into one hash-stamped artifact…
const bundle = writePolicyBundle('./dist/policies.bundle.json', loadPolicyDirectory('./policies'));
// …whose `version` is the SHA-256 of its canonical content (schemas included). Loading VERIFIES it:
const verified = loadPolicyBundle('./dist/policies.bundle.json', { codec }); // truncated or hand-edited → throws
// The hash travels in the file, so it proves integrity, not origin. Refuse a replaced file with:
// loadPolicyBundle(file, { codec, expectedVersion: process.env.POLICY_VERSION })
```

Directories load in deterministic sorted order, `_`-prefixed and hidden entries are skipped (the Cerbos repo convention), `.yaml` files and JSON documents carrying `apiVersion` route through the [Cerbos importer](#importing-cerbos-policies) automatically, and `_schemas/**.json` come back keyed for the [`schemas.definitions`](#attribute-schemas-cerbos-schemas) option. The top-level functions are synchronous; the **`promises` namespace** (Node's `fs.promises` idiom — same names, same shared core, byte-identical results) is the asynchronous driver, and `promises.loadPolicyDirectory` reads files **concurrently** (bounded by the `concurrency` option, default 64) so cold starts stay fast over large policy repositories without blocking the event loop: `const { promises: loader } = require('@alexify/kerberos/loader')`. Bundles hold serialized documents only, `createPolicyBundle(content, { createdAt: null })` is byte-reproducible, `writePolicyBundle` replaces the file at once, and in browsers every loader function throws a clear error (fetch a bundle over the network instead). Errors are typed `KerberosLoaderError`s naming the offending file.

## ReBAC (Relations)

Kerberos supports **relationship-based access control** (ReBAC) — "Google Drive-style" authorization where access flows through relationships (`viewer of the parent folder`, `member of the team that owns the document`) instead of attributes alone. The design is heavily inspired by [SpiceDB](https://github.com/authzed/spicedb) (the mature open-source implementation of Google's Zanzibar), adapted to the Kerberos philosophy: **in-process, zero-infra**, static data blazing fast, dynamic data through the same read-only `cache` fallback used for policies.

It comes in two layers:

1. **The `relations` engine option** — a delegation contract like `logger`/`cache`/`codec`. ANY object with a `check` method works, including a resolver backed by the join tables your database already has.
2. **The built-in "Zanzibar-lite" resolver** — the `RelationResolver` class from the **`@alexify/kerberos/relations`** subpath (kept out of the main entry so non-ReBAC browser bundles do not grow).

### Relation-backed derived roles

A derived-role definition may declare a `relation` instead of a `condition`. When the engine resolves derived roles for a resource policy (its only async phase), it asks the configured `relations` resolver whether the principal holds that relation/permission on the request's resource — and the role activates like any other derived role:

```javascript
const derivedRoles = {
  name: 'doc_roles',
  definitions: [
    // Classic (condition-backed) definitions still work unchanged:
    { name: 'OWNER', parentRoles: ['USER'], condition: { match: ({ P, R }) => R.attr.ownerId === P.id } },
    // Relation-backed: activates when relations.check grants `view`.
    // `parentRoles` and `condition` become optional synchronous gates.
    { name: 'DOC_VIEWER', relation: 'view' },
  ],
};

const policy = {
  resourcePolicy: {
    version: 'default',
    resource: 'document',
    importDerivedRoles: ['doc_roles'],
    rules: [{ actions: ['view'], effect: 'EFFECT_ALLOW', derivedRoles: ['DOC_VIEWER', 'OWNER'] }],
  },
};
```

The delegation contract (bring your own resolver — e.g. SQL joins over your own tables):

```javascript
const kerberos = new Kerberos([policy], [derivedRoles], {
  relations: {
    // Required. `memo` is a request-scoped Map shared across a whole
    // checkResources batch — use it to share subproblems if you want.
    async check({ principal, resource, relation }, { memo }) {
      return db.hasRelation(principal.id, resource.kind, resource.id, relation);
    },
    // Optional batch fast path — called first when present.
    async list({ principal, resource, relations }, { memo }) {
      return db.grantedRelations(principal.id, resource.kind, resource.id, relations); // Set<string>
    },
  },
});
```

Resolver failures follow the [`onError`](#configuration-options) semantics **at request level** (`isAllowed`, or a failure outside per-resource evaluation). *Inside* a `checkResources` batch, per-resource isolation always wins: a rejected resource fails closed to DENY for its actions without failing the batch — even with `onError: 'throw'` — and with `includeMeta` those error-shaped denials are marked `{ reason: 'evaluation-error', errorName }` so an outage is never mistaken for a policy DENY. Every relation resolution is likewise visible in `meta.resolution` as `{ source: 'relations', name, relation, matched }`.

### The built-in Zanzibar-lite resolver

```javascript
import { RelationResolver } from '@alexify/kerberos/relations';

const relations = new RelationResolver({
  schema: {
    relationSchema: {
      caveats: {
        // ABAC-on-ReBAC: a named condition evaluated against { P, ctx }.
        valid_ip: { match: ({ P, ctx }) => ctx.allowed_ips.includes(P.attr.ip) },
      },
      definitions: {
        user: {},
        group: { relations: { member: ['user', 'group#member'] } }, // nested groups
        folder: {
          relations: { parent: ['folder'], viewer: ['user', 'group#member'] },
          permissions: { view: { anyOf: ['viewer', { via: 'parent', permission: 'view' }] } }, // recursive!
        },
        document: {
          relations: {
            parent: ['folder'],
            owner: ['user'],
            editor: ['user', { type: 'user', caveat: 'valid_ip' }], // caveated subjects
            viewer: ['user', 'user:*', 'group#member'],             // incl. the wildcard
            auditor: ['user'],
          },
          permissions: {
            edit: { anyOf: ['owner', 'editor'] },                                  // union (+)
            view: { anyOf: ['edit', 'viewer', { via: 'parent', permission: 'view' }] }, // arrow (->)
            audit: { allOf: ['viewer', 'auditor'] },                               // intersection (&)
            read_only: { exclude: { base: 'viewer', subtract: ['editor'] } },      // exclusion (-)
            review_all: { via: 'parent', permission: 'view', all: true },          // intersection arrow (.all)
          },
        },
      },
    },
  },
  // Static tuples: canonical SpiceDB strings or objects (with caveat context).
  tuples: [
    'document:readme#owner@user:olga',
    'document:readme#viewer@group:eng#member',
    'group:eng#member@user:sara',
    'document:readme#parent@folder:docs',
    'document:readme#auditor@user:vera',
    { resource: 'document:readme', relation: 'editor', subject: 'user:cara', caveat: { name: 'valid_ip', context: { allowed_ips: ['10.0.0.1'] } } },
  ],
});

// Standalone SpiceDB-flavoured API:
await relations.check({ resource: 'document:readme', permission: 'view', subject: 'user:sara' }); // true
await relations.lookupSubjects({ resource: 'document:readme', permission: 'view' }); // who can view?
await relations.lookupResources({ subject: 'user:sara', permission: 'view', resourceType: 'document' }); // what can sara view? → ['document:readme']

// And it IS a `relations` resolver:
const kerberos = new Kerberos([policy], [derivedRoles], { relations });
```

What it borrows from SpiceDB (see [`src/relations/`](./src/relations)):

- the **userset-rewrite algebra** (`union` / `intersection` / `exclusion` / arrows incl. `.all`, wildcard subjects `user:*`, subject relations `group#member`) with fail-fast schema compilation (unknown references, relation↔permission collisions and invalid arrows throw at construction);
- the **recursive check** with short-circuiting (union stops at the first ALLOW, intersection at the first DENY, exclusion is base-first and order-sensitive);
- **per-request memoization** of subproblems (`(resource#relation@subject)`), shared across a whole `checkResources` batch; concurrent identical document reads coalesce (the in-process analog of SpiceDB's singleflight);
- **depth limiting instead of cycle tracking** (`maxDepth`, default 50) — visited-sets are semantically unsound under exclusions, so cyclic relationship data throws a typed `KerberosRelationsError`;
- **caveats** (ABAC-on-ReBAC): named conditions bound to tuples with write-time context; at check time the written context takes precedence over the check-time `context` argument, and the condition sees `{ P, ctx }`. Caveats are ordinary Kerberos `Conditions` — for JSON/cache-stored schemas author them as `{ match: { $expr: '...' } }` and pass a codec built with `createSafeExprCodec({ jsep, roots: ['P', 'ctx'] })` (same eval-free guarantees as dynamic policies). A throwing or false caveat fails closed. There is deliberately no CEL and no partial evaluation of caveats (`CONDITIONAL` results) — in-process, the full context is available at check time (engine-level query planning is a separate, explicit API: [`planResources`](#query-plans-planresources));
- **reverse lookups**: `lookupSubjects` walks the permission tree forward and expands groups (wildcards come back as `'user:*'`, or `{ subject: 'user:*', exclusions: [...] }` under exclusions; caveated tuples are treated as present — an upper bound); `lookupResources` uses compile-time reachability entrypoints plus candidate verification for intersection/exclusion/caveat paths (the LookupResources2 pattern). Both APIs cap their result at `maxResults` (default 1000). A longer result throws `KerberosRelationsError` (`ALX_ERR_RELATION_TRUNCATED`): a cut list is not the answer, and in a query-plan filter (`expandRelationOperands`) it drops authorized rows, or under a DENY lets forbidden ones through. Raise `maxResults`, or set `onTruncated: 'ignore'` to get the first `maxResults` sorted entries where a sample is enough; alternatively pass an `{ ids, truncated: true }` envelope to `expandRelationOperands`, which then degrades that branch to the sound `opaque` post-filter operator. Truncation is always recorded on the call's telemetry span as `kerberos.result.truncated`.

### Resolver telemetry

The resolver takes the same `telemetry` option as the engine, and may share its value (`createTelemetry()`, see [OpenTelemetry](#opentelemetry)): one span per public call (`Kerberos.relations.check` / `.list` / `.lookupSubjects` / `.lookupResources`, with resource/relation attributes and identity attributes gated by `includeIdentity`), a `kerberos.relations.checks` counter (`kerberos.relations.result: allow|deny`), the shared `kerberos.request.duration` histogram, and tuple-document cache reads counted in `kerberos.cache.requests` with `kerberos.cache.kind: relation`. When the resolver runs inside a Kerberos engine that also has telemetry, resolver spans nest under the `isAllowed`/`checkResources` span automatically (active span context). As everywhere else, telemetry failures are swallowed and can never affect resolution.

```javascript
import * as api from '@opentelemetry/api';
import { createTelemetry } from '@alexify/kerberos/telemetry';

const relations = new RelationResolver({ schema, tuples, telemetry: createTelemetry({ api }) });
```

### Resolver hooks & events

The resolver accepts a `hooks` option with the request-level subset of the engine's lifecycle hooks — `beforeRequest(ctx)`, `afterRequest(ctx, summary)`, `onError(error, ctx)`, where `ctx = { kind: 'check' | 'list' | 'lookupSubjects' | 'lookupResources', callId, args }` — and emits `request:start` / `request:end` / `request:error`, `relation:checked` (one per relation or permission checked: `{ callId, kind, resource, relation, subject, allowed }`) and `cache:hit` / `cache:miss` / `cache:error` for tuple-document reads (`kind: 'relation'`). There is no `onError` option here, so a throwing `beforeRequest` always propagates as `KerberosHookError` (the engine converts it under its own `onError` when the resolver serves a relation-backed decision). Through the `relations` seam `callId` is the engine's `kerberosCallId`, so resolver events line up with engine events; standalone calls get a generated id. See [Hooks & events](#hooks--events) for the full contract.

### Dynamic tuples (cache-backed)

Exactly like dynamic policies, tuples can live in your store, behind `cache: createCacheReader(store)` of `@alexify/kerberos/caching` — Kerberos **only reads**; storage, TTL, invalidation and multi-host sync are the backend's job (keyv → cacheable → qified works here too):

- **Forward documents** (required): key **`rel:<resourceType>:<id>:<relation>`** → JSON array of subject entries:

  ```json
  ["user:emilia", "group:eng#member", { "subject": "user:bob", "caveat": { "name": "valid_ip", "context": { "allowed_ips": ["10.0.0.1"] } } }]
  ```

- **Reverse documents** (opt-in, only needed for `lookupResources` over cache-backed tuples): key **`rel:rev:<subjectKey>`** (e.g. `rel:rev:user:emilia`, `rel:rev:group:eng#member`) → JSON array of `{ "resource": "document:readme", "relation": "viewer" }` entries. Enable with `reverseIndex: true`; without it `lookupResources` throws a typed error when a cache is configured (`check`/`list`/`lookupSubjects` never need reverse documents).

Static tuples always win per `(resource, relation)` key — the cache is only consulted on a static miss, and sources for the same key are never merged. **A corrupt document throws a typed `KerberosCodecError`** (propagating per the engine's `onError` semantics) instead of resolving as empty — an "empty" read would silently *widen* access in exclusion positions (`read_only = viewer − editor`: a real editor whose editor document fails to parse would gain `read_only`). The same rule applies to a caveat whose condition **throws** (→ `KerberosRelationsError`): an evaluation error is never read as an answer; a caveat that cleanly evaluates to `false` simply does not match. Genuine absence (cache miss) still resolves as an empty set, and entries the schema does not admit are skipped with an operator log. Transient failures are retried (`createCacheReader(store, retry)`) and then surface as `KerberosCacheError`; there is no degraded mode.

**Session memo contract** (`opts.memo` on `check`/`list`/`lookupSubjects`/`lookupResources`): pass one `Map` to share work across calls — document reads are shared whenever the same resolver instance is used, and decision entries are automatically scoped by resolver instance plus the *identity* of the `principal`/`context` objects, so reusing a memo across different principals, contexts or resolver instances is safe by construction (reuse the same object references to maximize sharing — that is exactly what the Kerberos engine does across a `checkResources` batch). A read that fails (rejects) is evicted from the memo automatically, so a transient backend failure never poisons a long-lived memo — the next call retries; successfully resolved reads stay memoized for the memo's lifetime, so treat the memo as request/batch-scoped when document freshness matters. Checks running **concurrently** on one memo — the resources of a `checkResources` batch, a `lookupResources` verification wave — also share subproblems that are still being computed: a check that needs one waits for it instead of repeating the walk. Waits are checked for cycles first, so cyclic data still ends at the depth guard instead of deadlocking, and if the computation being waited on fails, the waiting check computes the subproblem itself — sharing never changes an answer.

### Consistency (honest limitations)

This is deliberately **not** full Zanzibar. The hard part of Zanzibar is distributed consistency — ZedTokens/zookies, snapshot reads, the [New Enemy Problem](https://authzed.com/docs/spicedb/concepts/consistency) — and an in-process engine sidesteps it rather than solving it:

- checks always read the **current** in-memory state plus whatever your cache returns *right now*;
- the staleness window for dynamic tuples equals your cache-invalidation window (e.g. qified pub/sub propagation). Until an invalidation propagates, a just-revoked subject may still pass on another host — if that window matters for your threat model, put revocation-sensitive checks behind static tuples, shorten TTLs, or use a centralized authorization service (SpiceDB) instead;
- there are no per-request consistency levels and no revision tokens.

## Query Plans (planResources)

`isAllowed` answers *"may this principal act on **this** resource?"*. `planResources` answers the inverse — *"**which** resources may this principal act on?"* — by **partially evaluating** the policies against everything known at plan time (the full principal, `resource.kind`, any known `attr`) and returning a *filter* over the unknown resource fields. Translate that filter into a `WHERE` clause and the database returns exactly the permitted rows — no fetch-all-then-filter.

The response is shaped like the [Cerbos PlanResources API](https://docs.cerbos.dev/cerbos/latest/api/#resources-query-plan) (`filter.kind` + `condition` operand tree, same operator vocabulary), so Cerbos-ecosystem query-plan adapters ([queryPlanToPrisma](https://github.com/cerbos/query-plan-adapters), etc.) understand the shape. Kerberos adds two operators of its own: [`opaque`](#opaque-conditions-post-filtering) and [`relation`](#relation-operands-rebac).

```javascript
const { Kerberos } = require('@alexify/kerberos');
const { createSafeExprCodec, deserializePolicy } = require('@alexify/kerberos/codec');
const { planner } = require('@alexify/kerberos/planning');

const codec = createSafeExprCodec({ jsep });
const policy = deserializePolicy({
  resourcePolicy: {
    resource: 'expense',
    version: 'default',
    rules: [
      { actions: ['view'], effect: 'EFFECT_ALLOW', roles: ['USER'],
        condition: { match: { $expr: "R.attr.ownerId === P.id || R.attr.status === 'APPROVED'" } } },
    ],
  },
}, codec);

const kerberos = new Kerberos([policy], [], { planner });
const plan = await kerberos.planResources({
  principal: { id: 'u1', roles: ['USER'] },
  resource: { kind: 'expense' },
  action: 'view',
});
// plan.filter:
// {
//   kind: 'KIND_CONDITIONAL',
//   condition: { expression: { operator: 'or', operands: [
//     { expression: { operator: 'eq', operands: [{ variable: 'request.resource.attr.ownerId' }, { value: 'u1' }] } },
//     { expression: { operator: 'eq', operands: [{ variable: 'request.resource.attr.status' }, { value: 'APPROVED' }] } },
//   ] } },
// }
```

Unconditional outcomes short-circuit: `filter.kind` is `KIND_ALWAYS_ALLOWED` / `KIND_ALWAYS_DENIED` with no `condition` (skip the query, or return everything/nothing).

### How a plan is composed

The planner mirrors [Mixed Policy Evaluation](#mixed-policy-evaluation) — the decision walk — symbolically. Which rules can reach which principal role is already known at plan time (it depends only on the principal, `resource.kind` and the action); what stays *unknown* is only whether rule conditions over unknown `R.attr` / `R.id` hold — those become the residual filter:

```mermaid
flowchart TD
    A(["planResources<br/>principal · kind ·<br/>known attr · action"]) --> P["Principal chain, folded<br/>PA: allows · PD: denies"]
    A --> DRI

    subgraph L ["layer: OR over roles"]
        DRI["Derived roles inlined<br/>gate: constant<br/>condition: residual<br/>relation: operand"]
        BKT["per role r, scope i:<br/>allowed_i =<br/>NOT D_i AND<br/>(A_i OR allowed_i+1)"]
        DRI --> BKT
    end

    P --> COMB["plan = OR(<br/>AND(PA, NOT PD),<br/>AND(NOT PA, NOT PD,<br/>layer) )"]
    BKT --> COMB
    COMB --> NORM["Normalization<br/>folding · flattening ·<br/>dedup"]
    NORM -->|TRUE| AA([KIND_ALWAYS_ALLOWED])
    NORM -->|FALSE| AD([KIND_ALWAYS_DENIED])
    NORM -->|residual tree| COND(["KIND_CONDITIONAL<br/>+ condition"])
```

In the bucket formula, `D_i` is the deny rules at scope `i` that reach role `r` plus the deny rows of `r`'s role policies there, `A_i` is the allow rules reaching `r`, and `allowed` past the base scope is `FALSE`. Several actions plan as the AND of their per-action plans.

Every step keeps its runtime semantics: a principal policy that decides overrides everything (deny wins within it, a failed condition falls through to the parent scope); within a role and scope deny beats allow and the first deciding scope seals the role; role policies only contribute deny rows; an allow reached by any role wins; nothing decided means deny — the parity is enforced by a property-style test suite ([`tests/unit/plan-parity.test.js`](./tests/unit/plan-parity.test.js)) that grid-samples unknown attributes and compares the filter against real `isAllowed` results.

### Operators

`condition` is a tree of `{ expression: { operator, operands } }` / `{ variable }` / `{ value }` operands. Variables are Cerbos-named: `request.resource.id` and `request.resource.attr.<path>`.

| Operators | Meaning |
| --------- | ------- |
| `and`, `or`, `not` | Boolean composition. |
| `eq`, `ne`, `lt`, `le`, `gt`, `ge` | Comparisons (`===`, `!==`, `<`, `<=`, `>`, `>=`). |
| `in` | List membership (`list.includes(x)`). |
| `add`, `sub`, `mult`, `div`, `mod` | Arithmetic (`+`, `-`, `*`, `/`, `%`). |
| `index`, `list` | Computed member access, list literals. |
| `opaque` **(Kerberos)** | Statically unplannable condition — [post-filter](#opaque-conditions-post-filtering). |
| `relation` **(Kerberos)** | ReBAC dependency — [expand or post-check](#relation-operands-rebac). |

### Writing plannable policies

The planner works on the codec's `{ $expr }` ASTs, so **plannable conditions are the ones the [safe expression codec](#serialization-mechanism-security--performance) compiled** — cache-loaded policies, or static policies passed through `deserializePolicy(json, codec)` first. Rules of thumb:

- **Author conditions as `{ $expr: '…' }`**, not JS functions — a plain function is a black box and plans as `opaque`.
- **Prefer `===` over `==`** — both map to `eq`, but SQL `=` has no JS coercion semantics.
- **Keep boolean attributes boolean.** A bare `R.attr.isPublic` plans as `eq(attr, true)`. In a check, a truthy value of another type (`1`, `"yes"`) throws `KerberosExprError` (`ALX_ERR_EXPR_TYPE`), so the two never disagree about an ALLOW — but the row still passes a translated filter whose DENY reads the attribute. Validate the attribute (`schemas`), or compare explicitly (`R.attr.isPublic === true`).
- **`.includes` means list membership** — use it on array attrs (a residual receiver is assumed to be a list; a constant *string* receiver would mean substring semantics and plans as `opaque`).
- Not plannable (always sound, degrade to `opaque`): `??`, `**`, bitwise ops, `typeof`, ternaries whose test reads unknown attrs, method calls other than `.includes`, `Math`/`Date` over unknown values, object/`new` expressions over unknown values.
- **Filters are guaranteed JSON-safe.** A folded constant that JSON transport would corrupt (`undefined` vanishes, `NaN`/`Infinity` become `null`, `Date` objects become strings, `BigInt` throws) is never emitted into an operand — the condition degrades to `opaque` instead. Comparing against possibly-missing principal attrs (`R.attr.owner === P.attr.dept` with no `dept`) therefore plans as `opaque`, not as a broken operand.
- An attr **missing** from `resource.attr` means *unknown*, not `undefined` — it becomes a filter variable, never a folded value.
- `Date.now()` (and friends) evaluate **at plan time** — same trade-off as Cerbos. A cached/reused plan carries a *frozen* time boundary; re-plan when time matters.

`variables` are partially evaluated and inlined at their `V.*` use sites; `C.*` constants and everything derivable from `P` fold into literal values. Plain JS-function *variables* still fold when they only touch known fields (they are executed against a guard that marks any unknown-field access as `opaque`).

### Opaque conditions (post-filtering)

`{ operator: 'opaque', operands: [{ value: { src, reason } }] }` marks a spot the planner could not translate (`reason: 'js-function' | 'unsupported-expression'`, `src` identifies the condition). A translator must treat it as *unknown*: fetch the candidate rows matching the rest of the filter, then post-filter each row with a real `isAllowed` call. Everything AND-ed around an opaque node still narrows the fetch.

### Relation operands (ReBAC)

[Relation-backed derived roles](#relation-backed-derived-roles) plan as `{ operator: 'relation', operands: [{ value: { name, relation } }] }` — the ABAC part of the filter is complete, the ReBAC part depends on relationship data. Materialize it with `expandRelationOperands`:

```javascript
const { expandRelationOperands } = require('@alexify/kerberos/planning');
const { RelationResolver } = require('@alexify/kerberos/relations');

const resolver = new RelationResolver({ schema, tuples });
const resourceType = 'document';
const expanded = await expandRelationOperands(plan, async ({ relation }) => {
  const subject = `user:${principal.id}`;
  const found = await resolver.lookupResources({ subject, permission: relation, resourceType });
  const ids = [];
  for (const reference of found) ids.push(reference.slice(resourceType.length + 1)); // 'document:doc1' → 'doc1'
  return ids;
});
// every relation operand becomes: in(request.resource.id, ['doc1', 'doc7', …])
// (an empty id list folds the branch to FALSE — possibly the whole plan to KIND_ALWAYS_DENIED)
```

**The lookup must return bare ids**, as `request.resource.id` holds them (`doc1`). `lookupResources` returns references (`document:doc1`), so cut the type off. Left on, no row matches the list: an ALLOW loses its rows, and a DENY lets every forbidden row through.

The lookup is any `({ name, relation }) => ids` function — resolver-agnostic, like the engine's `relations` seam. It must return a list (an empty one when there are no ids): anything else throws `KerberosRelationsError`, because under a DENY "no ids" means "every row". Without expansion, treat `relation` like `opaque`: post-check the rows. Mind the cardinality: a principal with access to a very large set of resources materializes a very large `in`-list — for those cases a post-check (or a resolver-side limit) can beat expansion.

### Using the official Cerbos ORM adapters

Cerbos's own [query-plan adapters](https://github.com/cerbos/query-plan-adapters) — [`@cerbos/orm-prisma`](https://www.npmjs.com/package/@cerbos/orm-prisma) and [`@cerbos/orm-drizzle`](https://www.npmjs.com/package/@cerbos/orm-drizzle) — accept Kerberos plans through one exported hop: `toCerbosQueryPlan` converts the HTTP-API operand encoding Kerberos emits (`{ variable }` / `{ expression }`) into the flattened `@cerbos/core` SDK encoding the adapters consume (`{ name }` / `{ operator, operands }`; the plan kinds are byte-identical):

```javascript
import { toCerbosQueryPlan, expandRelationOperands } from '@alexify/kerberos/planning';
import { queryPlanToPrisma } from '@cerbos/orm-prisma';

const plan = await kerberos.planResources({ principal, resource: { kind: 'document' }, action: 'view' });
const result = queryPlanToPrisma({
  queryPlan: toCerbosQueryPlan(plan),
  mapper: {
    'request.resource.attr.ownerId': { field: 'ownerId' },
    'request.resource.id': { field: 'id' },
  },
});
// result.kind: ALWAYS_ALLOWED | ALWAYS_DENIED | CONDITIONAL (+ result.filters for Prisma's `where`)
```

The two Kerberos-only operators follow the refuse-to-guess rule at this boundary:

- **`relation`** (ReBAC dependency) — materialize it first: `toCerbosQueryPlan(await expandRelationOperands(plan, lookup))`; the expanded plan renders as a plain `id IN (...)` filter. Handing an *unexpanded* plan to the converter throws, naming `expandRelationOperands`.
- **`opaque`** (statically unplannable condition) — the converter throws with a post-filtering directive; translate the rest of the query and filter the rows through `checkResources` afterwards.

This path is CI-verified against the real adapter packages (`tests/unit/orm-adapters.test.js`): conditional/membership plans render the expected Prisma `where` objects and Drizzle SQL, and both special operators take exactly the routes above.

One caveat that is not ours: the adapter packages are CommonJS but depend on the ESM-only `@cerbos/core`, so **loading them** needs Node's `require(esm)` support — Node **20.19+ / 22.12+**. On Node 18 they cannot be required at all, and the verification suite skips accordingly. `toCerbosQueryPlan` itself, like the rest of Kerberos, runs on Node 18; only the third-party adapters are gated.

### Translating a plan

Translators are deliberately **not** part of the package (same delegation philosophy as caching/validation). A hand-rolled SQL mapping is a ~40-line recursive walk:

```javascript
const OPS = { and: 'AND', or: 'OR', eq: '=', ne: '<>', lt: '<', le: '<=', gt: '>', ge: '>=' };

function toSql(operand, params) {
  if ('value' in operand) return params.push(operand.value), `$${params.length}`;
  if ('variable' in operand) {
    if (operand.variable === 'request.resource.id') return 'id';
    return operand.variable.replace('request.resource.attr.', ''); // map to your column names
  }
  const { operator, operands } = operand.expression;
  if (operator === 'not') return `NOT (${toSql(operands[0], params)})`;
  if (operator === 'in') return `${toSql(operands[0], params)} = ANY(${toSql(operands[1], params)})`;
  if (OPS[operator]) return `(${operands.map((op) => toSql(op, params)).join(` ${OPS[operator]} `)})`;
  throw new Error(`post-filter required: ${operator}`); // opaque / relation / index / list…
}

const params = [];
const where =
  plan.filter.kind === 'KIND_ALWAYS_ALLOWED' ? 'TRUE'
  : plan.filter.kind === 'KIND_ALWAYS_DENIED' ? 'FALSE'
  : toSql(plan.filter.condition, params);
```

Since the shape matches Cerbos, the [Cerbos ORM adapters](https://docs.cerbos.dev/cerbos/latest/recipes/orm/) (Prisma, Drizzle, Mongoose, SQLAlchemy…) accept the `filter` for the shared operator vocabulary — route `opaque`/`relation` operands to a post-filter (or pre-expand `relation` as shown above).

Two operational notes:

- **Plans disclose folded principal data.** Partial evaluation inlines values derived from `P`/`C`/`V` into the filter and `filterDebug` — treat plans as output for trusted sinks (your translator/backend), not for untrusted clients. See [SECURITY.md](./SECURITY.md).
- **Plans are observable.** Each call records the outcome: a structured `PlanResources.result` audit entry (filter kind, opaque/relation counts), span attributes (`kerberos.plan.kind`, `kerberos.plan.opaque_count`, …) and the [`kerberos.plans` counter](#opentelemetry) — an `ALWAYS_ALLOWED` filter (a fail-open query) never goes unnoticed.

## Testing

```javascript
import { describe, it } from 'node:test';
import { strict as assert } from 'node:assert';
import { Kerberos } from '@alexify/kerberos';
import { KerberosTests } from '@alexify/kerberos/tests';

describe('KerberosTests', () => {
  describe('Expense Policy (raw mode)', () => {
    const expenseTestPolicy = {
      name: 'Expenses test suite',
      principals: {
        sally: {
          id: 'sally',
          roles: ['USER'],
          attr: {
            department: 'SALES',
            region: 'EMEA',
          },
        },
        // ...
      },
      resources: {
        expense1: {
          id: 'expense1',
          kind: 'expense',
          attr: {
            ownerId: 'sally',
            createdAt: '2022-07-21T14:47:51.063Z',
            vendor: 'Flux Water Gear',
            region: 'EMEA',
            amount: 500,
            status: 'OPEN',
          },
        },
        // ...
      },
      tests: [
        {
          name: 'Sales Roles',
          input: {
            principals: ['sally', 'sydney'],
            resources: ['expense1', 'expense2'],
            actions: ['view', 'view:approver', 'update', 'delete', 'approve'],
          },
          expected: [
            {
              principal: 'sally',
              resource: 'expense1',
              actions: {
                view: 'EFFECT_ALLOW',
                'view:approver': 'EFFECT_DENY',
                delete: 'EFFECT_DENY',
                update: 'EFFECT_ALLOW',
                approve: 'EFFECT_DENY',
              },
            },
            // ...
          ],
        },
      ],
    };

    const kerberos = new Kerberos(policies, derivedRoles, { logger: createLogger() });
    const tests = new KerberosTests(kerberos, [expenseTestPolicy]);

    tests.run({}, { describe, it, assert });
    // or -> tests.run({ effectAsBoolean: true }, { describe, it, assert });
  });
});
```

### Policy testing from the command line

The package ships a `kerberos` CLI, so a **pure policy repository** — no engineering glue, no hand-written test harness — can test itself in CI:

```bash
npx kerberos test ./policies ./tests
```

- Policies load exactly like [`loadPolicyDirectory`](#loading-policies-from-files): Kerberos JSON and Cerbos YAML/JSON mix freely, `{ $expr }` conditions resolve `jsep` (+ the documented plugins) from **your** project.
- Test suites are **Cerbos's own [`TestSuite`](https://api.cerbos.dev/latest/cerbos/policy/v1/TestSuite.schema.json) format** (`*_test.yaml` / `*_test.json`): named principal/resource fixtures plus expected effects per action — reviewable, engine-agnostic artifacts.
- `--schemas reject|warn` wires `_schemas/` into [attribute-schema enforcement](#attribute-schemas-cerbos-schemas); `--json` prints a machine-readable report; the exit code is `1` on any failing case (`2` for usage/config errors).
- The runner refuses to guess: an expectation feature it does not check (e.g. `outputs`) fails the run instead of silently passing.

```bash
npx kerberos bundle ./policies --out dist/policies.bundle.json --reproducible
```

bakes the repo into a [hash-stamped bundle](#loading-policies-from-files) for GitOps pipelines.

### Testing with Outputs

You can also test policies with outputs functionality:

```javascript
import { describe, it } from 'node:test';
import { strict as assert } from 'node:assert';
import { Kerberos, Effect } from '@alexify/kerberos';

describe('Outputs functionality', () => {
  const outputsPolicy = {
    resourcePolicy: {
      version: "default",
      resource: "system_access",
      rules: [
        {
          name: "admin-access",
          actions: ['*'],
          effect: Effect.Allow,
          roles: ['admin'],
          output: {
            when: {
              ruleActivated: ({ P }) => ({
                message: "Admin access granted",
                admin: P.id
              })
            }
          }
        }
      ]
    }
  };

  it('should return outputs when rules are activated', async () => {
    const kerberos = new Kerberos([outputsPolicy]);
    
    const results = await kerberos.checkResources({ 
      principal: { id: "alice", roles: ["admin"] }, 
      resources: [{ resource: { id: "system1", kind: "system_access" }, actions: ['login'] }]
    });

    // Check that we get outputs
    assert.ok(results.results[0].outputs);
    assert.strictEqual(results.results[0].outputs.length, 1);
    
    const output = results.results[0].outputs[0];
    assert.strictEqual(output.src, 'resource.system_access.vdefault#admin-access');
    assert.strictEqual(output.val.message, 'Admin access granted');
    assert.strictEqual(output.val.admin, 'alice');
  });
});
```

## Schema Validation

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
- **Malformed arguments always throw**, whatever [`onError`](#options) says: they are a programming error, not a decision.

What the engine cannot know is **your data**: which attributes a principal and a resource carry. That is what [attribute schemas](#attribute-schemas-cerbos-schemas) are for. To check a policy *before* it is stored, or the body of an endpoint, there are [ready-made schemas](#schemas-for-documents-and-endpoints).

### Attribute schemas (Cerbos `schemas`)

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
- **The cost follows the size of the attributes.** 70 KB take about 0.1 ms and 750 KB about 1 ms, less than `JSON.parse` of the same data. Pass the attributes your policies read rather than whole documents, and limit the size of a body in the HTTP server. `checkResources` validates the principal once per call and every resource once. With a [per-resource hook](#hooks) the principal is validated for every resource, because the hook can change it.

> [!NOTE]
> Libraries differ in what they do with an attribute the schema does not name. Zod ignores it, metaschema refuses it unless the schema says `{ Struct: { unknown: 'ignore' } }`. Under `reject` that difference is a denied request.

The [Cerbos importer](#importing-cerbos-policies) translates `schemas:` blocks verbatim, so an imported policy repo enforces the same rules once you wire its schema files into `definitions`.

### Schemas for documents and endpoints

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

Each is also a Standard Schema, so any framework that takes one can validate with it. They give the verdict the engine gives; what spans several documents stays with the engine: imports that resolve, duplicate policies, the syntax of an expression ([`serializePolicy`](#serialization-mechanism-security--performance) checks that one).

## OpenTelemetry

Kerberos.js ships native OpenTelemetry support (traces + metrics) following the same delegating philosophy as `logger` and `cache`: **the package never depends on `@opentelemetry/api`** (not even as a peer dependency). You give `createTelemetry` either the api module or pre-created instances:

```javascript
import * as api from '@opentelemetry/api';
import { Kerberos } from '@alexify/kerberos';
import { createTelemetry } from '@alexify/kerberos/telemetry';

// Preferred: pass the api module — Kerberos derives its own tracer/meter with
// the correct instrumentation scope ('@alexify/kerberos').
const kerberos = new Kerberos(policies, derivedRoles, { telemetry: createTelemetry({ api }) });

// Escape hatch: pre-created instances (either may be omitted).
const kerberos2 = new Kerberos(policies, derivedRoles, {
  telemetry: createTelemetry({ tracer: myTracer, meter: myMeter }),
});
```

Works out of the box with any registered SDK (e.g. `NodeSDK` from `@opentelemetry/sdk-node`); with no SDK registered, everything no-ops.

**Spans** — one per public call: `Kerberos.isAllowed` (decision attributes on the span), `Kerberos.checkResources` (one `kerberos.decision` event per resource × action) and `Kerberos.planResources` (plan attributes: `kerberos.plan.kind`, `kerberos.plan.actions_count`, `kerberos.plan.opaque_count`, `kerberos.plan.relation_count`); the built-in ReBAC resolver adds `Kerberos.relations.check` / `.list` / `.lookupSubjects` / `.lookupResources` when given its own `telemetry` option (see [Resolver telemetry](#resolver-telemetry)). When relation-backed derived roles resolve through the `relations` seam, the request span additionally carries `kerberos.relations.count` and `kerberos.relations.duration_ms` — so relation latency is attributable even with a **custom** resolver that has no instrumentation of its own. The span is started **active**, so spans created inside — e.g. an auto-instrumented Redis cache behind the `cache` option, or resolver spans under an engine span — nest correctly. Attributes include `kerberos.call_id`, `kerberos.req_id`, `kerberos.resource.kind`, `kerberos.action`, `kerberos.allowed` / `kerberos.effect`, `kerberos.matched_policy` / `kerberos.matched_rule` / `kerberos.matched_scope`, and identity attributes `kerberos.principal.id` / `kerberos.resource.id`. On errors the span gets `ERROR` status, `error.type` with the `ALX_ERR_*` code, plus an exception event — error-handling behavior itself is controlled solely by the [`onError`](#configuration-options) option, never by telemetry or logging.

**Metrics** — eight instruments:

| Instrument | Type | Unit | Attributes |
| ---------- | ---- | ---- | ---------- |
| `kerberos.decisions` | Counter | `{decision}` | `kerberos.effect`, `kerberos.resource.kind` |
| `kerberos.plans` | Counter | `{plan}` | `kerberos.plan.kind`, `kerberos.resource.kind` |
| `kerberos.request.duration` | Histogram | `ms` | `kerberos.req_kind`, `error`, `error.type` (failed requests only: the `ALX_ERR_*` code) |
| `kerberos.cache.requests` | Counter | `{request}` | `kerberos.cache.result` (`hit`/`miss`/`error`), `kerberos.cache.kind` (only for ReBAC tuple reads: `relation`), `error.type` (failed reads only: tells a corrupt document from a backend that is down) |
| `kerberos.cache.breaker.changes` | Counter | `{change}` | `kerberos.cache.breaker.state` (`open`/`half-open`/`closed`), `kerberos.cache.kind` |
| `kerberos.relations.checks` | Counter | `{check}` | `kerberos.relations.result` (`allow`/`deny`) |
| `kerberos.observability.failures` | Counter | `{failure}` | `kerberos.observability.sink` (`logger`/`telemetry`/`hooks`/`events`) — swallowed sink failures. Authorization is never affected by a broken logger/exporter, but a non-zero rate here means audit or telemetry output is being **lost**; the engine also `console.warn`s once per instance and sink on the first swallowed logger/hook/listener failure (`logger: false` silences that). |
| `kerberos.hooks.duration` | Histogram | `ms` | `kerberos.hook` — the wall time of each awaited hook, its share of `kerberos.request.duration`. |

> Metric attributes deliberately exclude actions and principals to keep cardinality bounded. The kind of a request comes from the caller, so a kind no policy names is counted as `_other`. With a `cache` any kind may have a policy, so the kind is recorded as it came: validate it if callers can invent kinds.

Notes:

- **Identity attributes are on by default** (parity with audit logs). Pass `createTelemetry({ api, includeIdentity: false })` to strip `kerberos.principal.id` / `kerberos.resource.id` from spans and events when traces are exported to backends where identity data is unwanted.
- Telemetry failures (a broken tracer, exporter bugs) are swallowed internally — they can never affect authorization results.
- `@opentelemetry/api` is browser-compatible, so telemetry works in browser builds too.

## Hooks & events

Two complementary ways to plug into the engine's lifecycle:

- **Hooks** are configured up front (the `hooks` option), run **inside** the request flow and are **awaited** — use them to run your own logic around a decision (tenant guards, rate limits, a blocking audit sink that must complete before the response), to **veto** a request by throwing, or to **enrich** it by returning replacement arguments from `beforeRequest`.
- **Events** are subscribed from outside (`kerberos.on(name, listener)`), fire **synchronously** after the fact and can never affect a decision — use them to feed metrics, alerting or dashboards without parsing audit logs.

Both live on `Kerberos` and on the built-in [`RelationResolver`](#resolver-hooks--events).

### Hooks

```javascript
const kerberos = new Kerberos(policies, derivedRoles, {
  onError: 'deny',
  hooksTimeoutMs: 500, // optional (default 5000): a hanging hook fails instead of hanging authorization
  hooks: {
    // Once per request, after the arguments validated. Throw to veto, return
    // a replacement to enrich.
    async beforeRequest(ctx) {
      if (ctx.args.principal.attr?.suspended) throw new Error('suspended principal');
      const groups = await directory.groupsOf(ctx.args.principal.id);
      return { ...ctx.args, principal: { ...ctx.args.principal, roles: [...ctx.args.principal.roles, ...groups] } };
    },
    // Once per request — on success, on failure and on the fail-closed path.
    async afterRequest(ctx, summary) {
      await audit.write({ callId: ctx.callId, kind: ctx.reqKind, ...summary });
    },
    // Around each resource evaluation (isAllowed, checkResources).
    beforeResource(ctx, info) {
      metrics.increment('authz.resource', { kind: info.resource.kind });
    },
    afterResource(ctx, info, result) {
      if (result.actions.delete === 'EFFECT_ALLOW') alerts.notify(ctx, info);
    },
    // When a request fails — receives the error before afterRequest.
    onError(error, ctx) {
      sentry.captureException(error, { extra: { callId: ctx.callId } });
    },
  },
});
```

| Hook | Signature | When it runs |
| ---- | --------- | ------------ |
| `beforeRequest` | `(ctx) => void \| args` | Once per `isAllowed` / `checkResources` / `planResources` call, **after** argument validation and before any evaluation. A returned object [replaces the arguments](#enriching-a-request). |
| `beforeResource` | `(ctx, info)` | Before each resource evaluation — once for `isAllowed`, once per entry of a `checkResources` batch (never for `planResources`). |
| `afterResource` | `(ctx, info, result)` | After each resource evaluation — successful, or **failed** (then `result.reason` is set and a throw is swallowed). |
| `afterRequest` | `(ctx, summary)` | Once per request — on success, on failure, **and** on the `onError: 'deny'` fail-closed path. |
| `onError` | `(error, ctx)` | When the request fails, before `afterRequest`. |

Hooks may be sync or async; they are awaited. A hook changes the outcome in exactly two ways: by **throwing** (a veto) or — `beforeRequest` only — by **returning a replacement** for the arguments. Every other return value is ignored (an expression-bodied arrow such as `() => metrics.increment()` is safe).

#### What a hook receives

- `ctx` — one **frozen** object shared by every hook of the request: `{ reqKind: 'IsAllowed' | 'CheckResources' | 'PlanResources', callId, reqId?, args, enriched }`. `callId` is the request's `kerberosCallId` (the same one audit logs, telemetry spans and events carry); `args` are the **validated** arguments of the method — the caller's own objects, which the engine evaluates. After an enrichment `args` reads the replacement and `enriched` is `true`. Assigning `ctx.args` throws in strict mode: mutating the arguments in place is **not** the contract — it leaks into the caller's objects and leaves no trace in the audit log. Enrich by returning a replacement instead.
- `info` — `{ index, total, resource, actions }` (frozen): the resource's position in the request (`0` of `1` for `isAllowed`), the resource object and the requested actions.
- `result` — `{ actions: { [action]: 'EFFECT_ALLOW' | 'EFFECT_DENY' }, outputs, validationErrors?, meta?, reason?, errorName?, errorCode? }` (frozen), always with canonical `EFFECT_*` strings (never the `effectAsBoolean` view). For a resource whose evaluation failed, every action is `EFFECT_DENY`, `reason` is `'evaluation-error'` and `errorName` names the error — the same marker the `decision` event and the audit entry carry.
- `summary` — `{ success, durationMs, error?, failClosed?, enriched? }`. `success` is `false` whenever the request failed, **including** when `onError: 'deny'` converted the failure into a fail-closed result — `failClosed: true` tells the two apart; `enriched: true` says `beforeRequest` replaced the arguments.

#### Enriching a request

`beforeRequest` may return a replacement arguments object (sync or async). The engine re-validates it with the method's own validator (plus the method's invariants — `planResources`' action rules, and a `checkResources` replacement must keep the batch's resource count, since results are positional), then evaluates the replacement instead of the original. Everything downstream sees the enriched request: the decision, the per-resource hooks, the audit entry (`enriched: true`, `principalRoles` are the enriched roles), the span (`kerberos.request.enriched`), the `decision` / `plan` / `request:end` events (`enriched: true`) and `afterRequest`'s summary.

```javascript
hooks: {
  async beforeRequest(ctx) {
    const groups = await directory.groupsOf(ctx.args.principal.id);
    return { ...ctx.args, principal: { ...ctx.args.principal, roles: [...ctx.args.principal.roles, ...groups] } };
  },
}
```

A replacement that fails validation (or breaks the batch shape) is the **hook's** failure: it surfaces as `KerberosHookError` (`hook: 'beforeRequest'`, `cause` is the `KerberosValidationError`) and follows `onError` like a veto. The caller's original objects are never modified.

#### Execution order

```
request:start (event)
  validate arguments                      ← KerberosValidationError: no hook fires
  beforeRequest(ctx)                      ← throw = veto · return object = enrich
    beforeResource(ctx, info[0]) → evaluate → afterResource(ctx, info[0], result)
    beforeResource(ctx, info[1]) → evaluate → afterResource(ctx, info[1], result)
  decision (event, one per resource)
  afterRequest(ctx, { success: true })
request:end (event)
```

A `checkResources` batch evaluates its resources concurrently (bounded by `maxConcurrency`), so the per-resource hooks of different resources interleave; each resource's `beforeResource`/`afterResource` pair is ordered, and `info.index` is the resource's position, not the invocation order. Per-resource hooks run **inside** the resource's `maxConcurrency` slot, so a slow `afterResource` is back-pressure on the batch.

The failure path:

```
  beforeRequest(ctx)
    beforeResource(ctx, info) → evaluate ✖ → afterResource(ctx, info, { reason: 'evaluation-error', … })  ← swallowed
  request:error (event)
  onError(error, ctx)                                ← always swallowed
  afterRequest(ctx, { success: false, error })       ← always swallowed
request:end (event, success: false)
→ onError: 'throw' rethrows; onError: 'deny' returns the fail-closed result (summary.failClosed = true)
```

Inside a `checkResources` batch a failing resource does not fail the request: its `afterResource` sees the fail-closed result, the batch resolves, and `afterRequest` sees `success: true`.

#### Error contract

| Hook that throws | What happens |
| ---------------- | ------------ |
| `beforeRequest`, `afterRequest` **after a successful request** | Wrapped in `KerberosHookError` (`hook` names it, `cause` is your error) and handled like any evaluation error: [`onError: 'throw'`](#options) propagates it, `'deny'` returns the fail-closed result. |
| `beforeRequest` returning an invalid replacement | Same as a throw: `KerberosHookError` with the `KerberosValidationError` as `cause`. |
| `beforeResource`, `afterResource` inside a `checkResources` batch | Isolated to **that resource**, exactly like an evaluation error: all its actions come back `EFFECT_DENY` with `reason: 'evaluation-error', errorName: 'KerberosHookError'` under `includeMeta`; the other resources are unaffected and the batch resolves (so `afterRequest` sees `success: true`). |
| `beforeResource`, `afterResource` in `isAllowed` | The single resource *is* the request — follows `onError`. |
| `afterResource` **after a failed resource**, `afterRequest` **after a failed request**, `onError` | Swallowed: the original error is what surfaces. The failure is counted on `kerberos.observability.failures{kerberos.observability.sink: 'hooks'}` and `console.warn`ed once per instance. |
| Any hook exceeding `hooksTimeoutMs` | `KerberosHookError` with `timedOut: true`, then the row above that applies to that hook. |

Hooks never run for malformed arguments (`KerberosValidationError`), and the pairing invariant always holds: once `beforeRequest` ran, `onError` (on failure) and `afterRequest` run exactly once — even when the success-path `afterRequest` was itself the failure, it is not re-invoked. Unknown hook names and non-function values are rejected at construction with a `TypeError`. The message of a `KerberosHookError` embeds your hook's error message (and reaches the `request:error` event as a string) — keep secrets out of it.

#### Timeouts

Hooks run inside the request, so a hook that never settles would hang every authorization call behind it. `hooksTimeoutMs` (default `5000`; `0` waits without a limit) bounds every hook invocation: on expiry the hook fails as `KerberosHookError { hook, timedOut: true }` and then follows the error contract of that hook — a timed-out `beforeRequest` vetoes (following `onError`), a timed-out `afterResource` in a batch fails that resource, a timed-out `onError` is swallowed. Every hook receives `{ signal }` as its **last** argument, an `AbortSignal` of that one call: pass it on (`fetch(url, { signal })`), or the abandoned hook keeps running in the background. Synchronous hooks are never raced.

#### Performance notes

- Request-level hooks add one awaited call per request; the fully-synchronous evaluation driver (no cache, no relations) stays in use.
- `beforeResource` / `afterResource` wrap each evaluation in an async frame, so they are the only hooks with a per-resource cost.
- With no hooks configured the runner is a no-op object and every call site short-circuits on one boolean.
- With telemetry enabled every hook invocation is recorded on the `kerberos.hooks.duration` histogram (by `kerberos.hook`), so a slow hook is attributable instead of looking like an engine regression.

### Events

```javascript
kerberos
  .on('decision', ({ callId, principal, resource, actions }) => {
    for (const [action, effect] of Object.entries(actions)) {
      metrics.increment('authz.decisions', { kind: resource.kind, action, effect });
    }
  })
  .on('request:end', ({ reqKind, durationMs, success }) => {
    metrics.timing('authz.request', durationMs, { reqKind, success });
  })
  .on('cache:error', ({ key, errorCode }) => alerts.notify(`policy cache read failed: ${key} (${errorCode})`));
```

`on` / `once` / `off` / `removeAllListeners` are chainable; `listenerCount(name)` reports subscriptions. Unknown event names are a type error in TypeScript **and** a `KerberosConfigError` at runtime (a typo cannot register a listener that never fires). There is deliberately **no public `emit`** (events are the engine's outbound signal — a consumer must not be able to forge `decision` entries into an audit pipeline) and no bare `'error'` event.

| Event | Payload | When |
| ----- | ------- | ---- |
| `request:start` | `{ callId, reqKind, reqId? }` | Before argument validation, once per public call. |
| `request:end` | `{ callId, reqKind, reqId?, durationMs, success, error?, errorName?, errorCode?, enriched? }` | Always, last. `success: false` on failure — also on the `onError: 'deny'` path. |
| `request:error` | `{ callId, reqKind, reqId?, error, errorName, errorCode }` | When the request failed (validation errors included). |
| `decision` | `{ callId, reqKind, reqId?, index, principal, resource, actions, reason?, errorName?, errorCode?, enriched? }` | One per evaluated resource of `isAllowed` / `checkResources`; fail-closed decisions carry `reason: 'evaluation-error'`. |
| `plan` | `{ callId, reqKind, reqId?, principal, resource, actions, filterKind, opaqueCount, relationCount, enriched? }` | After `planResources` built its filter. |
| `relations:resolved` | `{ callId, principal, resource, relations, granted, mode: 'list' \| 'check', durationMs }` | After the `relations` resolver answered for one resource. |
| `cache:hit` / `cache:miss` / `cache:error` | `{ key, error?, errorName?, errorCode? }` | Per policy-cache read. No `callId`: the lookup path has no request context (parity with the `Cache.*` log entries). |
| `cache:breaker` | `{ state: 'open' \| 'half-open' \| 'closed' }` | The circuit of `retry.breaker` changed its state. |

Rules every payload follows:

- **Correlation** — every request-scoped payload carries the request's `callId` (the `kerberosCallId` of the response, the audit entries and the telemetry span), so a `decision` can be joined to its `request:end` and to the resolver's events (see below). `enriched: true` marks requests whose arguments a `beforeRequest` hook replaced.
- **Identity only** — `principal` is `{ id, roles }` and `resource` is `{ kind, id, scope?, policyVersion? }`; attribute bags are never included (they may hold secrets). Hooks get the full context; events get correlation data. Unlike telemetry's `includeIdentity`, events are **not** gated: listeners run in-process, so the consumer owns the PII policy — project the payload before shipping it anywhere.
- **No `Error` objects** — failures are a message string (`error`) plus `errorName` and `errorCode`, safe to ship to metrics or alerting as-is. Match alerts on `errorCode`: the message text may change.
- **Fresh objects** — each payload is built for that emission (only when someone listens); mutating it affects nothing.
- **Contained listeners** — emission is synchronous and fire-and-forget. A listener that throws, or returns a rejecting promise, never affects the decision: the failure is counted on `kerberos.observability.failures{kerberos.observability.sink: 'events'}` and `console.warn`ed once per instance (asynchronously for a rejecting listener — after the response returned).
- **Cheap and synchronous listeners** — synchronous listeners cost no promise (the emitter only allocates when a listener returns a thenable). An async listener is awaited by nobody: under load its pending work accumulates with no back-pressure, so do the I/O through your own bounded queue, not in the listener.

#### Listener leaks

Subscribing is a startup concern. `on()` inside request handling is the classic leak: the listener list grows without bound and every emission runs all of it. The first subscription past `maxListeners` (default 10, per event name) logs one `console.warn` — never a limit, only a signal; raise `maxListeners` if you really need more, or set it to `0` to disable the warning.

The emitter is a small built-in class, the same on Node.js and in the browser — `Kerberos` is **not** a `node:events` `EventEmitter` (`instanceof EventEmitter`, `events.once(kerberos, …)` or `addListener` do not apply; wrap `on`/`off` if you need them).

#### Diagnostics channels

On Node.js every event is also published on a [`node:diagnostics_channel`](https://nodejs.org/api/diagnostics_channel.html), so instrumentation can subscribe once per process without a reference to the `Kerberos` instance. The message is `{ event, source, ...payload }`, where `source` is `'engine'` or `'relations'` (the built-in resolver):

| Channel | Events |
| ------- | ------ |
| `alexify:kerberos:request` | `request:start`, `request:end`, `request:error` |
| `alexify:kerberos:decision` | `decision` |
| `alexify:kerberos:plan` | `plan` |
| `alexify:kerberos:relations` | `relations:resolved`, `relation:checked` |
| `alexify:kerberos:cache` | `cache:hit`, `cache:miss`, `cache:error`, `cache:breaker` |

```javascript
const diagnostics = require('node:diagnostics_channel');

diagnostics.subscribe('alexify:kerberos:decision', ({ principal, resource, actions }) => {
  audit.push({ principal: principal.id, resource, actions });
});
```

A channel without subscribers costs nothing: no payload is built. In browsers there are no channels.

#### Resolver events

The built-in `RelationResolver` emits `request:start` / `request:end` / `request:error` (`{ callId, kind: 'check' | 'list' | 'lookupSubjects' | 'lookupResources', … }`), `relation:checked` (`{ callId, kind, resource: { kind, id }, relation, subject, allowed, enriched? }` — one per relation or permission checked) and `cache:hit` / `cache:miss` / `cache:error` for tuple-document reads (`{ key, kind: 'relation', callId, error?, errorName?, errorCode? }`, and `cache:breaker` as in the engine). When the engine calls the resolver through the `relations` seam, `callId` is the engine's `kerberosCallId`, so resolver and engine events line up; standalone calls get a generated id.

### Hooks vs events

| | Hooks | Events |
| - | ----- | ------ |
| Registration | `hooks` constructor option, one function per name | `kerberos.on(name, fn)`, any number of listeners |
| Timing | Awaited inside the request | Synchronous, after the fact |
| Can change the outcome | Yes — veto by throwing (`KerberosHookError`, follows `onError`) or enrich by returning replacement arguments from `beforeRequest` | Never — failures are contained |
| Data | Full validated arguments and results (frozen views) | Identity-only payloads |
| Fires for malformed arguments | No | `request:start` / `request:error` / `request:end` |
| Bounded by | `hooksTimeoutMs` | nothing — keep listeners synchronous |
| Typical use | Guards, enrichment, blocking audit | Metrics, alerting, dashboards |

## Benchmarks

Every number below comes from scripts in this repository, recorded in [`bench/results/`](./bench/results) and turned into these charts and tables by `pnpm bench:report`. They were measured on one machine (named under each chart). Treat them as relative guidance, not absolutes: the order and the orders of magnitude carry over to other hardware, the exact figures do not. The [docs site](https://kerberosjs.vercel.app/guide/benchmarks) has the same charts in interactive form.

### Compared with other libraries

Four scenarios, each implemented idiomatically in every library ([`bench/compare/adapters/`](./bench/compare/adapters)): a plain role check, a role check with an ownership condition, a policy with 1,000 rules where the request matches the last one, and filtering a list of 100 documents with the ownership rule (`pnpm bench:compare`).

<!-- bench:compare:start -->
<!-- generated by `pnpm bench:report` from bench/results — edit the results, not this block -->

<img src="https://kerberosjs.vercel.app/benchmarks/compare-abac.svg" alt="Ownership condition: A USER may view a document they own: one role-gated rule with an attribute condition. ops/s, log scale — higher is better." width="760" />

<details>
<summary>More scenarios: Role check · 1,000 rules · Filter 100 documents</summary>

<img src="https://kerberosjs.vercel.app/benchmarks/compare-rbac.svg" alt="Role check: A USER may view a post. One rule, no condition. ops/s, log scale — higher is better." width="760" />

<img src="https://kerberosjs.vercel.app/benchmarks/compare-rules.svg" alt="1,000 rules: 1,000 rules, one action each; the request matches the last one. ops/s, log scale — higher is better." width="760" />

<img src="https://kerberosjs.vercel.app/benchmarks/compare-batch.svg" alt="Filter 100 documents: The ownership rule over a list of 100 documents, half of them owned: one call returns the visible ids. batches/s, log scale — higher is better." width="760" />

</details>

| Library | Role check<br><sub>ops/s</sub> | Ownership condition<br><sub>ops/s</sub> | 1,000 rules<br><sub>ops/s</sub> | Filter 100 documents<br><sub>batches/s</sub> |
| --- | ---: | ---: | ---: | ---: |
| **Kerberos.js**<br><sub>isAllowed · checkResources · v5.0.0</sub> | 1,260,000 | 1,260,000 | 1,230,000 | 18,000 |
| CASL<br><sub>ability built once per user · v7.0.1</sub> | 52,900,000 | 22,300,000 | 29,700,000 | 135,000 |
| CASL<br><sub>ability built per request · v7.0.1</sub> | 5,630,000 | 2,510,000 | 13,100 | 129,000 |
| casbin<br><sub>enforce · batchEnforce · v5.51.1</sub> | 507,000 | 422,000 | 725 | 4,000 |
| AccessControl<br><sub>tryCan(…).do(…) · v3.1.1</sub> | 1,590,000 | 1,300,000 | 1,560,000 | 13,800 |
| easy-rbac<br><sub>can(roles, operation, params) · v4.0.0</sub> | 1,020,000 | 970,000 | 1,030,000 | 12,700 |
| @rbac/rbac<br><sub>can(role, operation, params) · v2.2.2</sub> | 33,400,000 | 4,960,000 | 34,200,000 | 39,000 |
| OPA<br><sub>Rego compiled to WebAssembly, in-process · v1.10.0</sub> | 610,000 | 587,000 | 57,500 | 20,400 |
| OPA server<br><sub>REST Data API, sidecar on localhost · 1.21.1</sub> | 2,440 | 2,400 | 2,400 | 970 |
| Cerbos PDP<br><sub>gRPC SDK, sidecar on localhost · 0.55.0</sub> | 1,620 | 1,610 | 1,610 | 322 |

_Apple M3 Max · 16 cores · Node v24.14.1 · Docker 27.4.0 · median of 5 × 1 s samples, each library in a fresh process · 2026-12-26. Medians, rounded to three significant figures._

<!-- bench:compare:end -->

The libraries do different amounts of work per call, so read the charts as a price list, not a ranking:

- **CASL, @rbac/rbac and AccessControl** check an in-memory predicate or map: no policy documents, versions or scopes, no audit or telemetry path, no query planner. @rbac/rbac also memoizes role × operation lookups. Every timed call repeats the same request, so it is measured at its cache-hit speed.
- **CASL builds an ability per user.** The *built once per user* row times the check alone. The *built per request* row includes building the ability, which is what you pay unless you cache abilities between requests.
- **A Kerberos.js call** includes argument validation, the guarded audit, telemetry and hook seams, and the walk along the scope chain. Its rule index keeps the 1,000-rule policy as fast as the one-rule policy. casbin, OPA's WebAssembly build and per-request CASL all slow down as the policy grows.
- **OPA server and Cerbos PDP run as sidecars.** Every decision is a serialized request over localhost, so the transport dominates whatever the engine does. The numbers were taken on Docker Desktop, where the round-trip also crosses the VM's network bridge, so they are slower than on a Linux host. A network hop is never free, though, which is the cost Kerberos.js is built to avoid.

Method: every (library, scenario) pair runs in a fresh process; each adapter must reproduce the scenario's expected allow and deny decisions before it is timed; the median of five one-second samples after a one-second warmup is reported; synchronous checks are never awaited. OPA (`openpolicyagent/opa:1.21.1`, once compiled to WebAssembly and evaluated in-process, once as a server) and Cerbos (`ghcr.io/cerbos/cerbos:0.55.0` over gRPC) run from pinned images. `@cerbos/embedded` is absent: its policy bundles can only be built by Cerbos Hub.

Cold start — load the library, build the ownership policy, first decision, in a fresh process:

<!-- bench:coldstart:start -->
<!-- generated by `pnpm bench:report` from bench/results — edit the results, not this block -->

<img src="https://kerberosjs.vercel.app/benchmarks/coldstart.svg" alt="Cold start: Load the library, build the ownership policy, first decision — fresh process, median of 20 runs. Lower is better." width="760" />

| Library | Load | Build policy | First decision | Total |
| --- | ---: | ---: | ---: | ---: |
| easy-rbac<br><sub>can(roles, operation, params) · v4.0.0</sub> | 1.1 ms | 0.2 ms | 0.1 ms | 1.4 ms |
| CASL<br><sub>ability built once per user · v7.0.1</sub> | 3.4 ms | 0.2 ms | 0.3 ms | 3.9 ms |
| @rbac/rbac<br><sub>can(role, operation, params) · v2.2.2</sub> | 5.5 ms | 0.5 ms | 0.2 ms | 6.2 ms |
| **Kerberos.js**<br><sub>isAllowed · checkResources · v5.0.0</sub> | 7.8 ms | 0.9 ms | 1.0 ms | 9.7 ms |
| AccessControl<br><sub>tryCan(…).do(…) · v3.1.1</sub> | 11.2 ms | 0.6 ms | 0.7 ms | 12.6 ms |
| casbin<br><sub>enforce · batchEnforce · v5.51.1</sub> | 10.0 ms | 1.9 ms | 0.7 ms | 12.6 ms |
| OPA<br><sub>Rego compiled to WebAssembly, in-process · v1.10.0</sub> | 4.9 ms | 12.7 ms | 0.2 ms | 17.9 ms |

<!-- bench:coldstart:end -->

Bundle size for the browser (`pnpm size:compare`: esbuild, min+gzip, the same method as `pnpm size`). OPA's WebAssembly SDK also needs the compiled policy at runtime, so its bar includes the `.wasm` file for the ownership rule alone:

<!-- bench:size:start -->
<!-- generated by `pnpm bench:report` from bench/results — edit the results, not this block -->

<img src="https://kerberosjs.vercel.app/benchmarks/size.svg" alt="Bundle size: Main entry bundled with esbuild, min+gzip. Lower is better." width="760" />

| Library | min | min+gzip |  |
| --- | ---: | ---: | --- |
| **`@alexify/kerberos`** (main entry) | 75.2 KB | 25.1 KB |  |
| `@casl/ability` | 18.3 KB | 6.6 KB |  |
| `casbin` | 125.3 KB | 33.9 KB | does not bundle for the browser (Node builtins) — measured as a Node bundle |
| `accesscontrol` | 92.5 KB | 29.0 KB |  |
| `easy-rbac` | 4.8 KB | 1.8 KB |  |
| `@rbac/rbac` | 77.2 KB | 18.3 KB |  |
| `@open-policy-agent/opa-wasm` | 92.6 KB | 29.1 KB | + 51.7 KB gzip for the compiled policy (.wasm, ownership rule only) |

<!-- bench:size:end -->

CASL and easy-rbac are small because they implement far less. casbin does not bundle for the browser at all.

### Kerberos.js hot paths

The zero-dependency regression harness in [`bench/bench.js`](./bench/bench.js) (up to 0.5 s of warmup, then five one-second samples per scenario, median reported):

<!-- bench:engine:start -->
<!-- generated by `pnpm bench:report` from bench/results — edit the results, not this block -->

<img src="https://kerberosjs.vercel.app/benchmarks/engine.svg" alt="Kerberos.js 5.0.0 hot paths: ops/s, linear scale — higher is better." width="760" />

| Scenario | ops/sec |
| --- | ---: |
| `isAllowed` — simple role match | ~1,200,000 |
| `isAllowed` — derived roles + variables + condition | ~879,000 |
| `checkResources` — 10 resources × 3 actions | ~74,400 |
| `checkResources` — 10 resources, includeMeta | ~61,600 |
| `isAllowed` — role policy + 2-level parentRoles chain | ~554,000 |
| `isAllowed` — 3-segment scoped request (chain walk) | ~861,000 |
| `isAllowed` — simple role match + 1 sync decision listener | ~1,020,000 |
| `isAllowed` — simple role match + request-level hooks | ~525,000 |
| `isAllowed` — simple role match + per-resource hooks | ~413,000 |
| `checkResources` — 10 resources × 3 actions + decision listener | ~70,200 |
| `isAllowed` — cache-backed dynamic policy ($expr) | ~352,000 |
| `checkResources` — 50 resources, cache-backed | ~10,700 |
| `planResources` — $expr policy (variables + deny rule) | ~88,400 |
| `relations.check` — direct tuple (flat) | ~900,000 |
| `relations.check` — deep walk (3 arrows + nested groups) | ~147,000 |
| `isAllowed` — relation-backed derived role (deep walk) | ~92,800 |

<!-- bench:engine:end -->

`checkResources` evaluates resources **concurrently** (`Promise.allSettled`): with a remote policy store, N resources cost one parallel wave of lookups instead of N sequential round-trips (measured ~8x faster with a 2ms-latency cache and 10 resources), and one failing resource never fails the batch — it fail-closes to `EFFECT_DENY` for its actions only. Cold start of Kerberos.js alone (`pnpm bench:coldstart`) splits into `require`, construction and the first decision.

### Release over release

The scaling sweeps (`node bench/bench.js scaling`) measure how decision cost grows with policy shape. The gains came with 4.3, and 5.0 keeps them while it checks more. All releases were measured on the same machine with the same harness (`--src` points it at a checkout of an older one), and the speed-up is from the oldest to the newest:

<!-- bench:releases:start -->
<!-- generated by `pnpm bench:report` from bench/results — edit the results, not this block -->

<img src="https://kerberosjs.vercel.app/benchmarks/releases.svg" alt="4.2.0 → 5.0.0: how decision cost scales with policy shape: Speed-up of each scaling sweep, same machine and harness. Higher is better." width="760" />

| Scenario | 4.2.0 | 4.3.0 | 5.0.0 | Speed-up |
| --- | ---: | ---: | ---: | ---: |
| 1 000 rules × distinct roles, match last | ~41,500 | ~926,000 | ~1,040,000 | ×25.0 |
| 1 000 rules × distinct actions, match last | ~45,000 | ~948,000 | ~1,050,000 | ×23.4 |
| 1 000 rules × distinct actions, match first | ~48,800 | ~947,000 | ~1,040,000 | ×21.4 |
| 100 concurrent relations.check, shared memo, depth 16 | ~502 | ~4,300 | ~4,250 | ×8.5 |
| checkResources 100 docs, relation depth 16 | ~446 | ~2,280 | ~2,150 | ×4.8 |
| 32 derived-role definitions, 1 referenced | ~265,000 | ~822,000 | ~871,000 | ×3.3 |
| 64 principal roles, no role policies | ~53,500 | ~168,000 | ~175,000 | ×3.3 |
| scope depth 8, decided at the most specific scope | ~250,000 | ~379,000 | ~383,000 | ×1.5 |

<!-- bench:releases:end -->

To regenerate everything: `node bench/bench.js --json --samples 5`, the same with `scaling --src <previous release checkout>`, `pnpm bench:compare`, `node scripts/size-compare.js --json`, then `pnpm bench:report`.

## Changelog

See [CHANGELOG.md](./CHANGELOG.md) for the full history of changes, including the upgrade notes of 5.0. [Migrating from 4.x](https://kerberosjs.vercel.app/guide/migrating-from-4) shows every changed option and import before and after.

## License

[MIT](./LICENSE)

## Used by

<table style="text-align:center;">
<tr>
<td><a href="https://hirevel.com" target="_blank"><img src="https://cdn.hirevel.com/hirevel/logo.svg" width="200" valign="middle" alt="Hirevel" /></a></td>
<td><a href="https://www.nexaflow.fi" target="_blank"><img src="data:image/svg+xml,%3csvg%20width='285'%20height='50'%20viewBox='0%200%20285%2050'%20fill='none'%20xmlns='http://www.w3.org/2000/svg'%3e%3cpath%20d='M41%204H3C1.34315%204%200%205.34315%200%207C0%208.65685%201.34315%2010%203%2010H41C42.6569%2010%2044%208.65685%2044%207C44%205.34315%2042.6569%204%2041%204Z'%20fill='%231E40AF'/%3e%3cpath%20opacity='0.6'%20d='M27%2022H3C1.34315%2022%200%2023.3431%200%2025C0%2026.6569%201.34315%2028%203%2028H27C28.6569%2028%2030%2026.6569%2030%2025C30%2023.3431%2028.6569%2022%2027%2022Z'%20fill='%231E40AF'/%3e%3cpath%20opacity='0.3'%20d='M15%2040H3C1.34315%2040%200%2041.3431%200%2043C0%2044.6569%201.34315%2046%203%2046H15C16.6569%2046%2018%2044.6569%2018%2043C18%2041.3431%2016.6569%2040%2015%2040Z'%20fill='%231E40AF'/%3e%3cpath%20d='M60.234%2011.012H64.476L80.268%2035.33H80.352V11.012H84.132V41H79.764L64.098%2016.934H64.014V41H60.234V11.012ZM90.5865%2011.012H111.293V14.372H94.5765V23.906H110.159V27.266H94.5765V37.64H111.419V41H90.5865V11.012ZM123.402%2025.586L113.532%2011.012H118.32L125.796%2022.73L133.608%2011.012H138.06L128.148%2025.586L138.69%2041H133.818L125.754%2028.61L117.438%2041H112.986L123.402%2025.586ZM147.104%2028.61H157.268L152.27%2014.624H152.186L147.104%2028.61ZM150.086%2011.012H154.496L166.214%2041H161.804L158.528%2031.97H145.844L142.484%2041H138.41L150.086%2011.012ZM169.172%2011.012H188.87V14.372H173.162V23.906H186.938V27.266H173.162V41H169.172V11.012ZM193.29%2011.012H197.28V37.64H213.156V41H193.29V11.012ZM218.938%2026.006C218.938%2027.518%20219.134%2029.016%20219.526%2030.5C219.918%2031.956%20220.534%2033.272%20221.374%2034.448C222.214%2035.624%20223.292%2036.576%20224.608%2037.304C225.924%2038.004%20227.492%2038.354%20229.312%2038.354C231.132%2038.354%20232.7%2038.004%20234.016%2037.304C235.332%2036.576%20236.41%2035.624%20237.25%2034.448C238.09%2033.272%20238.706%2031.956%20239.098%2030.5C239.49%2029.016%20239.686%2027.518%20239.686%2026.006C239.686%2024.494%20239.49%2023.01%20239.098%2021.554C238.706%2020.07%20238.09%2018.74%20237.25%2017.564C236.41%2016.388%20235.332%2015.45%20234.016%2014.75C232.7%2014.022%20231.132%2013.658%20229.312%2013.658C227.492%2013.658%20225.924%2014.022%20224.608%2014.75C223.292%2015.45%20222.214%2016.388%20221.374%2017.564C220.534%2018.74%20219.918%2020.07%20219.526%2021.554C219.134%2023.01%20218.938%2024.494%20218.938%2026.006ZM214.948%2026.006C214.948%2023.962%20215.242%2022.002%20215.83%2020.126C216.446%2018.222%20217.356%2016.542%20218.56%2015.086C219.764%2013.63%20221.262%2012.468%20223.054%2011.6C224.846%2010.732%20226.932%2010.298%20229.312%2010.298C231.692%2010.298%20233.778%2010.732%20235.57%2011.6C237.362%2012.468%20238.86%2013.63%20240.064%2015.086C241.268%2016.542%20242.164%2018.222%20242.752%2020.126C243.368%2022.002%20243.676%2023.962%20243.676%2026.006C243.676%2028.05%20243.368%2030.024%20242.752%2031.928C242.164%2033.804%20241.268%2035.47%20240.064%2036.926C238.86%2038.382%20237.362%2039.544%20235.57%2040.412C233.778%2041.252%20231.692%2041.672%20229.312%2041.672C226.932%2041.672%20224.846%2041.252%20223.054%2040.412C221.262%2039.544%20219.764%2038.382%20218.56%2036.926C217.356%2035.47%20216.446%2033.804%20215.83%2031.928C215.242%2030.024%20214.948%2028.05%20214.948%2026.006ZM275.628%2041H271.47L264.624%2015.8H264.54L257.61%2041H253.452L245.766%2011.012H249.84L255.72%2035.96H255.804L262.524%2011.012H266.85L273.486%2035.96H273.57L279.66%2011.012H283.65L275.628%2041Z'%20fill='%230C1F3F'/%3e%3c/svg%3e" width="200" valign="middle" alt="NexaFlow" /></a></td>
</tr>
</table>
