# Configuration Options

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

## Options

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

- **`telemetry`** (`createTelemetry()` of `/telemetry`): Enable OpenTelemetry traces and metrics. `createTelemetry` takes `{ api }` (the `@opentelemetry/api` module) or `{ tracer, meter }` instances — see [OpenTelemetry](/guide/telemetry).
- **`planner`** (`planner` of `/planning`): What `planResources` needs. Without it the method rejects with `KerberosConfigError`, whatever `onError` says: an answer of `KIND_ALWAYS_DENIED` would hide that nothing was planned.
- **`cache`** (`createPolicyCache()` of `/caching`): Policies and derived roles that live in a store, as a fallback for the ones in memory. `createPolicyCache(store, options)` takes any object with a `get(key)` (keyv, cacheable, cache-manager, a `Map`) and says how to read it. See [Caching / Storing policies](/guide/caching). Its options:
  - **`codec`**: How a stored document becomes a policy. `createSafeExprCodec({ jsep })` of `/codec` evaluates `{ $expr }` conditions without `eval`, `{ deserialize }` plugs in your own logic, and without a codec documents go to the policy classes **as they are**.
  - **`keyPrefix`** (`string`, default `''`): Put before **every** key (policies *and* derived roles). Use it to namespace tenants or environments sharing one store — derived-roles documents are otherwise a single global `derivedRoles:<name>` namespace, so two tenants publishing the same definition name on a shared store would silently overwrite each other.
  - **`retry`** (`{ attempts?, delayMs?, jitter?, timeoutMs?, onExhausted?, breaker? }`, default `{ attempts: 3, delayMs: 25, jitter: true, timeoutMs: 1000 }`): What to do when `get` fails. Attempts are spaced by full-jitter exponential backoff (`delayMs` base, doubling per attempt; `delayMs: 0` restores immediate retries); deterministic adapter errors (`TypeError`/`SyntaxError`) are never retried. `timeoutMs` bounds each read attempt, so a *hung* backend fails instead of hanging authorization (`0` waits without a limit). After the attempts are exhausted the failure surfaces as `KerberosCacheError` (and then follows `onError`) — unless `onExhausted: 'miss'` opts into **degraded mode**: the read counts as a cache miss and evaluation falls through to the remaining static sources, so a cache outage no longer disables statically-resolvable decisions (the degradation stays visible via the `kerberos.cache.requests` `error` metric and a guarded error log entry). A DENY that lives only in the cache is gone while it is down: use this mode when the cache can only add access. `attempts: 1` disables retrying. `breaker: true`, or `{ threshold: 5, resetMs: 30000 }`, adds a **circuit breaker**: after `threshold` failed reads in a row the store is left alone for `resetMs`, reads fail at once with `ALX_ERR_UNAVAILABLE` (or count as a miss under `onExhausted: 'miss'`), then a single trial read decides. Without it every request waits out the retries of a dead backend.
  - **`onCorruptPolicy`** (`'throw' | 'last-valid' | 'miss'`, default `'throw'`): What a stored policy or derived-roles document that cannot be read means. A corrupt document may hold a DENY, so by default it raises `KerberosCodecError` (`ALX_ERR_CORRUPT_DOCUMENT`), which follows `onError`. `'last-valid'` keeps the last version this engine could build, as a Cerbos PDP does when a policy file breaks under it, and raises only when there is none. `'miss'` reads the document as absent and goes on to the parent scope — the behaviour of 4.3 and earlier, which can turn a DENY into an ALLOW.
- **`relationsTimeoutMs`** (`number`, default `5000`, `0` waits without a limit): Bounds each `relations.check` / `relations.list` call; a resolver that does not answer fails as `KerberosRelationsError` (following `onError`) instead of hanging the request. The `signal` in the options of the call is aborted then, so a custom resolver can cancel its query.
- **`audit`** (`{ includeMeta?: boolean }`): Engine-level audit enrichment. With `{ includeMeta: true }` and a logger attached, decision tracing runs for **every** request, so audit entries always carry `meta.resolution` and the `policy-miss` reason — audit completeness stops depending on each call site remembering the per-request `includeMeta` flag. The response stays gated on the request flag.
- **`maxConcurrency`** (`number`, default `64`, `Infinity` lifts it): Caps how many resources of a `checkResources` batch evaluate at once. Without a cap a 10k-resource batch launches 10k concurrent evaluation chains (each issuing its own cache reads) — memory spikes, event-loop saturation and a thundering herd on the cache backend. The built-in `RelationResolver` accepts the same option for its `lookupResources` candidate-verification fan-out.
- **`schemas`** (`{ enforcement?, definitions?, compile? }`): **Attribute schema enforcement** — Cerbos [`schemas`](https://docs.cerbos.dev/cerbos/latest/policies/schemas) parity. Resource policies declare `schemas.principalSchema` / `resourceSchema` refs (with optional `ignoreWhen.actions` globs); this option maps the refs to validators and picks the level: `'reject'` (default when set) denies requests whose attributes fail validation, `'warn'` reports without changing decisions, `'none'` disables (the Cerbos default when unconfigured). Failures are returned as Cerbos-shaped `validationErrors` (`{ path, message, source }`) on `checkResources` results — regardless of `includeMeta` — and reach the audit log. A definition is a Standard Schema of any library, a validator function, or a JSON Schema that the `compile` hook turns into one of the two. See [Attribute schemas](/guide/schema-validation#attribute-schemas-cerbos-schemas).
- **`relations`** (KerberosRelationsResolver): ReBAC resolver used by relation-backed derived roles — any object with a `check(args, opts)` method (and an optional batched `list`). See [ReBAC (Relations)](/guide/rebac).
- **`hooks`** (KerberosHooks): Lifecycle hooks — `beforeRequest`, `afterRequest`, `beforeResource`, `afterResource`, `onError` — awaited inside the request flow. A throwing hook vetoes the request as `KerberosHookError` (following `onError`); `beforeRequest` may return replacement arguments to **enrich** the request (re-validated, marked `enriched` on audit entries, spans and events); `onError`, a failed request's `afterRequest` and a failed resource's `afterResource` are swallowed and never mask the original error. Unknown names / non-functions throw at construction. See [Hooks & events](/guide/hooks).
- **`hooksTimeoutMs`** (`number`, default `5000`, `0` waits without a limit): Bounds every awaited hook invocation; a hook that does not settle fails as `KerberosHookError` (`timedOut: true`, then following that hook's throwing/swallowing rule) instead of hanging authorization — the hook counterpart of `relationsTimeoutMs`.
- **`maxListeners`** (`number`, default `10`): Listener-leak detection for the events façade — the first subscription past this count on one event name logs a `console.warn` (subscribe once at startup, not per request). Never a limit; `0` disables the warning. The built-in `RelationResolver` accepts the same option.
- **`getCallId`** (function): Custom function to generate call IDs for audit tracking. 
  - **Default behavior**: Uses `crypto.randomUUID()` in Node.js, `window.crypto.randomUUID()` in browsers, or falls back to a pseudo UUID generator
  - **Custom example**: `() => \`req-\${Date.now()}-\${Math.random()}\``

## Using Pino for Production Logging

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

## Call ID Generation

Every request (`isAllowed` / `checkResources` / `planResources`) automatically generates a unique `kerberosCallId` for audit tracking:

- **Node.js**: Uses `crypto.randomUUID()` 
- **Browser**: Uses `window.crypto.randomUUID()`
- **Fallback**: Pseudo UUID v4 generator if crypto APIs are unavailable
- **Custom**: Provide your own `getCallId` function for custom ID formats

This ID is included in both the response and audit logs for correlation.
