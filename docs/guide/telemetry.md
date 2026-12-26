# OpenTelemetry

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

**Spans** — one per public call: `Kerberos.isAllowed` (decision attributes on the span), `Kerberos.checkResources` (one `kerberos.decision` event per resource × action) and `Kerberos.planResources` (plan attributes: `kerberos.plan.kind`, `kerberos.plan.actions_count`, `kerberos.plan.opaque_count`, `kerberos.plan.relation_count`); the built-in ReBAC resolver adds `Kerberos.relations.check` / `.list` / `.lookupSubjects` / `.lookupResources` when given its own `telemetry` option (see [Resolver telemetry](/guide/relations-resolver#resolver-telemetry)). When relation-backed derived roles resolve through the `relations` seam, the request span additionally carries `kerberos.relations.count` and `kerberos.relations.duration_ms` — so relation latency is attributable even with a **custom** resolver that has no instrumentation of its own. The span is started **active**, so spans created inside — e.g. an auto-instrumented Redis cache behind the `cache` option, or resolver spans under an engine span — nest correctly. Attributes include `kerberos.call_id`, `kerberos.req_id`, `kerberos.resource.kind`, `kerberos.action`, `kerberos.allowed` / `kerberos.effect`, `kerberos.matched_policy` / `kerberos.matched_rule` / `kerberos.matched_scope`, and identity attributes `kerberos.principal.id` / `kerberos.resource.id`. On errors the span gets `ERROR` status, `error.type` with the `ALX_ERR_*` code, plus an exception event — error-handling behavior itself is controlled solely by the [`onError`](/guide/configuration) option, never by telemetry or logging.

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

::: info
Metric attributes deliberately exclude actions and principals to keep cardinality bounded. The kind of a request comes from the caller, so a kind no policy names is counted as `_other`. With a `cache` any kind may have a policy, so the kind is recorded as it came: validate it if callers can invent kinds.
:::

Notes:

- **Identity attributes are on by default** (parity with audit logs). Pass `createTelemetry({ api, includeIdentity: false })` to strip `kerberos.principal.id` / `kerberos.resource.id` from spans and events when traces are exported to backends where identity data is unwanted.
- Telemetry failures (a broken tracer, exporter bugs) are swallowed internally — they can never affect authorization results.
- `@opentelemetry/api` is browser-compatible, so telemetry works in browser builds too.
