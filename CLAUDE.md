# CLAUDE.md

Guidance for Claude Code (claude.ai/code) in this repository. The notes for one area live next to it, in `<area>/CLAUDE.md`: read them before changing that area.

## Project

Kerberos.js (`@alexify/kerberos`) is a zero-dependency (~25 KB min+gzip for the main entry), in-process authorization engine for JavaScript — a lightweight, embeddable alternative to Cerbos. It evaluates `resourcePolicy` / `principalPolicy` / `rolePolicy` documents against `(principal, resource, action)` requests and returns `EFFECT_ALLOW` / `EFFECT_DENY`, with optional derived roles, conditions, variables, constants, outputs, scopes, built-in shape checks, attribute-schema enforcement (Cerbos `schemas` parity via the `schemas` engine option, any Standard Schema), audit logging, cache-backed dynamic policies, ReBAC (relation-backed derived roles + a built-in SpiceDB-inspired Zanzibar-lite resolver on the `/relations` subpath), Cerbos-compatible resources query plans (`planResources`, with the planner of the `/planning` subpath), a Cerbos policy importer (YAML + CEL→`$expr`, on the `/cerbos` subpath), and a Node-only file/directory policy loader with hash-stamped bundles (`/loader` subpath). Runs in Node.js and the browser.

Package manager is **pnpm** (the exact pinned version is the `packageManager` field in `package.json`). CommonJS throughout (`require`/`module.exports`), no build/transpile step — `src/` ships as-is.

## Commands

```bash
pnpm test              # unit tests: node --test tests/unit/*.test.js
node --test tests/unit/kerberos.test.js          # one file
node --test --test-name-pattern="scope"    # by name
pnpm test:coverage     # c8 over src/, with thresholds
pnpm test:types        # tsd over tests/types/*.test-d.ts
pnpm test:runtime      # every entry by the package name, from CommonJS and ESM
pnpm check:dts         # the .d.ts files compile on their own and for a nodenext consumer
pnpm test:conformance  # the Cerbos corpus; also a live PDP when CERBOS_URL is set
pnpm lint              # oxlint
pnpm format            # oxfmt (format:check for CI)
pnpm size --check      # bundle sizes against scripts/size-budgets.json
pnpm check:pack        # the tarball holds what it should and nothing else
pnpm bench             # ops/sec harness; the others are in bench/CLAUDE.md
pnpm docs:dev          # VitePress (docs:build fails on a dead link)
```

Linting/formatting is **oxlint/oxfmt** (`.oxlintrc.json`, `.oxfmtrc.json`; the reference configuration of the skills, except that `unicorn/no-array-sort` is off because Node 18 has no `toSorted`; `src/` may not use array iteration methods or `console`). Their native bindings require Node ≥20.19, so CI (`.github/workflows/ci.yml`) runs `lint`/`format:check` once, on Node 22, together with `test:types`, `check:dts`, `size --check`, `check:pack` and `pnpm audit --prod`. The `test` job runs the unit tests on Node 18.12.0, 20, 22, 24 and 26, plus Windows on 22, 24 and 26; `coverage` and `docs` run once on Node 22; `conformance` (Node 22) stands up a real Cerbos PDP in Docker and runs `test:conformance` against it. `ci-success` aggregates them for branch protection. `.git-blame-ignore-revs` lists the commits that only renamed or restyled (`git config blame.ignoreRevsFile .git-blame-ignore-revs`; GitHub reads it by itself). `engines` says `>=18.0.0`, but pnpm 10 needs 18.12, so 18.0–18.11 are not tested; the tests keep to what 18.12.0 has (no `t.after`, no `mock.timers`), and the pino suites are skipped there because pino 10 itself needs 18.19. Lint/format deliberately target `src tests scripts bench conformance bin` only, so `docs/` is not covered by them.

Style: 2-space indent, single quotes, semicolons, 120-char lines (see `.editorconfig`, `.oxfmtrc.json`).

## Skills

The alexiskills packs are linked into `.claude/skills` on install (`prepare`), and they hold the rules for all `@alexify` libraries: `js-conventions` for style, `error-handling` for error classes and codes, `node-tooling-testing` for tests and CI, `npm-publish` for a release. This repository's configuration wins where the two differ.

## Where things are

| Path | What it holds |
| --- | --- |
| `src/kerberos.js`, `src/engine/`, `src/decision.js` | the engine and the decision walk ([src/CLAUDE.md](src/CLAUDE.md)) |
| `src/<name>/` | one DSL concept each: class, schema builders, validation |
| `src/parts.js` | how an engine is given the planner, the cache, the logger and telemetry, which it never imports |
| `src/caching/` | `/caching` and `/codec`: the policy cache, the reader and the eval-free `$expr` codec ([notes](src/caching/CLAUDE.md)) |
| `src/planning/` | `/planning`: query plans ([notes](src/planning/CLAUDE.md)) |
| `src/telemetry.js`, `src/logging.js` | `/telemetry` and `/logging` |
| `src/schemas/` | `/schemas`: metaschema definitions of arguments and documents |
| `src/relations/` | the ReBAC resolver, `/relations` ([notes](src/relations/CLAUDE.md)) |
| `src/cerbos/` | the Cerbos importer, `/cerbos` ([notes](src/cerbos/CLAUDE.md)) |
| `src/loader/` | files, directories and bundles, `/loader`, Node only ([notes](src/loader/CLAUDE.md)) |
| `src/tests/` | the policy test runner, `/tests` ([notes](src/tests/CLAUDE.md)) |
| `bin/`, `src/cli/` | the CLI ([notes](bin/CLAUDE.md)) |
| `conformance/` | the corpus shared with Cerbos ([notes](conformance/CLAUDE.md)) |
| `docs/`, `bench/` | the site ([notes](docs/CLAUDE.md)) and the benchmarks ([notes](bench/CLAUDE.md)) |

## Invariants

- **No runtime dependencies.** Schema libraries, the store, the logger, OpenTelemetry, `jsep` and metaschema are injected and checked by shape.
- **The main entry imports no part.** `tests/unit/bundle.test.js` fails when a module of `/planning`, `/caching`, `/codec`, `/telemetry`, `/logging` or `/schemas` gets into it.
- **Refuse, never guess.** An error, a corrupt document or a construct that cannot be translated is never read as an answer: it throws or denies. In a DENY rule or an exclusion, "not matched" widens access.
- **The engine, the sync and async drivers and the planner agree.** `tests/unit/plan-parity.test.js` and `tests/unit/sync-async-parity.test.js` hold them together; keep both green in the same change.
- **Cerbos claims are checked on a live, pinned PDP**, not from its documentation. Differences go to `conformance/DIVERGENCES.md`.
- **`src/` stays platform-neutral.** Node builtins live in `src/runtime/node.js` with a browser counterpart; `src/loader/` and `src/cli/` are the exceptions, and no browser entry loads them.
- **Observers never affect a decision.** Loggers, telemetry and event listeners are guarded at the call.

## Public exports

The full package surface is assembled in `src/index.js` (main entry), `tests.js` (dev-only `/tests` subpath), and one file per subpath: `relations.js`, `cerbos.js`, `planning.js`, `caching.js`, `codec.js`, `telemetry.js`, `logging.js`, `schemas.js` and `loader.js` (Node only). Each has its `.d.ts` in the repo root; update it with every new export, since types are hand-maintained (not generated; `tests/unit/export-parity.test.js` guards runtime ↔ d.ts drift). Also update `docs/api/exports.md`, which mirrors those tables for the docs site.

## Why there is no separate ESM build

CJS doesn't give property-level tree-shaking inside a single module, but the real size control for this package is the subpath exports, which drop entire files rather than individual exports. The main entry's DSL classes (Conditions, ResourcePolicy, RolePolicy, DerivedRoles, ...) are interdependent — the engine needs all of them at once — so there's no dead code to shake there regardless of module format.

A full ESM+CJS dual build is a deliberate non-goal: (1) it would contradict the "src/ ships as-is, no build step" philosophy; (2) heavy use of `instanceof` for self-classification (parsePolicy, schema builders, RelationResolver) creates a real dual package hazard risk if a CJS and an ESM copy ever load simultaneously in the same dependency tree.
