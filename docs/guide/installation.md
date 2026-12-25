# Installation

::: code-group

```bash [npm]
npm install @alexify/kerberos
```

```bash [pnpm]
pnpm add @alexify/kerberos
```

```bash [yarn]
yarn add @alexify/kerberos
```

:::

Requires **Node.js ≥ 18** (or any modern browser through a bundler). The package is CommonJS; both `require('@alexify/kerberos')` and `import { Kerberos } from '@alexify/kerberos'` (via Node/bundler ESM interop) work — the examples throughout these docs use `import`.

## Bundle size

Zero runtime dependencies. Measured with `pnpm size` (esbuild browser bundle, fully minified with identifier mangling, then gzipped):

| Entry | min | min+gzip |
| ----- | ---:| --------:|
| `@alexify/kerberos` (main entry) | 74.8 KB | **25.0 KB** |
| `@alexify/kerberos/relations` (opt-in [ReBAC resolver](/guide/rebac)) | 53.3 KB | 17.7 KB |
| `@alexify/kerberos/planning` ([query plans](/guide/query-plans)) | 35.3 KB | 12.6 KB |
| `@alexify/kerberos/cerbos` (opt-in [Cerbos importer](/guide/cerbos-import)) | 37.3 KB | 12.1 KB |
| `@alexify/kerberos/schemas` ([schemas of documents and arguments](/guide/schema-validation#schemas-for-documents-and-endpoints)) | 16.2 KB | 5.8 KB |
| `@alexify/kerberos/codec` ([`$expr` conditions](/guide/serialization)) | 13.9 KB | 4.8 KB |
| `@alexify/kerberos/caching` ([policies in a store](/guide/caching)) | 11.4 KB | 4.5 KB |
| `@alexify/kerberos/telemetry` ([OpenTelemetry](/guide/telemetry)) | 11.9 KB | 4.1 KB |
| `@alexify/kerberos/logging` ([audit log](/guide/configuration#using-pino-for-production-logging)) | 8.0 KB | 3.0 KB |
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

## Browser usage

The package ships two entrypoints: a Node.js entry (`index.js`, uses `node:crypto` and the monotonic `process.hrtime` clock directly) and a browser entry (`browser.js`) declared via the package.json `browser` field and the `browser` condition in `exports`. Browser bundlers pick the browser build automatically — **no configuration needed** for webpack 5, Vite, esbuild (`platform: 'browser'`), Parcel or Bun. Rollup users need [`@rollup/plugin-node-resolve`](https://github.com/rollup/plugins/tree/master/packages/node-resolve) with `browser: true`.

The browser build contains **zero Node.js builtins** — the only platform-specific code (`generateCallId`, `getNow`) is swapped to a browser implementation backed by `globalThis.crypto.randomUUID` and `globalThis.performance`.

```mermaid
flowchart LR
    subgraph nodeside ["Node.js"]
        NI["index.js"] --> NR["runtime/node.js<br/>node:crypto UUIDs<br/>process.hrtime"]
        NL["loader.js"] --> NLI["loader/index.js<br/>node:fs · node:path"]
    end
    subgraph browserside ["Bundlers"]
        BI["browser.js"] --> BR["runtime/browser.js<br/>crypto.randomUUID,<br/>else pseudo-UUID ·<br/>performance.now,<br/>else Date.now"]
        BL["/loader"] --> BLS["loader/browser.js<br/>throwing stubs"]
    end
    NR --> CORE["rest of src/<br/>platform-neutral"]
    BR --> CORE
```

`index.js` and `browser.js` export the same surface; the swap happens one level down, so the engine itself is byte-for-byte the same code on both platforms.

::: info Notes
- In insecure contexts (plain HTTP), where `crypto.randomUUID` is unavailable, call IDs fall back to a `Math.random`-based pseudo UUID. Call IDs are **correlation identifiers, not security tokens**, so this is safe.
- The package is CommonJS, so browser usage requires a bundler (no bare `<script>` tag).
- Node.js itself ignores the `browser` field entirely — server-side usage (with or without a bundler) always resolves the Node entry.
:::
