# Loading policies from files

The core package never touches the filesystem — policies come from the constructor or a read-only cache. The **Node-only** `@alexify/kerberos/loader` subpath is the boot-time bridge for **policy-as-code repositories**: load a directory of policy files at startup, or bake it into a hash-stamped bundle in CI and ship that.

```js
import { loadPolicyDirectory } from '@alexify/kerberos/loader';
import { Kerberos } from '@alexify/kerberos';
import { createSafeExprCodec } from '@alexify/kerberos/codec';

const codec = createSafeExprCodec({ jsep }); // the usual dynamic-policy setup

const { policies, derivedRoles, schemas } = loadPolicyDirectory('./policies', { codec });
const kerberos = new Kerberos(policies, derivedRoles, {
  schemas: { enforcement: 'reject', definitions: schemas }, // _schemas/ wired in one line
});
```

What `loadPolicyDirectory` does:

- reads every `.json` / `.yaml` / `.yml` under the directory (recursively by default), in **deterministic sorted order**, skipping `_`-prefixed and hidden entries (the Cerbos repo convention);
- routes each document by format: Kerberos serialized JSON is taken as-is; `.yaml` files and JSON documents carrying `apiVersion` go through the [Cerbos importer](/guide/cerbos-import) — one directory can mix both. `cerbos: true` forces the importer, `cerbos: false` disables it (Cerbos-format files then fail loudly);
- loads `_schemas/**.json` into a ref → schema map keyed both as `expense.json` and `cerbos:///expense.json`, ready for the engine's [`schemas.definitions`](/guide/schema-validation#attribute-schemas-cerbos-schemas) option;
- with `codec`, deserializes every document (`{ $expr }` → live functions) so the result plugs straight into the constructor; without it you get the serialized documents (cache- and bundle-ready).

```mermaid
flowchart TD
    DIR(["loadPolicyDirectory"]) --> WALK["Collect files, sorted<br/>skip _ and . entries"]
    DIR --> SCH["_schemas/**.json"]
    SCH --> SMAP["schemas map<br/>x.json +<br/>cerbos:///x.json"]
    WALK --> EXT{{"extension?"}}
    EXT -->|".yaml / .yml"| IMP["Cerbos importer"]
    EXT -->|".json"| APIV{{"apiVersion key?"}}
    APIV -->|yes| IMP
    APIV -->|no| KDOC["Kerberos document"]
    IMP --> DOCS["policies ·<br/>derivedRoles<br/>(serialized)"]
    KDOC --> DOCS
    DOCS -->|"codec given"| LIVE["deserialized →<br/>new Kerberos"]
    DOCS -->|"no codec"| SER["serialized →<br/>cache · bundle"]
```

`loadPolicyFile(path, options)` is the single-file variant. The top-level functions are synchronous and throw a typed `KerberosLoaderError` naming the offending file.

## Async loading (`promises`)

The subpath also ships an asynchronous driver, mirroring Node's `fs.promises` idiom — the same function names returning promises:

```js
import { promises as loader } from '@alexify/kerberos/loader';

const { policies, derivedRoles, schemas } = await loader.loadPolicyDirectory('./policies', {
  codec,
  concurrency: 64, // upper bound on concurrent file reads (the default)
});
```

Both drivers run the **same shared core** — routing, parsing, classification, bundle stamping and verification are one code path, so results are identical to the byte (deterministic sorted order regardless of read-completion order; every behavior test asserts deep equality between the two). What changes is I/O scheduling: `promises.loadPolicyDirectory` reads files **concurrently** (bounded by `concurrency`, default 64), which is what keeps cold starts fast when a policy repository holds hundreds of files — and it never blocks the event loop, so a server can load policies while already serving other traffic. `promises.loadPolicyFile`, `promises.writePolicyBundle` and `promises.loadPolicyBundle` complete the namespace; `createPolicyBundle` is pure CPU (no filesystem) and lives only at the top level. Errors reject with the same typed `KerberosLoaderError`s. The `kerberos` CLI uses this driver internally.

## Versioned bundles (GitOps)

A bundle is one JSON artifact holding the whole policy set, stamped with a **content-addressed version** — the SHA-256 of the canonical (sorted-key) JSON of its documents and `_schemas/` definitions. The same content always produces the same version; any change produces a new one:

```js
import { loadPolicyDirectory, writePolicyBundle, loadPolicyBundle } from '@alexify/kerberos/loader';

// CI: bake the repo into an artifact.
const content = loadPolicyDirectory('./policies'); // no codec — serialized documents
const bundle = writePolicyBundle('./dist/policies.bundle.json', content);
console.log(bundle.version); // e.g. '9f2c…' — tag the release with it

// Boot: load and VERIFY (a hand-edited or truncated bundle throws).
const { policies, derivedRoles, schemas } = loadPolicyBundle('./dist/policies.bundle.json', {
  codec,
  expectedVersion: process.env.POLICY_VERSION, // optional: refuse any other bundle
});
const kerberos = new Kerberos(policies, derivedRoles, {
  schemas: { definitions: schemas, compile: (schema) => ajv.compile(schema) },
});
```

The hash travels inside the file. It shows that the bundle is whole, **not where it came from**: whoever can replace the file can stamp their own. `expectedVersion` closes that gap when the version reaches the service another way (a release record, a signed manifest, an environment variable of the deploy).

```mermaid
flowchart TD
    subgraph ci ["CI"]
        REPO["Policy repository"] -->|"loadPolicyDirectory<br/>(no codec)"| DOCS["serialized documents"]
        DOCS -->|"writePolicyBundle<br/>kerberos bundle"| BUNDLE["bundle.json<br/>version = SHA-256<br/>of the content"]
    end
    subgraph boot ["Service boot"]
        LOAD["loadPolicyBundle<br/>(source, { codec })"] --> V{{"hash = version?"}}
        V -->|no| ERRB(["KerberosLoaderError"])
        V -->|yes| ENG["deserialize →<br/>new Kerberos"]
    end
    BUNDLE -->|"S3 · image · database"| LOAD
```

The same artifact is one command away: `npx kerberos bundle ./policies --out dist/policies.bundle.json` (add `--reproducible` for byte-stable output). `loadPolicyBundle` recomputes the hash on load (`verify: false` opts out) and accepts either a file path or an already-parsed object — so the same verification works for a bundle fetched from S3 or a database. `createPolicyBundle(content, { createdAt: null })` produces byte-reproducible output for content-addressed storage. `writePolicyBundle` replaces the file at once, so a service that reads it meanwhile sees the old bundle or the new one, never a part.

A bundle is written next to the target and renamed over it, so a reader meets the old one or the new one, never a part. Windows does not replace a file that somebody has open: there the rename is tried again for about 0.6 s, then `writePolicyBundle` throws `KerberosLoaderError` and the old bundle stays.

A bundle with schemas has format 2, which releases before 5.0 refuse; without schemas it stays format 1 with the version it always had.

Bundles hold **serialized** documents only (`{ $expr }` descriptors) — trying to bundle deserialized policies (live functions) throws instead of silently producing a hollow artifact.

## Browsers

There is no filesystem in a browser: bundlers substitute a stub whose functions all throw with a clear message. Fetch a bundle over the network instead and hand its `policies` / `derivedRoles` to `deserializePolicy` + the `Kerberos` constructor directly; verify the hash stamp where the loader runs — in CI when the bundle is built, or on the server that serves it.
