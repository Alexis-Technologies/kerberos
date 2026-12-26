/**
 * File/directory policy loader + versioned bundles — `@alexify/kerberos/loader`.
 *
 * The core package never touches the filesystem (policies come from the
 * constructor or a read-only cache); this Node-only subpath is the boot-time
 * bridge for policy-as-code repositories:
 *
 * - `loadPolicyDirectory(dir)` reads a directory of policy documents —
 *   Kerberos serialized JSON, and (via the `/cerbos` importer) Cerbos
 *   YAML/JSON — plus Cerbos-style `_schemas/` attribute schemas;
 * - `createPolicyBundle` / `writePolicyBundle` / `loadPolicyBundle` turn the
 *   result into a single hash-stamped artifact for GitOps pipelines: the
 *   bundle's `version` is the SHA-256 of its canonical content, and loading
 *   verifies it, so a truncated or hand-edited bundle fails loudly. The hash
 *   travels in the file, so it proves integrity, not origin: compare it with a
 *   version you got elsewhere (`expectedVersion`) to refuse a replaced file.
 *
 * Two drivers over ONE shared core: the top-level functions are synchronous
 * (the simple boot-time path), and the `promises` namespace exposes the same
 * API asynchronously — `promises.loadPolicyDirectory` additionally reads
 * files CONCURRENTLY (bounded by the `concurrency` option), which is what
 * makes cold starts over large policy repositories fast. Everything that
 * decides — routing, parsing, classification, bundle stamping/verification —
 * lives in the shared core, so the two drivers cannot drift; only the
 * filesystem calls differ. Results are byte-identical between drivers
 * (deterministic sorted order regardless of read-completion order).
 *
 * This subpath is the ONE deliberate exception to the "src/ stays
 * platform-neutral" invariant: it uses `node:fs`/`node:path`/`node:crypto`
 * directly, and browser bundlers resolve `src/loader/browser.js` (throwing
 * stubs) via the package.json `browser` map instead.
 */

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const { createHash, randomUUID } = require('node:crypto');
const { setTimeout: sleep } = require('node:timers/promises');

const { KerberosConfigError } = require('../errors.js');
const { KerberosLoaderError } = require('./errors.js');
const { importCerbosPolicies } = require('../cerbos/importer.js');
const { KerberosImportError } = require('../cerbos/errors.js');
const { deserializePolicy } = require('../caching/codec.js');
const { createLimiter, settleAll } = require('../async.js');
const { readBoolean, readLimit, readRecord } = require('../options.js');

const BUNDLE_MARKER = 'kerberosPolicyBundle';
// Format 2 added `schemas`. A bundle without schemas is still written as format
// 1, so its version does not change and older releases can read it. They refuse
// format 2, which is right: they would drop the schemas.
const FORMAT_WITHOUT_SCHEMAS = 1;
const FORMAT_WITH_SCHEMAS = 2;

const FILE_OPTIONS = ['codec', 'cerbos', 'drop'];
const DIRECTORY_OPTIONS = [...FILE_OPTIONS, 'recursive', 'concurrency'];
const STAMP_OPTIONS = ['createdAt'];
const BUNDLE_OPTIONS = ['codec', 'verify', 'expectedVersion'];

const POLICY_ROOTS = ['resourcePolicy', 'principalPolicy', 'rolePolicy'];
const POLICY_FILE_RE = /\.(json|ya?ml)$/i;
const DEFAULT_READ_CONCURRENCY = 64;

// Windows does not replace a file that somebody has open, be it a service that
// reads the bundle or a virus scanner. That takes milliseconds, so the rename is
// tried again. On other systems these codes are final.
const BUSY_CODES = new Set(['EPERM', 'EACCES', 'EBUSY']);
const RENAME_DELAYS_MS = [10, 20, 40, 80, 160, 320];

// Shared core — everything that DECIDES. Pure with respect to the filesystem:
// both drivers feed it file lists and text and get identical results.

const FORMAT = 'ALX_ERR_LOADER_FORMAT';
const READ = 'ALX_ERR_LOADER_READ';
const WRITE = 'ALX_ERR_LOADER_WRITE';
const INTEGRITY = 'ALX_ERR_BUNDLE_INTEGRITY';

const fail = (code, message, file, cause) => {
  throw new KerberosLoaderError(message, cause === undefined ? { code, file } : { code, file, cause });
};

const invalid = (code, message) => {
  throw new KerberosConfigError(message, { code });
};

const isRecord = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

const isMissing = (error) => error.code === 'ENOENT' || error.code === 'ENOTDIR';

/** Deterministic JSON with lexicographically sorted object keys — the hash input. */
const stableStringify = (value) => {
  const parts = [];
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) parts.push(stableStringify(value[i]));
    return `[${parts.join(',')}]`;
  }
  if (!isRecord(value)) return JSON.stringify(value) ?? 'null';
  for (const key of Object.keys(value).sort()) parts.push(`${JSON.stringify(key)}:${stableStringify(value[key])}`);
  return `{${parts.join(',')}}`;
};

/** Rejects live (deserialized) policies: only SERIALIZED documents bundle faithfully. */
const assertNoFunctions = (value, at) => {
  if (typeof value === 'function') {
    fail(
      FORMAT,
      `bundle content contains a function at ${at} — bundle SERIALIZED documents ({ $expr }), not deserialized policies`,
    );
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) assertNoFunctions(value[i], `${at}[${i}]`);
  } else if (value && typeof value === 'object') {
    for (const key of Object.keys(value)) assertNoFunctions(value[key], `${at}.${key}`);
  }
};

const contentHash = ({ policies, derivedRoles, schemas }) => {
  const content = Object.keys(schemas).length > 0 ? { policies, derivedRoles, schemas } : { policies, derivedRoles };
  return createHash('sha256').update(stableStringify(content)).digest('hex');
};

const parseJson = (text, problem, file) => {
  try {
    return JSON.parse(text);
  } catch (error) {
    return fail(FORMAT, `${problem} — ${error.message}`, file, error);
  }
};

/** Splits parsed Kerberos serialized documents into policies vs derived roles. */
const classifyDocument = (doc, file, into) => {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    fail(FORMAT, `expected a policy document object, got ${Array.isArray(doc) ? 'an array' : typeof doc}`, file);
  }
  for (const root of POLICY_ROOTS) if (doc[root] !== undefined) return void into.policies.push(doc);
  if (typeof doc.name === 'string' && Array.isArray(doc.definitions)) {
    into.derivedRoles.push(doc);
    return;
  }
  fail(
    FORMAT,
    'unrecognized document — expected { resourcePolicy | principalPolicy | rolePolicy } or a derived-roles ' +
      'document ({ name, definitions })',
    file,
  );
};

const isCerbosJson = (doc) => Boolean(doc) && typeof doc === 'object' && typeof doc.apiVersion === 'string';

/** Routes one file's TEXT into `into` — the whole per-file pipeline after the read. */
const ingestPolicyText = (text, displayName, { cerbos, drop }, into) => {
  const extension = path.extname(displayName).toLowerCase();

  try {
    if (extension === '.yaml' || extension === '.yml') {
      // Cerbos policies are the only YAML documents in scope.
      if (cerbos === false) {
        fail(FORMAT, 'YAML policies need the Cerbos importer, but the `cerbos` option is false', displayName);
      }
      const imported = importCerbosPolicies(text, { drop });
      into.policies.push(...imported.policies);
      into.derivedRoles.push(...imported.derivedRoles);
      return;
    }

    const parsed = parseJson(text, 'invalid JSON', displayName);
    const documents = Array.isArray(parsed) ? parsed : [parsed];
    for (const doc of documents) {
      // `cerbos: true` forces the importer; 'auto' routes on the apiVersion
      // key, which the Cerbos policy schema requires and Kerberos documents
      // never carry.
      if (cerbos === true || (cerbos === 'auto' && isCerbosJson(doc))) {
        const imported = importCerbosPolicies(doc, { drop });
        into.policies.push(...imported.policies);
        into.derivedRoles.push(...imported.derivedRoles);
      } else {
        if (isCerbosJson(doc)) {
          fail(FORMAT, 'document carries `apiVersion` (Cerbos format), but the `cerbos` option is false', displayName);
        }
        classifyDocument(doc, displayName, into);
      }
    }
  } catch (error) {
    if (error instanceof KerberosImportError) {
      fail(FORMAT, `Cerbos import failed — ${error.message}`, displayName, error);
    }
    throw error;
  }
};

/** Parses one `_schemas/**` JSON file into the definitions map (bare + `cerbos:///` keys). */
const addSchemaDefinition = (definitions, entryRelative, text) => {
  const parsed = parseJson(text, 'invalid JSON schema', `_schemas/${entryRelative}`);
  // Cerbos policies reference schemas as `cerbos:///<path>`; expose the
  // bare path too so hand-written Kerberos policies can use either.
  definitions[entryRelative] = parsed;
  definitions[`cerbos:///${entryRelative}`] = parsed;
};

// Cerbos convention: `_`-prefixed directories (`_schemas`, test data) are
// not policies; hidden files are editor/VCS noise.
const skipEntry = (name) => name.startsWith('_') || name.startsWith('.');

const sortDirEntries = (entries) => entries.sort((a, b) => a.name.localeCompare(b.name, 'en'));

const normalizeOptions = (options, allowed) => {
  const { codec = null, cerbos = 'auto', drop = [] } = readRecord(options, allowed, 'loader options');
  if (cerbos !== 'auto' && typeof cerbos !== 'boolean') {
    invalid('ALX_ERR_INVALID_OPTION', "invalid `cerbos` option — expected 'auto', true or false");
  }
  return {
    codec,
    cerbos,
    drop,
    recursive: readBoolean(options, 'recursive', true),
    concurrency: readLimit(options, 'concurrency', DEFAULT_READ_CONCURRENCY),
  };
};

const maybeDeserialize = ({ policies, derivedRoles }, codec) => {
  if (!codec) return { policies, derivedRoles };
  const live = { policies: [], derivedRoles: [] };
  for (const doc of policies) live.policies.push(deserializePolicy(doc, codec));
  for (const doc of derivedRoles) live.derivedRoles.push(deserializePolicy(doc, codec));
  return live;
};

/** Assembles a directory result from ingested texts, in deterministic order. */
const assembleDirectory = ({ files, texts, schemaFiles, schemaTexts, codec, cerbos, drop }) => {
  const into = { policies: [], derivedRoles: [] };
  for (let i = 0; i < files.length; i++) {
    ingestPolicyText(texts[i], files[i], { cerbos, drop }, into);
  }
  const schemas = {};
  for (let i = 0; i < schemaFiles.length; i++) {
    addSchemaDefinition(schemas, schemaFiles[i], schemaTexts[i]);
  }
  return { ...maybeDeserialize(into, codec), files, schemas };
};

const buildBundle = (input, options) => {
  readRecord(options, STAMP_OPTIONS, 'bundle options');
  if (!input || typeof input !== 'object') {
    invalid('ALX_ERR_INVALID_ARGUMENT', 'createPolicyBundle expects { policies, derivedRoles }');
  }
  const policies = input.policies ?? [];
  const derivedRoles = input.derivedRoles ?? [];
  const schemas = input.schemas ?? {};
  if (!Array.isArray(policies) || !Array.isArray(derivedRoles)) {
    invalid('ALX_ERR_INVALID_ARGUMENT', 'createPolicyBundle expects `policies` and `derivedRoles` arrays');
  }
  if (!isRecord(schemas)) invalid('ALX_ERR_INVALID_ARGUMENT', 'createPolicyBundle expects a `schemas` object');
  // JSON.stringify silently drops functions, so a deserialized policy would
  // bundle as a hollow shell — scan for them explicitly instead.
  assertNoFunctions({ policies, derivedRoles, schemas }, '$');
  const createdAt = options.createdAt === undefined ? new Date().toISOString() : options.createdAt;
  const bundle = {
    [BUNDLE_MARKER]: FORMAT_WITHOUT_SCHEMAS,
    version: contentHash({ policies, derivedRoles, schemas }),
    ...(createdAt && { createdAt }),
    counts: { policies: policies.length, derivedRoles: derivedRoles.length },
    policies,
    derivedRoles,
  };
  const schemaCount = Object.keys(schemas).length;
  if (schemaCount > 0) {
    bundle[BUNDLE_MARKER] = FORMAT_WITH_SCHEMAS;
    bundle.counts.schemas = schemaCount;
    bundle.schemas = schemas;
  }
  return bundle;
};

/** A bundle to write: passed through when already stamped, stamped otherwise. */
const ensureBundle = (input, options) => (input?.[BUNDLE_MARKER] ? input : buildBundle(input, options));

const serializeBundle = (bundle) => `${JSON.stringify(bundle, null, 2)}\n`;

/** Marker check + hash verification + result assembly — everything after the read. */
const resolveBundle = (bundle, file, options) => {
  const { codec = null, expectedVersion } = readRecord(options, BUNDLE_OPTIONS, 'bundle options');
  if (expectedVersion !== undefined && typeof expectedVersion !== 'string') {
    invalid('ALX_ERR_INVALID_OPTION', 'invalid `expectedVersion` option — expected the `version` of a bundle');
  }
  const format = isRecord(bundle) ? bundle[BUNDLE_MARKER] : undefined;
  if (format !== FORMAT_WITHOUT_SCHEMAS && format !== FORMAT_WITH_SCHEMAS) {
    const problem = typeof format === 'number' ? `unknown bundle format ${format}` : 'not a Kerberos policy bundle';
    fail(FORMAT, `${problem} — create one with createPolicyBundle`, file);
  }
  const policies = bundle.policies ?? [];
  const derivedRoles = bundle.derivedRoles ?? [];
  // A format 1 bundle never had schemas: any that are there were added later.
  if (format === FORMAT_WITHOUT_SCHEMAS && bundle.schemas !== undefined) {
    fail(FORMAT, 'a bundle of format 1 cannot carry schemas', file);
  }
  const schemas = bundle.schemas ?? {};
  // An expected version says nothing unless the content matches the stamp.
  if (readBoolean(options, 'verify', true) || expectedVersion !== undefined) {
    const actual = contentHash({ policies, derivedRoles, schemas });
    if (actual !== bundle.version) {
      fail(
        INTEGRITY,
        `bundle integrity check failed — content hashes to ${actual} but the bundle is stamped ${bundle.version}`,
        file,
      );
    }
  }
  if (expectedVersion !== undefined && bundle.version !== expectedVersion) {
    fail(INTEGRITY, `expected bundle version ${expectedVersion}, got ${bundle.version}`, file);
  }
  return {
    ...maybeDeserialize({ policies, derivedRoles }, codec),
    schemas,
    version: bundle.version,
    ...(bundle.createdAt && { createdAt: bundle.createdAt }),
  };
};

// Synchronous driver

const readText = (filePath) => {
  try {
    return fs.readFileSync(filePath, 'utf8');
  } catch (error) {
    return fail(READ, `failed to read — ${error.message}`, filePath, error);
  }
};

const readTexts = (base, names) => {
  const texts = [];
  for (const name of names) texts.push(readText(path.join(base, name)));
  return texts;
};

/** Only a missing path is "not a directory"; one that cannot be read is an error. */
const isDirectory = (dir) => {
  try {
    return fs.statSync(dir).isDirectory();
  } catch (error) {
    return isMissing(error) ? false : fail(READ, `failed to read — ${error.message}`, dir, error);
  }
};

const readDirectory = (dir) => {
  try {
    return sortDirEntries(fs.readdirSync(dir, { withFileTypes: true }));
  } catch (error) {
    return fail(READ, `failed to read — ${error.message}`, dir, error);
  }
};

/**
 * Loads one policy file (`.json` Kerberos/Cerbos document(s), or `.yaml`
 * Cerbos document(s)).
 */
const loadPolicyFile = (filePath, options = {}) => {
  const { codec, cerbos, drop } = normalizeOptions(options, FILE_OPTIONS);
  const into = { policies: [], derivedRoles: [] };
  ingestPolicyText(readText(filePath), filePath, { cerbos, drop }, into);
  return maybeDeserialize(into, codec);
};

/** Recursively collects policy files, skipping `_`-prefixed and hidden entries. */
const collectFiles = (dir, recursive, relative = '') => {
  const files = [];
  for (const entry of readDirectory(dir)) {
    if (skipEntry(entry.name)) continue;
    const entryRelative = relative ? `${relative}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      if (recursive) files.push(...collectFiles(path.join(dir, entry.name), recursive, entryRelative));
      continue;
    }
    if (POLICY_FILE_RE.test(entry.name)) files.push(entryRelative);
  }
  return files;
};

/** Collects `_schemas/**.json` files (relative to `_schemas/`), or [] when absent. */
const collectSchemaFiles = (dir) => {
  const schemasDir = path.join(dir, '_schemas');
  if (!isDirectory(schemasDir)) return [];
  const files = [];
  const walk = (current, relative) => {
    for (const entry of readDirectory(current)) {
      const entryRelative = relative ? `${relative}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(path.join(current, entry.name), entryRelative);
      else if (entry.name.endsWith('.json')) files.push(entryRelative);
    }
  };
  walk(schemasDir, '');
  return files;
};

/**
 * Loads every policy document under `dir` (recursively by default; `_`- and
 * `.`-prefixed entries skipped). Returns Kerberos constructor inputs plus the
 * relative file list and any `_schemas/` attribute-schema definitions, keyed
 * for the engine's `schemas.definitions` option.
 */
const loadPolicyDirectory = (dir, options = {}) => {
  const { codec, cerbos, drop, recursive } = normalizeOptions(options, DIRECTORY_OPTIONS);
  if (!isDirectory(dir)) fail(READ, 'not a directory', dir);
  const files = collectFiles(dir, recursive);
  const schemaFiles = collectSchemaFiles(dir);
  return assembleDirectory({
    files,
    texts: readTexts(dir, files),
    schemaFiles,
    schemaTexts: readTexts(path.join(dir, '_schemas'), schemaFiles),
    codec,
    cerbos,
    drop,
  });
};

/**
 * Stamps `{ policies, derivedRoles, schemas }` into a versioned bundle: `version` is
 * the SHA-256 of the canonical (sorted-key) JSON of the content, so the same
 * policies always produce the same version and any change produces a new one.
 * Only SERIALIZED documents can be bundled — live policies contain functions.
 *
 * Pure CPU (no filesystem), so it has no `promises` counterpart.
 *
 * @param {{ createdAt?: string | null }} [options] - ISO timestamp for the stamp (`null` omits it)
 */
const createPolicyBundle = (input, options = {}) => buildBundle(input, options);

const statOrNull = (filePath) => {
  try {
    return fs.statSync(filePath);
  } catch (error) {
    if (isMissing(error)) return null;
    throw error;
  }
};

/**
 * Where to write so that a reader sees the old bundle or the new one, never a
 * part: a file next to the target, renamed over it. A symlink keeps pointing at
 * its file. A pipe or a device cannot be replaced and is written to directly.
 */
const describeTarget = (filePath) => {
  const stat = statOrNull(filePath);
  if (stat !== null && !stat.isFile()) return { isReplaceable: false };
  const target = stat === null ? filePath : fs.realpathSync(filePath);
  const temporary = path.join(path.dirname(target), `.${path.basename(target)}.${randomUUID()}.tmp`);
  return { isReplaceable: true, path: target, temporary, mode: stat === null ? 0o666 : stat.mode };
};

const isBusyOnWindows = (error) => process.platform === 'win32' && BUSY_CODES.has(error.code);

const sleepSync = (delayMs) => {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, delayMs);
};

const replaceFile = (temporary, target) => {
  for (const delayMs of RENAME_DELAYS_MS) {
    try {
      fs.renameSync(temporary, target);
      return;
    } catch (error) {
      if (!isBusyOnWindows(error)) throw error;
    }
    sleepSync(delayMs);
  }
  fs.renameSync(temporary, target);
};

/**
 * Writes a bundle (or raw `{ policies, derivedRoles, schemas }`, which is
 * stamped first) to `filePath` as pretty JSON, atomically. Returns the bundle
 * written.
 */
const writePolicyBundle = (filePath, input, options = {}) => {
  const bundle = ensureBundle(input, options);
  const text = serializeBundle(bundle);
  try {
    const target = describeTarget(filePath);
    if (!target.isReplaceable) {
      fs.writeFileSync(filePath, text);
      return bundle;
    }
    try {
      const file = fs.openSync(target.temporary, 'wx', target.mode);
      try {
        fs.writeFileSync(file, text);
        fs.fsyncSync(file);
      } finally {
        fs.closeSync(file);
      }
      replaceFile(target.temporary, target.path);
    } catch (error) {
      fs.rmSync(target.temporary, { force: true });
      throw error;
    }
  } catch (error) {
    fail(WRITE, `failed to write bundle — ${error.message}`, filePath, error);
  }
  return bundle;
};

/**
 * Loads a bundle from a file path or an already-parsed object, verifying its
 * hash stamp (disable with `verify: false`). A version mismatch — content
 * edited by hand, truncated, or stamped by something else — throws. With
 * `expectedVersion` the bundle must also be that very version.
 */
const loadPolicyBundle = (source, options = {}) => {
  if (typeof source !== 'string') return resolveBundle(source, undefined, options);
  return resolveBundle(parseJson(readText(source), 'failed to read bundle', source), source, options);
};

// Asynchronous driver (the `promises` namespace) — same shared core; reads
// run concurrently (bounded), results stay in deterministic sorted order.

const readTextAsync = async (filePath) => {
  try {
    return await fsp.readFile(filePath, 'utf8');
  } catch (error) {
    return fail(READ, `failed to read — ${error.message}`, filePath, error);
  }
};

const isDirectoryAsync = async (dir) => {
  try {
    const stat = await fsp.stat(dir);
    return stat.isDirectory();
  } catch (error) {
    return isMissing(error) ? false : fail(READ, `failed to read — ${error.message}`, dir, error);
  }
};

const readDirectoryAsync = async (dir) => {
  try {
    return sortDirEntries(await fsp.readdir(dir, { withFileTypes: true }));
  } catch (error) {
    return fail(READ, `failed to read — ${error.message}`, dir, error);
  }
};

const loadPolicyFileAsync = async (filePath, options = {}) => {
  const { codec, cerbos, drop } = normalizeOptions(options, FILE_OPTIONS);
  const into = { policies: [], derivedRoles: [] };
  ingestPolicyText(await readTextAsync(filePath), filePath, { cerbos, drop }, into);
  return maybeDeserialize(into, codec);
};

const joinLists = (lists) => {
  const items = [];
  for (const list of lists) for (const item of list) items.push(item);
  return items;
};

const collectFilesAsync = async (dir, recursive, relative = '') => {
  const entries = await readDirectoryAsync(dir);
  // Subdirectories walk concurrently; ordering stays deterministic because
  // results are concatenated in sorted-entry order, not completion order.
  const lists = [];
  for (const entry of entries) {
    if (skipEntry(entry.name)) continue;
    const entryRelative = relative ? `${relative}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      if (recursive) lists.push(collectFilesAsync(path.join(dir, entry.name), recursive, entryRelative));
    } else if (POLICY_FILE_RE.test(entry.name)) {
      lists.push([entryRelative]);
    }
  }
  return joinLists(await settleAll(lists));
};

const collectSchemaFilesAsync = async (dir) => {
  const schemasDir = path.join(dir, '_schemas');
  if (!(await isDirectoryAsync(schemasDir))) return [];
  const walk = async (current, relative) => {
    const entries = await readDirectoryAsync(current);
    const lists = [];
    for (const entry of entries) {
      const entryRelative = relative ? `${relative}/${entry.name}` : entry.name;
      if (entry.isDirectory()) lists.push(walk(path.join(current, entry.name), entryRelative));
      else if (entry.name.endsWith('.json')) lists.push([entryRelative]);
    }
    return joinLists(await settleAll(lists));
  };
  return walk(schemasDir, '');
};

const loadPolicyDirectoryAsync = async (dir, options = {}) => {
  const { codec, cerbos, drop, recursive, concurrency } = normalizeOptions(options, DIRECTORY_OPTIONS);
  if (!(await isDirectoryAsync(dir))) fail(READ, 'not a directory', dir);

  const lists = await settleAll([collectFilesAsync(dir, recursive), collectSchemaFilesAsync(dir)]);
  const files = lists[0];
  const schemaFiles = lists[1];
  // The whole point of the async driver: file contents stream in concurrently
  // (bounded, to stay clear of fd limits) instead of one blocking read at a
  // time — the win that makes cold starts over large repositories fast.
  const limit = createLimiter(concurrency);
  const read = (base, names) => {
    const reads = [];
    for (const name of names) reads.push(limit(() => readTextAsync(path.join(base, name))));
    return settleAll(reads);
  };
  const contents = await settleAll([read(dir, files), read(path.join(dir, '_schemas'), schemaFiles)]);
  return assembleDirectory({
    files,
    texts: contents[0],
    schemaFiles,
    schemaTexts: contents[1],
    codec,
    cerbos,
    drop,
  });
};

const replaceFileAsync = async (temporary, target) => {
  for (const delayMs of RENAME_DELAYS_MS) {
    try {
      await fsp.rename(temporary, target);
      return;
    } catch (error) {
      if (!isBusyOnWindows(error)) throw error;
    }
    await sleep(delayMs);
  }
  await fsp.rename(temporary, target);
};

const writePolicyBundleAsync = async (filePath, input, options = {}) => {
  const bundle = ensureBundle(input, options);
  const text = serializeBundle(bundle);
  try {
    const target = describeTarget(filePath);
    if (!target.isReplaceable) {
      await fsp.writeFile(filePath, text);
      return bundle;
    }
    try {
      const file = await fsp.open(target.temporary, 'wx', target.mode);
      try {
        await file.writeFile(text);
        await file.sync();
      } finally {
        await file.close();
      }
      await replaceFileAsync(target.temporary, target.path);
    } catch (error) {
      await fsp.rm(target.temporary, { force: true });
      throw error;
    }
  } catch (error) {
    fail(WRITE, `failed to write bundle — ${error.message}`, filePath, error);
  }
  return bundle;
};

const loadPolicyBundleAsync = async (source, options = {}) => {
  if (typeof source !== 'string') return resolveBundle(source, undefined, options);
  const text = await readTextAsync(source);
  return resolveBundle(parseJson(text, 'failed to read bundle', source), source, options);
};

/**
 * The asynchronous driver, in the idiom of Node's `fs.promises`: the same
 * names returning promises over the same shared core. `createPolicyBundle` is
 * pure CPU and lives only at the top level.
 */
const promises = {
  loadPolicyFile: loadPolicyFileAsync,
  loadPolicyDirectory: loadPolicyDirectoryAsync,
  writePolicyBundle: writePolicyBundleAsync,
  loadPolicyBundle: loadPolicyBundleAsync,
};

// Shorthand names only: a `key: { ... }` entry is invisible to Node's analysis
// of CommonJS exports, and `import { promises }` would fail.
module.exports = {
  KerberosLoaderError,
  loadPolicyFile,
  loadPolicyDirectory,
  createPolicyBundle,
  writePolicyBundle,
  loadPolicyBundle,
  promises,
};
