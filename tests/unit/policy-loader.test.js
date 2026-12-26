const { describe, it } = require('node:test');
const { strict: assert } = require('node:assert');
const { once } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Worker } = require('node:worker_threads');

const jsep = require('jsep');
jsep.plugins.register(require('@jsep-plugin/object'), require('@jsep-plugin/ternary'), require('@jsep-plugin/new'));
jsep.addUnaryOp('typeof');

const { Kerberos, Effect } = require('../../index.js');
const {
  loadPolicyFile,
  loadPolicyDirectory,
  createPolicyBundle,
  writePolicyBundle,
  loadPolicyBundle,
  promises,
} = require('../../loader.js');
const { createSafeExprCodec } = require('../../codec.js');

const codec = createSafeExprCodec({ jsep });
const REPO = path.join(__dirname, '..', 'fixtures', 'policy-repo');

const tempDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'kerberos-loader-'));

describe('loadPolicyDirectory', () => {
  const loaded = loadPolicyDirectory(REPO);

  it('should load Kerberos JSON, Cerbos JSON and Cerbos YAML documents together', () => {
    // document.json (Kerberos), auditor.json (Cerbos JSON via apiVersion),
    // roles/reader.yaml (Cerbos YAML) → 3 policies; derived.json → 1 set.
    assert.equal(loaded.policies.length, 3);
    assert.equal(loaded.derivedRoles.length, 1);
    assert.deepEqual(loaded.files, ['auditor.json', 'derived.json', 'document.json', 'roles/reader.yaml']);
  });

  it('should skip `_`-prefixed directories and hidden files', () => {
    assert.equal(
      loaded.files.some((file) => file.includes('_ignored') || file.includes('.hidden')),
      false,
    );
  });

  it('should collect _schemas definitions under both bare and cerbos:/// keys', () => {
    assert.deepEqual(Object.keys(loaded.schemas).sort(), ['cerbos:///document.json', 'document.json']);
    assert.equal(loaded.schemas['document.json'].type, 'object');
  });

  it('should return serialized documents without a codec', () => {
    assert.deepEqual(JSON.parse(JSON.stringify(loaded.policies)), loaded.policies);
  });

  it('should build a working engine end to end (codec + schemas wiring)', async () => {
    const Ajv = require('ajv');
    const ajv = new Ajv({ allErrors: true });
    const withCodec = loadPolicyDirectory(REPO, { codec });
    const kerberos = new Kerberos(withCodec.policies, withCodec.derivedRoles, {
      schemas: { enforcement: 'reject', definitions: loaded.schemas, compile: (schema) => ajv.compile(schema) },
    });

    const owner = { id: 'u1', roles: ['USER'] };
    const editor = { id: 'e1', roles: ['EDITOR'] };
    const reader = { id: 'r1', roles: ['READER'] };
    const doc = (attr) => ({ kind: 'document', id: 'd1', attr });

    assert.equal(
      await kerberos.isAllowed({ principal: owner, resource: doc({ ownerId: 'u1' }), action: 'view' }),
      true,
    );
    assert.equal(
      await kerberos.isAllowed({ principal: owner, resource: doc({ ownerId: 'x' }), action: 'view' }),
      false,
    );
    assert.equal(
      await kerberos.isAllowed({ principal: editor, resource: doc({ status: 'READY' }), action: 'publish' }),
      true,
    );
    // READER's role policy allowlists only view — publish is filtered out.
    assert.equal(
      await kerberos.isAllowed({ principal: reader, resource: doc({ status: 'READY' }), action: 'publish' }),
      false,
    );
    // The _schemas definition rejects a non-string status via the schemas option.
    const { results } = await kerberos.checkResources({
      principal: editor,
      resources: [{ resource: doc({ status: 42 }), actions: ['publish'] }],
    });
    assert.equal(results[0].actions.publish, Effect.Deny);
    assert.equal(results[0].validationErrors[0].source, 'SOURCE_RESOURCE');
  });

  it('should treat apiVersion documents as unrecognized with cerbos: false', () => {
    assert.throws(() => loadPolicyDirectory(REPO, { cerbos: false }), {
      code: 'ALX_ERR_LOADER_FORMAT',
      name: 'KerberosLoaderError',
    });
  });

  it('should skip nested directories with recursive: false', () => {
    const flat = loadPolicyDirectory(REPO, { recursive: false });
    assert.equal(flat.files.includes('roles/reader.yaml'), false);
  });

  it('should throw on a missing directory', () => {
    assert.throws(() => loadPolicyDirectory(path.join(REPO, 'nope')), {
      code: 'ALX_ERR_LOADER_READ',
      name: 'KerberosLoaderError',
    });
  });
});

describe('loadPolicyFile', () => {
  it('should load a single Kerberos JSON document', () => {
    const { policies } = loadPolicyFile(path.join(REPO, 'document.json'));
    assert.equal(policies[0].resourcePolicy.resource, 'document');
  });

  it('should load a single Cerbos YAML document', () => {
    const { policies } = loadPolicyFile(path.join(REPO, 'roles', 'reader.yaml'));
    assert.equal(policies[0].rolePolicy.role, 'READER');
  });

  it('should load arrays of documents from one JSON file', () => {
    const dir = tempDir();
    const file = path.join(dir, 'all.json');
    const doc = JSON.parse(fs.readFileSync(path.join(REPO, 'document.json'), 'utf8'));
    const derived = JSON.parse(fs.readFileSync(path.join(REPO, 'derived.json'), 'utf8'));
    fs.writeFileSync(file, JSON.stringify([doc, derived]));
    const loaded = loadPolicyFile(file);
    assert.equal(loaded.policies.length, 1);
    assert.equal(loaded.derivedRoles.length, 1);
  });

  it('should report the file for invalid JSON', () => {
    const dir = tempDir();
    const file = path.join(dir, 'broken.json');
    fs.writeFileSync(file, '{ nope');
    assert.throws(
      () => loadPolicyFile(file),
      (error) => {
        assert.equal(error.name, 'KerberosLoaderError');
        assert.equal(error.file, file);
        return true;
      },
    );
  });

  it('should wrap Cerbos importer failures with the file name', () => {
    const dir = tempDir();
    const file = path.join(dir, 'bad.yaml');
    fs.writeFileSync(file, 'apiVersion: api.cerbos.dev/v1\nmystery: 1\n');
    assert.throws(() => loadPolicyFile(file), {
      code: 'ALX_ERR_LOADER_FORMAT',
      message: /bad\.yaml.*Cerbos import failed/,
    });
  });

  it('should reject unrecognized documents', () => {
    const dir = tempDir();
    const file = path.join(dir, 'odd.json');
    fs.writeFileSync(file, JSON.stringify({ something: 'else' }));
    assert.throws(() => loadPolicyFile(file), { code: 'ALX_ERR_LOADER_FORMAT', message: /unrecognized document/ });
  });
});

describe('policy bundles', () => {
  const content = loadPolicyDirectory(REPO);

  it('should stamp a content-addressed version', () => {
    const bundleA = createPolicyBundle(content, { createdAt: null });
    const bundleB = createPolicyBundle(
      { policies: [...content.policies], derivedRoles: [...content.derivedRoles], schemas: { ...content.schemas } },
      { createdAt: null },
    );
    assert.match(bundleA.version, /^[0-9a-f]{64}$/);
    assert.equal(bundleA.version, bundleB.version); // reproducible
    assert.equal('createdAt' in bundleA, false);
    assert.deepEqual(bundleA.counts, { policies: 3, derivedRoles: 1, schemas: Object.keys(content.schemas).length });

    const changed = createPolicyBundle({ policies: content.policies.slice(1), derivedRoles: content.derivedRoles });
    assert.notEqual(changed.version, bundleA.version);
  });

  it('should keep the version independent of key order (canonical hash input)', () => {
    const a = createPolicyBundle({ policies: [{ x: 1, y: 2 }], derivedRoles: [] });
    const b = createPolicyBundle({ policies: [{ y: 2, x: 1 }], derivedRoles: [] });
    assert.equal(a.version, b.version);
  });

  it('should round-trip through write + load with verification', async () => {
    const file = path.join(tempDir(), 'bundle.json');
    const written = writePolicyBundle(file, content);
    const loaded = loadPolicyBundle(file, { codec });
    assert.equal(loaded.version, written.version);
    assert.equal(loaded.createdAt, written.createdAt);
    assert.equal(loaded.policies.length, 3);

    const kerberos = new Kerberos(loaded.policies, loaded.derivedRoles);
    assert.equal(
      await kerberos.isAllowed({
        principal: { id: 'u1', roles: ['USER'] },
        resource: { kind: 'document', id: 'd1', attr: { ownerId: 'u1' } },
        action: 'view',
      }),
      true,
    );
  });

  it('should detect tampered content', () => {
    const file = path.join(tempDir(), 'bundle.json');
    writePolicyBundle(file, content);
    const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    raw.policies.push({ rolePolicy: { role: 'SNEAKY', version: 'default', rules: [] } });
    fs.writeFileSync(file, JSON.stringify(raw));
    assert.throws(() => loadPolicyBundle(file), {
      code: 'ALX_ERR_BUNDLE_INTEGRITY',
      message: /integrity check failed/,
    });
    // verify: false opts out explicitly (and sees the tampered content).
    assert.equal(loadPolicyBundle(file, { verify: false }).policies.length, 4);
  });

  it('should reject non-bundle JSON', () => {
    const file = path.join(tempDir(), 'not-bundle.json');
    fs.writeFileSync(file, JSON.stringify({ policies: [] }));
    assert.throws(() => loadPolicyBundle(file), {
      code: 'ALX_ERR_LOADER_FORMAT',
      message: /not a Kerberos policy bundle/,
    });
  });

  it('should accept an already-parsed bundle object', () => {
    const bundle = createPolicyBundle(content);
    assert.equal(loadPolicyBundle(bundle).version, bundle.version);
  });

  it('should carry the schemas of a directory, and hash them', () => {
    const loaded = loadPolicyDirectory(REPO);
    const bundle = createPolicyBundle(loaded, { createdAt: null });
    assert.equal(bundle.kerberosPolicyBundle, 2);
    assert.equal(bundle.counts.schemas, Object.keys(loaded.schemas).length);
    assert.deepEqual(loadPolicyBundle(bundle).schemas, loaded.schemas);

    const { schemas, ...rest } = bundle;
    const [name] = Object.keys(schemas);
    const changed = { ...rest, schemas: { ...schemas, [name]: {} } };
    assert.throws(() => loadPolicyBundle(changed), { code: 'ALX_ERR_BUNDLE_INTEGRITY' });
    assert.throws(() => loadPolicyBundle(rest), { code: 'ALX_ERR_BUNDLE_INTEGRITY' });
  });

  it('should keep format 1 and its version for a bundle without schemas', () => {
    const { policies, derivedRoles } = loadPolicyDirectory(REPO);
    const bundle = createPolicyBundle({ policies, derivedRoles, schemas: {} });
    assert.equal(bundle.kerberosPolicyBundle, 1);
    assert.equal('schemas' in bundle, false);
    assert.deepEqual(loadPolicyBundle(bundle).schemas, {});
    const smuggled = { ...bundle, schemas: { 'a.json': {} } };
    assert.throws(() => loadPolicyBundle(smuggled), { code: 'ALX_ERR_LOADER_FORMAT' });
    assert.throws(() => loadPolicyBundle({ ...bundle, kerberosPolicyBundle: 3 }), {
      code: 'ALX_ERR_LOADER_FORMAT',
      message: /unknown bundle format 3/,
    });
  });

  it('should refuse a whole bundle of another version with expectedVersion', () => {
    const { policies, derivedRoles } = loadPolicyDirectory(REPO);
    const bundle = createPolicyBundle({ policies, derivedRoles });
    const replaced = createPolicyBundle({ policies: policies.slice(1), derivedRoles });
    const expectedVersion = bundle.version;
    assert.equal(loadPolicyBundle(bundle, { expectedVersion }).version, expectedVersion);
    assert.doesNotThrow(() => loadPolicyBundle(replaced));
    assert.throws(() => loadPolicyBundle(replaced, { expectedVersion }), { code: 'ALX_ERR_BUNDLE_INTEGRITY' });
    // A forged stamp does not help, with `verify: false` either.
    const forged = { ...replaced, version: expectedVersion };
    const lax = { expectedVersion, verify: false };
    assert.throws(() => loadPolicyBundle(forged, lax), { code: 'ALX_ERR_BUNDLE_INTEGRITY' });
  });

  it('should refuse options nobody reads', () => {
    const invalid = { code: 'ALX_ERR_INVALID_OPTION' };
    const bundle = createPolicyBundle({ policies: [] });
    assert.throws(() => loadPolicyBundle(bundle, { expectedversion: bundle.version }), invalid);
    assert.throws(() => loadPolicyBundle(bundle, { verify: 'no' }), invalid);
    assert.throws(() => createPolicyBundle({ policies: [] }, { created: null }), invalid);
    assert.throws(() => loadPolicyDirectory(REPO, { recurse: false }), invalid);
  });

  it('should refuse to bundle deserialized (live) policies', () => {
    const live = loadPolicyDirectory(REPO, { codec });
    assert.throws(() => createPolicyBundle(live), { code: 'ALX_ERR_LOADER_FORMAT', message: /SERIALIZED/ });
  });
});

describe('promises API (async driver)', () => {
  it('should expose the fs.promises-style namespace', () => {
    assert.deepEqual(Object.keys(promises).sort(), [
      'loadPolicyBundle',
      'loadPolicyDirectory',
      'loadPolicyFile',
      'writePolicyBundle',
    ]);
  });

  it('should return exactly what the sync driver returns from loadPolicyDirectory', async () => {
    const syncResult = loadPolicyDirectory(REPO);
    const asyncResult = await promises.loadPolicyDirectory(REPO);
    // Deep equality over the WHOLE result — documents, deterministic file
    // order, and the _schemas map — is the shared-core guarantee: concurrent
    // reads must not be observable in the output.
    assert.deepEqual(asyncResult, syncResult);
  });

  it('should honor options like the sync driver in loadPolicyDirectory', async () => {
    const syncFlat = loadPolicyDirectory(REPO, { recursive: false });
    const asyncFlat = await promises.loadPolicyDirectory(REPO, { recursive: false });
    assert.deepEqual(asyncFlat, syncFlat);
    // A tight concurrency bound changes scheduling, never results.
    const serial = await promises.loadPolicyDirectory(REPO, { concurrency: 1 });
    assert.deepEqual(serial, loadPolicyDirectory(REPO));
  });

  it('should match the sync driver for JSON and YAML in loadPolicyFile', async () => {
    for (const file of ['document.json', 'roles/reader.yaml']) {
      const absolute = path.join(REPO, file);
      assert.deepEqual(await promises.loadPolicyFile(absolute), loadPolicyFile(absolute));
    }
  });

  it('should deserialize with a codec end to end', async () => {
    const { policies, derivedRoles } = await promises.loadPolicyDirectory(REPO, { codec });
    const kerberos = new Kerberos(policies, derivedRoles);
    assert.equal(
      await kerberos.isAllowed({
        principal: { id: 'u1', roles: ['USER'] },
        resource: { kind: 'document', id: 'd1', attr: { ownerId: 'u1' } },
        action: 'view',
      }),
      true,
    );
  });

  it('should round-trip write + load and verify asynchronously', async () => {
    const file = path.join(tempDir(), 'bundle.json');
    const content = loadPolicyDirectory(REPO);
    const written = await promises.writePolicyBundle(file, content, { createdAt: null });
    // Byte-identical artifact to the sync writer.
    const syncFile = path.join(tempDir(), 'sync-bundle.json');
    writePolicyBundle(syncFile, content, { createdAt: null });
    assert.equal(fs.readFileSync(file, 'utf8'), fs.readFileSync(syncFile, 'utf8'));

    const loaded = await promises.loadPolicyBundle(file);
    assert.equal(loaded.version, written.version);
    assert.deepEqual(loaded, loadPolicyBundle(syncFile));
  });

  it('should reject (not throws) with typed errors on failures', async () => {
    await assert.rejects(promises.loadPolicyDirectory(path.join(REPO, 'nope')), {
      code: 'ALX_ERR_LOADER_READ',
      name: 'KerberosLoaderError',
    });
    await assert.rejects(promises.loadPolicyDirectory(REPO, { cerbos: false }), {
      code: 'ALX_ERR_LOADER_FORMAT',
      name: 'KerberosLoaderError',
    });
    await assert.rejects(promises.loadPolicyBundle(path.join(REPO, 'document.json')), {
      code: 'ALX_ERR_LOADER_FORMAT',
      message: /not a Kerberos policy bundle/,
    });

    const file = path.join(tempDir(), 'tampered.json');
    await promises.writePolicyBundle(file, loadPolicyDirectory(REPO));
    const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    raw.policies.push({ rolePolicy: { role: 'SNEAKY', version: 'default', rules: [] } });
    fs.writeFileSync(file, JSON.stringify(raw));
    await assert.rejects(promises.loadPolicyBundle(file), {
      code: 'ALX_ERR_BUNDLE_INTEGRITY',
      message: /integrity check failed/,
    });
  });

  it('should report the offending file on parse errors', async () => {
    const dir = tempDir();
    const file = path.join(dir, 'broken.json');
    fs.writeFileSync(file, '{ nope');
    await assert.rejects(promises.loadPolicyFile(file), (error) => {
      assert.equal(error.name, 'KerberosLoaderError');
      assert.equal(error.file, file);
      return true;
    });
  });
});

describe('writing a bundle', () => {
  const isWindows = process.platform === 'win32';
  const drivers = {
    sync: { write: async (...args) => writePolicyBundle(...args), owner: fs, method: 'renameSync' },
    async: { write: promises.writePolicyBundle, owner: fs.promises, method: 'rename' },
  };
  const input = { policies: [] };

  const oldBundle = () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kerberos-bundle-'));
    const file = path.join(dir, 'bundle.json');
    fs.writeFileSync(file, 'old');
    return { dir, file };
  };

  // Runs `action` as if on `platform`, where the first `failures` renames fail.
  const withBusyFile = async ({ owner, method }, { platform, code, failures }, action) => {
    const rename = owner[method];
    const original = Object.getOwnPropertyDescriptor(process, 'platform');
    let calls = 0;
    owner[method] = (...args) => {
      calls++;
      if (calls > failures) return rename.apply(owner, args);
      throw Object.assign(new Error(`${code}: rename`), { code });
    };
    Object.defineProperty(process, 'platform', { ...original, value: platform });
    try {
      await action();
    } finally {
      Object.defineProperty(process, 'platform', original);
      owner[method] = rename;
    }
    return calls;
  };

  // Another thread, because the synchronous writer blocks this one.
  const holdOpen = (file, holdMs) => {
    const source = `
      const fs = require('node:fs');
      const { parentPort, workerData } = require('node:worker_threads');
      const reader = fs.openSync(workerData.file, 'r');
      parentPort.postMessage('open');
      setTimeout(() => fs.closeSync(reader), workerData.holdMs);
    `;
    const worker = new Worker(source, { eval: true, workerData: { file, holdMs } });
    return { opened: once(worker, 'message'), closed: once(worker, 'exit') };
  };

  for (const [name, driver] of Object.entries(drivers)) {
    const { write } = driver;

    it(`should replace the file and leave nothing behind (${name})`, async () => {
      const { dir, file } = oldBundle();
      await write(file, input);
      assert.equal(loadPolicyBundle(file).policies.length, 0);
      assert.deepEqual(fs.readdirSync(dir), ['bundle.json']);
    });

    // Windows refuses to replace an open file, so there the writer waits.
    it(`should leave the old file whole for whoever has it open (${name})`, { skip: isWindows }, async () => {
      const { file } = oldBundle();
      const reader = fs.openSync(file, 'r');
      await write(file, input);
      assert.equal(fs.readFileSync(reader, 'utf8'), 'old');
      fs.closeSync(reader);
      assert.equal(loadPolicyBundle(file).policies.length, 0);
    });

    it(`should write while another thread reads the file (${name})`, async () => {
      const { dir, file } = oldBundle();
      const { opened, closed } = holdOpen(file, 50);
      await opened;
      await write(file, input);
      await closed;
      assert.equal(loadPolicyBundle(file).policies.length, 0);
      assert.deepEqual(fs.readdirSync(dir), ['bundle.json']);
    });

    it(`should try again while Windows keeps the file busy (${name})`, async () => {
      for (const code of ['EPERM', 'EACCES', 'EBUSY']) {
        const { dir, file } = oldBundle();
        const busy = { platform: 'win32', code, failures: 2 };
        assert.equal(await withBusyFile(driver, busy, () => write(file, input)), 3);
        assert.equal(loadPolicyBundle(file).policies.length, 0);
        assert.deepEqual(fs.readdirSync(dir), ['bundle.json']);
      }
    });

    it(`should keep the old file when it stays busy (${name})`, async () => {
      const { dir, file } = oldBundle();
      const busy = { platform: 'win32', code: 'EPERM', failures: Infinity };
      const calls = await withBusyFile(driver, busy, () =>
        assert.rejects(write(file, input), (error) => {
          assert.equal(error.code, 'ALX_ERR_LOADER_WRITE');
          assert.equal(error.cause.code, 'EPERM');
          return true;
        }),
      );
      assert.equal(calls, 7);
      assert.equal(fs.readFileSync(file, 'utf8'), 'old');
      assert.deepEqual(fs.readdirSync(dir), ['bundle.json']);
    });

    it(`should not try again for another reason or on another system (${name})`, async () => {
      for (const busy of [
        { platform: 'win32', code: 'ENOSPC', failures: Infinity },
        { platform: 'linux', code: 'EPERM', failures: Infinity },
      ]) {
        const { file } = oldBundle();
        const calls = await withBusyFile(driver, busy, () =>
          assert.rejects(write(file, input), { code: 'ALX_ERR_LOADER_WRITE' }),
        );
        assert.equal(calls, 1);
      }
    });

    it(`should report a file that cannot be written (${name})`, async () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kerberos-bundle-'));
      const file = path.join(dir, 'missing', 'bundle.json');
      await assert.rejects(write(file, input), (error) => {
        assert.equal(error.code, 'ALX_ERR_LOADER_WRITE');
        assert.equal(error.cause.code, 'ENOENT');
        assert.equal(error.file, file);
        return true;
      });
    });
  }

  it('should write through a symlink', { skip: process.platform === 'win32' }, () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kerberos-bundle-'));
    const target = path.join(dir, 'real.json');
    const link = path.join(dir, 'link.json');
    fs.writeFileSync(target, 'old', { mode: 0o600 });
    fs.symlinkSync(target, link);
    writePolicyBundle(link, input);
    assert.equal(fs.lstatSync(link).isSymbolicLink(), true);
    assert.equal(loadPolicyBundle(target).policies.length, 0);
    assert.equal(fs.statSync(target).mode & 0o777, 0o600);
  });
});

describe('unreadable directories', { skip: process.platform === 'win32' || process.getuid?.() === 0 }, () => {
  const drivers = { sync: async (...args) => loadPolicyDirectory(...args), async: promises.loadPolicyDirectory };

  for (const [name, load] of Object.entries(drivers)) {
    it(`should not read "no permission" as "no schemas" (${name})`, async () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kerberos-locked-'));
      fs.mkdirSync(path.join(dir, '_schemas'));
      fs.chmodSync(path.join(dir, '_schemas'), 0o000);
      try {
        await assert.rejects(load(dir), (error) => {
          assert.equal(error.code, 'ALX_ERR_LOADER_READ');
          assert.equal(error.cause.code, 'EACCES');
          return true;
        });
      } finally {
        fs.chmodSync(path.join(dir, '_schemas'), 0o700);
      }
    });
  }
});

describe('browser stub', () => {
  it('should throw a clear error from every loader function in browsers', () => {
    const browserLoader = require('../../src/loader/browser.js');
    for (const name of [
      'loadPolicyFile',
      'loadPolicyDirectory',
      'createPolicyBundle',
      'writePolicyBundle',
      'loadPolicyBundle',
    ]) {
      assert.throws(() => browserLoader[name](), { code: 'ALX_ERR_LOADER_READ', message: /not available in browsers/ });
    }
  });

  it('should reject from the promises namespace in browsers', async () => {
    const browserLoader = require('../../src/loader/browser.js');
    for (const name of ['loadPolicyFile', 'loadPolicyDirectory', 'writePolicyBundle', 'loadPolicyBundle']) {
      await assert.rejects(browserLoader.promises[name](), {
        code: 'ALX_ERR_LOADER_READ',
        message: /not available in browsers/,
      });
    }
  });
});
