const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const esbuild = require('esbuild');

// What a bundler puts into a browser build. The parts live in subpaths so that
// an application pays only for those it imports: one `require` in the wrong
// place would bring a part back for everybody.

const ROOT = path.join(__dirname, '..', '..');
const PARTS = /^src\/(?:caching\/(?!expr-value)|planning\/(?!plan-kind)|schemas\/|telemetry|logging|cerbos\/|loader\/)/;

const bundle = async (contents) => {
  const { metafile, outputFiles } = await esbuild.build({
    stdin: { contents, resolveDir: ROOT, loader: 'js' },
    bundle: true,
    minify: true,
    format: 'esm',
    platform: 'browser',
    conditions: ['browser'],
    metafile: true,
    write: false,
    absWorkingDir: ROOT,
    outdir: 'unused',
    logLevel: 'silent',
  });
  return { inputs: Object.keys(metafile.inputs), code: outputFiles[0].text };
};

const partsOf = ({ inputs }) => inputs.filter((file) => PARTS.test(file));

describe('browser bundles', () => {
  for (const entry of ['browser.js', 'relations.js', 'tests.js']) {
    it(`should keep every part out of ${entry}`, async () => {
      assert.deepEqual(partsOf(await bundle(`export * from './${entry}'`)), []);
    });
  }

  it('should bring a part only with its subpath', async () => {
    const modules = {
      planning: 'src/planning/planner.js',
      caching: 'src/caching/policy-cache.js',
      codec: 'src/caching/codec.js',
      telemetry: 'src/telemetry.js',
      logging: 'src/logging.js',
    };
    for (const [subpath, file] of Object.entries(modules)) {
      const { inputs } = await bundle(`export * from './browser.js'; export * as part from './${subpath}.js'`);
      assert.ok(inputs.includes(file), subpath);
    }
    const caching = await bundle(`export * from './caching.js'`);
    assert.ok(!caching.inputs.includes('src/caching/codec.js'), 'the cache does not bring the codec');
  });

  it('should share the modules of the entries and work together', async () => {
    const source = `
      import { Kerberos } from './browser.js';
      import { createPolicyCache } from './caching.js';
      import { createSafeExprCodec, deserializePolicy } from './codec.js';
      import { createLogger } from './logging.js';
      import { planner } from './planning.js';
      import { createTelemetry } from './telemetry.js';
      import jsep from 'jsep';
      const entries = [];
      const codec = createSafeExprCodec({ jsep });
      const condition = { match: { $expr: 'R.attr.ownerId === P.id' } };
      const rules = [{ actions: ['view'], effect: 'EFFECT_ALLOW', roles: ['USER'], condition }];
      const document = { resourcePolicy: { resource: 'doc', version: 'default', rules } };
      const kerberos = new Kerberos([], [], {
        planner,
        cache: createPolicyCache(new Map([['resource:doc:default:', document]]), { codec }),
        logger: createLogger({ info: (entry) => entries.push(entry), debug() {} }),
        telemetry: createTelemetry({}),
      });
      const principal = { id: 'sally', roles: ['USER'] };
      const resource = { id: 'd1', kind: 'doc', attr: { ownerId: 'sally' } };
      const allowed = await kerberos.isAllowed({ principal, resource, action: 'view' });
      const plan = await kerberos.planResources({ principal, resource: { kind: 'doc' }, action: 'view' });
      export const result = { allowed, filter: plan.filter.kind, entries: entries.length, deserializePolicy };
    `;
    const { code } = await bundle(source);
    const { result } = await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`);
    assert.equal(result.allowed, true);
    assert.equal(result.filter, 'KIND_CONDITIONAL');
    assert.equal(result.entries, 2);
  });
});
