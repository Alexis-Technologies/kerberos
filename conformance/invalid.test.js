'use strict';

/**
 * Policies BOTH engines must refuse. The rest of the corpus holds documents a
 * PDP loads, so it cannot show that Kerberos accepts one Cerbos rejects — and a
 * DENY rule skipped for a typo is an action allowed. Each directory of
 * `invalid/` is one mistake; its other rule allows everything, so skipping the
 * mistake would allow.
 *
 * Kerberos reads them through the public importer, which refuses what a single
 * document shows; the constructor refuses the rest. With CERBOS_IMAGE set,
 * `cerbos compile` of that image must fail on every directory too.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { promisify } = require('node:util');

const jsep = require('jsep');

const { importCerbosPolicies } = require('../cerbos.js');
const { Kerberos } = require('../index.js');
const { createSafeExprCodec, deserializePolicy } = require('../codec.js');

const run = promisify(execFile);
const codec = createSafeExprCodec({ jsep });

const { CERBOS_IMAGE } = process.env;
const INVALID_DIR = path.join(__dirname, 'invalid');

const EXPECTED = {
  attribute_schema_without_ref: 'ALX_ERR_IMPORT_UNSUPPORTED',
  derived_role_in_two_imports: 'ALX_ERR_DUPLICATE_DERIVED_ROLE',
  derived_role_twice: 'ALX_ERR_IMPORT_UNSUPPORTED',
  effect_typo: 'ALX_ERR_IMPORT_UNSUPPORTED',
  missing_import: 'ALX_ERR_UNRESOLVED_DERIVED_ROLE',
  no_definitions: 'ALX_ERR_INVALID_POLICY',
  output_without_branch: 'ALX_ERR_INVALID_POLICY',
  reaches_nobody: 'ALX_ERR_IMPORT_UNSUPPORTED',
  role_key_typo: 'ALX_ERR_IMPORT_UNSUPPORTED',
  same_kind_twice: 'ALX_ERR_DUPLICATE_POLICY',
  unknown_condition_operator: 'ALX_ERR_IMPORT_UNSUPPORTED',
  unknown_derived_role: 'ALX_ERR_UNRESOLVED_DERIVED_ROLE',
  unknown_function: 'ALX_ERR_IMPORT_UNSUPPORTED',
  unknown_operator_beside_known: 'ALX_ERR_IMPORT_UNSUPPORTED',
};

const load = (dir) => {
  const texts = fs
    .readdirSync(dir)
    .sort()
    .map((file) => fs.readFileSync(path.join(dir, file), 'utf8'));
  const { policies, derivedRoles } = importCerbosPolicies(texts);
  const compile = (document) => deserializePolicy(document, codec);
  return new Kerberos(policies.map(compile), derivedRoles.map(compile));
};

const compileWithCerbos = async (dir) => {
  const args = ['run', '--rm', '-v', `${dir}:/policies:ro`, CERBOS_IMAGE, 'compile', '--skip-tests', '/policies'];
  const result = await run('docker', args).catch((error) => error);
  return { code: result.code ?? 0, output: `${result.stdout}${result.stderr}` };
};

describe('Cerbos conformance — policies both engines refuse', () => {
  it('should have an expectation for every directory', () => {
    assert.deepEqual(fs.readdirSync(INVALID_DIR).sort(), Object.keys(EXPECTED));
  });

  for (const [name, code] of Object.entries(EXPECTED)) {
    const dir = path.join(INVALID_DIR, name);

    it(`should refuse ${name}`, () => {
      assert.throws(() => load(dir), { code });
    });

    it(`should agree with Cerbos on ${name}`, { skip: CERBOS_IMAGE ? false : 'CERBOS_IMAGE is not set' }, async () => {
      const { code: exitCode, output } = await compileWithCerbos(dir);
      // 3 is "failed to compile"; 125 and above are docker's own failures.
      assert.equal(exitCode, 3, output);
    });
  }
});
