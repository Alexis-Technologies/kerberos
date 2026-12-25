const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const CODE = /ALX_ERR_[A-Z_]+/g;
const BARE_ERROR = /\bnew (?:Error|TypeError|RangeError|SyntaxError)\(/;

const sourceFiles = (dir) => {
  const files = [];
  for (const entry of fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })) {
    const name = `${dir}/${entry.name}`;
    if (entry.isDirectory()) files.push(...sourceFiles(name));
    else if (name.endsWith('.js')) files.push(name);
  }
  return files;
};

const codesIn = (files) => {
  const codes = new Set();
  for (const file of files) {
    for (const code of fs.readFileSync(path.join(ROOT, file), 'utf8').match(CODE) ?? []) codes.add(code);
  }
  return [...codes].sort();
};

const SOURCES = sourceFiles('src');
const DECLARATIONS = ['index.d.ts', 'cerbos.d.ts', 'loader.d.ts'];

describe('error codes', () => {
  it('should declare every code the source throws', () => {
    assert.deepEqual(codesIn(DECLARATIONS), codesIn(SOURCES));
  });

  it('should document every code the source throws', () => {
    assert.deepEqual(codesIn(['docs/api/errors.md']), codesIn(SOURCES));
  });

  it('should never throw an error without a class of the package', () => {
    const offenders = [];
    for (const file of SOURCES) {
      const lines = fs.readFileSync(path.join(ROOT, file), 'utf8').split('\n');
      for (let i = 0; i < lines.length; i++) {
        if (BARE_ERROR.test(lines[i])) offenders.push(`${file}:${i + 1}`);
      }
    }
    assert.deepEqual(offenders, []);
  });
});

describe('error classes', () => {
  const classes = { ...require('../../index.js'), ...require('../../cerbos.js'), ...require('../../loader.js') };
  const names = Object.keys(classes).filter((name) => /^Kerberos\w+Error$/.test(name));

  it('should cover every exported error class', () => {
    assert.equal(names.length, 10);
  });

  for (const name of names) {
    it(`should give ${name} a default code, its name, the cause and the details`, () => {
      const cause = new Error('underneath');
      const error = new classes[name]('message', { cause, details: { a: 1 } });
      assert.ok(error instanceof Error);
      assert.equal(error.name, name);
      assert.equal(error.message, 'message');
      assert.match(error.code, /^ALX_ERR_[A-Z_]+$/);
      assert.equal(error.cause, cause);
      assert.deepEqual(error.details, { a: 1 });
      assert.equal('cause' in new classes[name]('message'), false);
    });
  }

  it('should keep a wrong option a TypeError', () => {
    assert.ok(new classes.KerberosConfigError('message') instanceof TypeError);
  });
});
