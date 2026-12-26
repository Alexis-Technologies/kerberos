const { Kerberos } = require('../kerberos.js');
const { KerberosTest } = require('./kerberos-test.js');
const { ResourcesMock, PrincipalsMock } = require('./mocks/index.js');
const { KerberosConfigError } = require('../errors.js');
const { assertTestGroups } = require('./test-checks.js');

const invalidArgument = (message) => new KerberosConfigError(message, { code: 'ALX_ERR_INVALID_ARGUMENT' });

/**
 * Runner for grouped KerberosTest policies.
 */
class KerberosTests {
  static parseTests(tests, kerberos) {
    const parsedTests = [];
    for (const test of tests) {
      parsedTests.push(test instanceof KerberosTest ? test : new KerberosTest(test, kerberos));
    }
    return parsedTests;
  }

  static buildPrincipalsMock(principals) {
    return principals instanceof PrincipalsMock ? principals : new PrincipalsMock(principals);
  }

  static buildResourcesMock(resources) {
    return resources instanceof ResourcesMock ? resources : new ResourcesMock(resources);
  }

  #kerberos = null;

  #policyGroups = [];

  constructor(kerberos, policies) {
    if (!kerberos || !(kerberos instanceof Kerberos)) throw invalidArgument('Kerberos instance is required');
    this.#kerberos = kerberos;
    assertTestGroups(policies);
    for (const policy of policies) {
      this.#policyGroups.push({
        policy,
        tests: KerberosTests.parseTests(policy.tests, kerberos),
        principals: KerberosTests.buildPrincipalsMock(policy.principals),
        resources: KerberosTests.buildResourcesMock(policy.resources),
      });
    }
  }

  /** Registers grouped tests in the provided test runtime. */
  run({ effectAsBoolean = false }, { describe, it, assert }) {
    for (const { policy, tests, principals, resources } of this.#policyGroups) {
      describe(policy.name, () => {
        for (const test of tests) {
          test.run(
            {
              kerberos: this.#kerberos,
              principals: [principals],
              resources: [resources],
              effectAsBoolean,
            },
            { describe, it, assert },
          );
        }
      });
    }
  }
}

module.exports = { KerberosTests };
