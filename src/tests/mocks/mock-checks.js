/** The shape of principal and resource fixtures. */

const { KerberosValidationError } = require('../../errors.js');
const { isRecord } = require('../../options.js');
const { assertPrincipal, assertResource } = require('../../request-checks.js');

const refuse = (message) => {
  throw new KerberosValidationError(message);
};

const labelOf = (shape, what) => {
  if (!isRecord(shape) || typeof shape.name !== 'string') refuse(`Invalid ${what} mock: "name" must be a string`);
  return `Invalid ${what} mock "${shape.name}"`;
};

const assertPrincipalMock = (shape) => assertPrincipal(shape, labelOf(shape, 'principal'), '');

const assertResourceMock = (shape) => assertResource(shape, labelOf(shape, 'resource'), '');

/** A list of mocks, or fixtures by name, which the constructor of a mock checks one by one. */
const assertMocks = (mocks, Mock, what) => {
  if (isRecord(mocks)) return;
  if (!Array.isArray(mocks)) {
    refuse(`Invalid ${what}: expected a list of ${Mock.name} or an object of fixtures by name`);
  }
  for (const mock of mocks) if (!(mock instanceof Mock)) refuse(`Invalid ${what}: expected a list of ${Mock.name}`);
};

module.exports = { assertMocks, assertPrincipalMock, assertResourceMock };
