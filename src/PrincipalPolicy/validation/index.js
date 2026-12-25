const { parseWithValidation } = require('../../validation');
const { KerberosPolicyError } = require('../../errors.js');
const { PrincipalPolicyJsonSchemas, PrincipalPolicyTypeBoxSchemas, PrincipalPolicyZodSchemas } = require('../schemas');

function parsePrincipalPolicyShape(shape, options = {}) {
  return parseWithValidation(shape, {
    ...options,
    ErrorClass: KerberosPolicyError,
    buildJson: () => PrincipalPolicyJsonSchemas.buildShape(),
    buildTypeBox: (t) => PrincipalPolicyTypeBoxSchemas.buildShape(t),
    buildZod: (z) => PrincipalPolicyZodSchemas.buildShape(z),
  });
}

module.exports = {
  parsePrincipalPolicyShape,
};
