const { parseWithValidation } = require('../../validation');
const { KerberosPolicyError } = require('../../errors.js');
const { RolePolicyJsonSchemas, RolePolicyTypeBoxSchemas, RolePolicyZodSchemas } = require('../schemas');

function parseRolePolicyShape(shape, options = {}) {
  return parseWithValidation(shape, {
    ...options,
    ErrorClass: KerberosPolicyError,
    buildJson: () => RolePolicyJsonSchemas.buildShape(),
    buildTypeBox: (t) => RolePolicyTypeBoxSchemas.buildShape(t),
    buildZod: (z) => RolePolicyZodSchemas.buildShape(z),
  });
}

module.exports = {
  parseRolePolicyShape,
};
