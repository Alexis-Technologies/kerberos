const { parseWithValidation } = require('../../validation/index.js');
const { KerberosPolicyError } = require('../../errors.js');
const {
  ResourcePolicyJsonSchemas,
  ResourcePolicyTypeBoxSchemas,
  ResourcePolicyZodSchemas,
} = require('../schemas/index.js');

/** Parses resource policy input with the configured validation backend. */
const parseResourcePolicyShape = (shape, options = {}) => {
  return parseWithValidation(shape, {
    ...options,
    ErrorClass: KerberosPolicyError,
    buildJson: () => ResourcePolicyJsonSchemas.buildShape(),
    buildTypeBox: (t) => ResourcePolicyTypeBoxSchemas.buildShape(t),
    buildZod: (z) => ResourcePolicyZodSchemas.buildShape(z),
  });
};

module.exports = {
  parseResourcePolicyShape,
};
