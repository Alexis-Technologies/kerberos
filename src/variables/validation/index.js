const { parseWithValidation } = require('../../validation/index.js');
const { KerberosPolicyError } = require('../../errors.js');
const { VariablesJsonSchemas, VariablesTypeBoxSchemas, VariablesZodSchemas } = require('../schemas/index.js');

/** Parses variables input with the configured validation backend. */
const parseVariablesShape = (shape, options = {}) => {
  return parseWithValidation(shape, {
    ...options,
    ErrorClass: KerberosPolicyError,
    buildJson: () => VariablesJsonSchemas.buildShape(),
    buildTypeBox: (t) => VariablesTypeBoxSchemas.buildShape(t),
    buildZod: (z) => VariablesZodSchemas.buildShape(z),
  });
};

module.exports = {
  parseVariablesShape,
};
