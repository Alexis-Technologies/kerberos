const { parseWithValidation } = require('../../validation/index.js');
const { KerberosPolicyError } = require('../../errors.js');
const { ConditionsJsonSchemas, ConditionsTypeBoxSchemas, ConditionsZodSchemas } = require('../schemas/index.js');

/** Parses condition input with the configured validation backend. */
const parseConditionsShape = (shape, options = {}) => {
  return parseWithValidation(shape, {
    ...options,
    ErrorClass: KerberosPolicyError,
    buildJson: () => ConditionsJsonSchemas.buildShape(),
    buildTypeBox: (t) => ConditionsTypeBoxSchemas.buildShape(t),
    buildZod: (z) => ConditionsZodSchemas.buildShape(z),
  });
};

module.exports = {
  parseConditionsShape,
};
