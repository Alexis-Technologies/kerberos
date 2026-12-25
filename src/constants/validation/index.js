const { parseWithValidation } = require('../../validation/index.js');
const { KerberosPolicyError } = require('../../errors.js');
const { ConstantsJsonSchemas, ConstantsTypeBoxSchemas, ConstantsZodSchemas } = require('../schemas/index.js');

/** Parses constants input with the configured validation backend. */
const parseConstantsShape = (shape, options = {}) => {
  return parseWithValidation(shape, {
    ...options,
    ErrorClass: KerberosPolicyError,
    buildJson: () => ConstantsJsonSchemas.buildShape(),
    buildTypeBox: (t) => ConstantsTypeBoxSchemas.buildShape(t),
    buildZod: (z) => ConstantsZodSchemas.buildShape(z),
  });
};

module.exports = {
  parseConstantsShape,
};
