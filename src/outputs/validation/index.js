const { parseWithValidation } = require('../../validation/index.js');
const { KerberosPolicyError } = require('../../errors.js');
const { OutputsJsonSchemas, OutputsTypeBoxSchemas, OutputsZodSchemas } = require('../schemas/index.js');

/** Parses outputs input with the configured validation backend. */
const parseOutputsShape = (shape, options = {}) => {
  return parseWithValidation(shape, {
    ...options,
    ErrorClass: KerberosPolicyError,
    buildJson: () => OutputsJsonSchemas.buildShape(),
    buildTypeBox: (t) => OutputsTypeBoxSchemas.buildShape(t),
    buildZod: (z) => OutputsZodSchemas.buildShape(z),
  });
};

module.exports = {
  parseOutputsShape,
};
