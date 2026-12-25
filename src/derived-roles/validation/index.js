const { parseWithValidation } = require('../../validation/index.js');
const { KerberosPolicyError } = require('../../errors.js');
const { DerivedRolesJsonSchemas, DerivedRolesTypeBoxSchemas, DerivedRolesZodSchemas } = require('../schemas/index.js');

/** Parses derived roles input with the configured validation backend. */
const parseDerivedRolesShape = (shape, options = {}) => {
  return parseWithValidation(shape, {
    ...options,
    ErrorClass: KerberosPolicyError,
    buildJson: () => DerivedRolesJsonSchemas.buildShape(),
    buildTypeBox: (t) => DerivedRolesTypeBoxSchemas.buildShape(t),
    buildZod: (z) => DerivedRolesZodSchemas.buildShape(z),
  });
};

module.exports = {
  parseDerivedRolesShape,
};
