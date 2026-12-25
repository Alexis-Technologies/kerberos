const { parseWithValidation } = require('../../validation/index.js');
const { KerberosRelationsError } = require('../../errors.js');
const { RelationsJsonSchemas, RelationsTypeBoxSchemas, RelationsZodSchemas } = require('../schemas/index.js');

/** Parses a relation schema input with the configured validation backend. */
const parseRelationSchemaShape = (shape, options = {}) => {
  return parseWithValidation(shape, {
    ...options,
    ErrorClass: KerberosRelationsError,
    buildJson: () => RelationsJsonSchemas.buildShape(),
    buildTypeBox: (t) => RelationsTypeBoxSchemas.buildShape(t),
    buildZod: (z) => RelationsZodSchemas.buildShape(z),
  });
};

module.exports = {
  parseRelationSchemaShape,
};
