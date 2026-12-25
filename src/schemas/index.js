const { KerberosConfigError } = require('../errors.js');
const { ARGUMENTS, DOCUMENTS, DOCUMENT_ENTITIES, META, POLICIES, RELATION_ENTITIES } = require('./definitions.js');

const capitalize = (name) => name[0].toUpperCase() + name.slice(1);

/** Schemas by name; the entities are what their definitions refer to. */
const buildSchemas = (Model, definitions, suffix, entities = {}) => {
  const all = new Map(Object.entries(entities));
  for (const name of Object.keys(definitions)) all.set(`${capitalize(name)}${suffix}`, definitions[name]);
  const model = new Model({}, all);
  const schemas = {};
  for (const name of Object.keys(definitions)) schemas[name] = model.entities.get(`${capitalize(name)}${suffix}`);
  return schemas;
};

/**
 * The shapes of the package as metaschema schemas, for what the engine cannot
 * check on its own: documents before they are stored, the body of an endpoint,
 * a policy editor. metaschema is passed in, the package does not depend on it.
 */
const createSchemas = (metaschema) => {
  if (typeof metaschema?.Model !== 'function' || typeof metaschema.Schema !== 'function') {
    throw new KerberosConfigError('createSchemas() expects the @alexify/metaschema module (4.0 or later)');
  }
  const { Model, Schema } = metaschema;
  return {
    args: buildSchemas(Model, ARGUMENTS, 'Args'),
    documents: buildSchemas(Model, DOCUMENTS, 'Document', { ...DOCUMENT_ENTITIES, ...RELATION_ENTITIES }),
    policies: buildSchemas(Model, POLICIES, '', RELATION_ENTITIES),
    meta: new Schema('DecisionMeta', META),
  };
};

module.exports = { createSchemas };
