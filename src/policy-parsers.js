const { Conditions } = require('./conditions/index.js');
const { Constants } = require('./constants/index.js');
const { Outputs } = require('./outputs/index.js');
const { Variables } = require('./variables/index.js');

/**
 * Shared DSL building-block parsers used by every policy class
 * (ResourcePolicy / PrincipalPolicy / RolePolicy / DerivedRoles): an instance
 * stays as it is, a shape becomes one.
 */

const parseConstants = (constants) => {
  return constants instanceof Constants ? constants : new Constants(constants);
};

const parseVariables = (variables) => {
  return variables instanceof Variables ? variables : new Variables(variables);
};

const parseConditions = (conditions) => {
  if (!conditions) return undefined;
  return conditions instanceof Conditions ? conditions : new Conditions(conditions);
};

const parseOutputs = (outputs) => {
  if (!outputs) return undefined;
  return outputs instanceof Outputs ? outputs : new Outputs(outputs);
};

module.exports = {
  parseConditions,
  parseConstants,
  parseOutputs,
  parseVariables,
};
