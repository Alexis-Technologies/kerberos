const { Conditions } = require('./conditions/index.js');
const { Constants } = require('./constants/index.js');
const { Outputs } = require('./outputs/index.js');
const { Variables } = require('./variables/index.js');

/**
 * Shared DSL building-block parsers used by every policy class
 * (ResourcePolicy / PrincipalPolicy / RolePolicy / DerivedRoles). Each policy
 * class exposes thin static wrappers around these for API compatibility.
 */

const parseConstants = (constants, options = {}) => {
  return constants instanceof Constants ? constants : new Constants(constants, options);
};

const parseVariables = (variables, options = {}) => {
  return variables instanceof Variables ? variables : new Variables(variables, options);
};

const parseConditions = (conditions, options = {}) => {
  if (!conditions) return undefined;
  return conditions instanceof Conditions ? conditions : new Conditions(conditions, options);
};

const parseOutputs = (outputs, options = {}) => {
  if (!outputs) return undefined;
  return outputs instanceof Outputs ? outputs : new Outputs(outputs, options);
};

module.exports = {
  parseConditions,
  parseConstants,
  parseOutputs,
  parseVariables,
};
