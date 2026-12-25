/**
 * The shape of the request arguments when no validation backend is configured.
 * It covers what the engine reads: a wrong shape would otherwise surface as a
 * `TypeError` from the middle of an evaluation, or be iterated as something it
 * is not (`roles: 'ADMIN'` is five one-letter roles).
 */

const { KerberosValidationError } = require('./errors.js');
const { describeIssues } = require('./error-tools.js');

const isRecord = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

const refuse = (label, path, message) => {
  const details = [{ path, message }];
  throw new KerberosValidationError(`${label}: ${describeIssues(details)}`, { details });
};

const assertArgs = (args, label) => {
  if (!isRecord(args)) refuse(label, '', 'must be an object');
};

const assertPrincipal = (principal, label) => {
  if (!isRecord(principal)) refuse(label, '/principal', 'must be an object');
  if (typeof principal.id !== 'string') refuse(label, '/principal/id', 'must be a string');
  const { roles } = principal;
  if (roles !== undefined && !Array.isArray(roles)) refuse(label, '/principal/roles', 'must be an array');
};

const assertResource = (resource, label, path) => {
  if (!isRecord(resource)) refuse(label, path, 'must be an object');
  if (typeof resource.kind !== 'string') refuse(label, `${path}/kind`, 'must be a string');
};

const assertIsAllowedArgs = (args, label) => {
  assertArgs(args, label);
  assertPrincipal(args.principal, label);
  assertResource(args.resource, label, '/resource');
  if (typeof args.action !== 'string') refuse(label, '/action', 'must be a string');
};

const assertCheckResourcesArgs = (args, label) => {
  assertArgs(args, label);
  assertPrincipal(args.principal, label);
  if (!Array.isArray(args.resources)) refuse(label, '/resources', 'must be an array');
  for (let i = 0; i < args.resources.length; i++) {
    const path = `/resources/${i}`;
    const entry = args.resources[i];
    if (!isRecord(entry)) refuse(label, path, 'must be an object');
    assertResource(entry.resource, label, `${path}/resource`);
    if (!Array.isArray(entry.actions)) refuse(label, `${path}/actions`, 'must be an array');
  }
};

const assertPlanResourcesArgs = (args, label) => {
  assertArgs(args, label);
  assertPrincipal(args.principal, label);
  assertResource(args.resource, label, '/resource');
};

module.exports = { assertCheckResourcesArgs, assertIsAllowedArgs, assertPlanResourcesArgs };
