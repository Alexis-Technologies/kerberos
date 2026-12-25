/**
 * The shape of request arguments. A wrong one would otherwise surface as a
 * `TypeError` from the middle of an evaluation, or be read as something it is
 * not (`roles: 'ADMIN'` is five one-letter roles). `null` in an optional field
 * means that it is not set. Unknown fields are left alone: the request is an
 * object of the caller.
 */

const { describeIssues } = require('./error-tools.js');
const { KerberosValidationError } = require('./errors.js');
const { isAbsent, isRecord } = require('./options.js');
const { SCOPE_EXPECTED, isScope } = require('./shape-checks.js');

const refuse = (label, path, message) => {
  const details = [{ path, message }];
  throw new KerberosValidationError(`${label}: ${describeIssues(details)}`, { details });
};

const assertRecord = (value, label, path) => {
  if (!isRecord(value)) refuse(label, path, 'must be an object');
};

const assertText = (value, label, path) => {
  if (typeof value !== 'string') refuse(label, path, 'must be a string');
};

/** A non-empty list of strings. */
const assertTexts = (list, label, path) => {
  if (!Array.isArray(list) || list.length === 0) refuse(label, path, 'must be a non-empty array');
  for (let i = 0; i < list.length; i++) {
    if (typeof list[i] !== 'string') refuse(label, `${path}/${i}`, 'must be a string');
  }
};

/** The optional fields a principal and a resource share. */
const assertSelectors = ({ policyVersion, scope, attr }, label, path) => {
  if (!isAbsent(policyVersion) && typeof policyVersion !== 'string') {
    refuse(label, `${path}/policyVersion`, 'must be a string');
  }
  if (!isAbsent(scope) && !isScope(scope)) refuse(label, `${path}/scope`, SCOPE_EXPECTED);
  if (!isAbsent(attr) && !isRecord(attr)) refuse(label, `${path}/attr`, 'must be an object');
};

const assertPrincipal = (principal, label, path) => {
  assertRecord(principal, label, path);
  if (typeof principal.id !== 'string') refuse(label, `${path}/id`, 'must be a string');
  assertTexts(principal.roles, label, `${path}/roles`);
  assertSelectors(principal, label, path);
};

/** A plan is about a kind of resources, so its resource needs no `id`. */
const assertKind = (resource, label, path) => {
  assertRecord(resource, label, path);
  if (typeof resource.kind !== 'string') refuse(label, `${path}/kind`, 'must be a string');
  assertSelectors(resource, label, path);
};

const assertResource = (resource, label, path) => {
  assertKind(resource, label, path);
  if (typeof resource.id !== 'string') refuse(label, `${path}/id`, 'must be a string');
};

/** What every method takes besides the resources. */
const assertCommon = (args, label) => {
  assertRecord(args, label, '');
  const { includeMeta, principal, reqId } = args;
  assertPrincipal(principal, label, '/principal');
  if (!isAbsent(reqId)) assertText(reqId, label, '/reqId');
  if (!isAbsent(includeMeta) && typeof includeMeta !== 'boolean') refuse(label, '/includeMeta', 'must be a boolean');
};

const assertIsAllowedArgs = (args, label = 'Invalid isAllowed arguments') => {
  assertCommon(args, label);
  assertResource(args.resource, label, '/resource');
  assertText(args.action, label, '/action');
};

const assertCheckResourcesArgs = (args, label = 'Invalid checkResources arguments') => {
  assertCommon(args, label);
  const { resources } = args;
  if (!Array.isArray(resources) || resources.length === 0) refuse(label, '/resources', 'must be a non-empty array');
  for (let i = 0; i < resources.length; i++) {
    const path = `/resources/${i}`;
    const entry = resources[i];
    assertRecord(entry, label, path);
    assertResource(entry.resource, label, `${path}/resource`);
    assertTexts(entry.actions, label, `${path}/actions`);
  }
};

/** One resource of a batch with what is common to all, as conditions see it. */
const assertRequest = (request, label = 'Invalid request') => {
  assertCommon(request, label);
  assertResource(request.resource, label, '/resource');
  assertTexts(request.actions, label, '/actions');
  if (!isAbsent(request.callId)) assertText(request.callId, label, '/callId');
};

/** Which of `action` and `actions` is given is checked where the plan reads them. */
const assertPlanResourcesArgs = (args, label = 'Invalid planResources arguments') => {
  assertCommon(args, label);
  assertKind(args.resource, label, '/resource');
  if (!isAbsent(args.action)) assertText(args.action, label, '/action');
  if (!isAbsent(args.actions)) assertTexts(args.actions, label, '/actions');
};

module.exports = {
  assertCheckResourcesArgs,
  assertIsAllowedArgs,
  assertPlanResourcesArgs,
  assertPrincipal,
  assertRequest,
  assertResource,
};
