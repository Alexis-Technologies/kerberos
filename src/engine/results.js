/** Evaluation results and the shapes made of them. Pure functions. */

const { evaluateDecisionLayer } = require('../decision.js');
const { errorIdentity } = require('../error-tools.js');
const { getOwn, setOwn } = require('../own-property.js');
const { DEFAULT_VERSION, Effect } = require('../schemas/index.js');
const { normalizeScope } = require('./scopes.js');

const emptyResult = () => ({
  effects: new Map(),
  outputs: new Map(),
  meta: { actions: {}, effectiveDerivedRoles: [] },
});

/** Every action denied for one reason that is not a policy decision. */
const denyAll = (actions, reason) => {
  const result = emptyResult();
  for (const action of actions) {
    result.effects.set(action, Effect.Deny);
    setOwn(result.meta.actions, action, { ...reason });
  }
  return result;
};

/**
 * The fail-closed result of an evaluation that threw. The reason sets an outage
 * apart from a policy DENY in the audit log and the decision stream.
 */
const failedResult = (actions, error) => denyAll(actions, { reason: 'evaluation-error', ...errorIdentity(error) });

/** `schemas.enforcement: 'reject'`: the failures ride the result, as in Cerbos. */
const invalidAttributesResult = (actions, trace, validationErrors) => {
  const result = denyAll(actions, { reason: 'invalid-attributes' });
  if (trace) result.meta.resolution = trace;
  result.validationErrors = validationErrors;
  return result;
};

const copyDecision = (from, action, to) => {
  if (!from.effects.has(action)) return false;
  to.effects.set(action, from.effects.get(action));
  const meta = getOwn(from.meta.actions, action);
  if (meta) setOwn(to.meta.actions, action, meta);
  return true;
};

const copyOutputs = (from, to) => {
  for (const entry of from.outputs) to.outputs.set(entry[0], entry[1]);
};

/**
 * Principal policies along the principal's scope chain. The first policy whose
 * rules decide an action settles it for good: resource and role policies are
 * not asked. A rule whose condition fails decides nothing.
 */
const evaluatePrincipalChain = (chain, req) => {
  const decided = emptyResult();
  let remaining = req.actions;
  for (const { policy } of chain) {
    if (remaining.length === 0) break;
    const result = policy.check(remaining === req.actions ? req : { ...req, actions: remaining });
    copyOutputs(result, decided);
    const next = [];
    for (const action of remaining) if (!copyDecision(result, action, decided)) next.push(action);
    remaining = next;
  }
  return decided;
};

/** The request reduced to the actions nobody decided yet; `null` when there are none. */
const withUndecided = (req, { effects }) => {
  if (effects.size === 0) return req;
  const actions = [];
  for (const action of req.actions) if (!effects.has(action)) actions.push(action);
  return actions.length === 0 ? null : { ...req, actions };
};

/**
 * Walks the scopes for the actions principal policies left open and joins both
 * parts. `scopes` is `null` when nothing was left.
 */
const completeResult = (req, layerReq, { principalResult, scopes, trace, validationErrors }) => {
  const isTraced = trace !== null;
  const layerResult =
    scopes === null
      ? emptyResult()
      : evaluateDecisionLayer({
          req: layerReq,
          scopes,
          settleDerivedRoles: isTraced,
          collectDerivedRoles: isTraced,
        });
  const result = emptyResult();
  copyOutputs(principalResult, result);
  copyOutputs(layerResult, result);
  for (const action of req.actions) {
    if (copyDecision(principalResult, action, result) || copyDecision(layerResult, action, result)) continue;
    // No source decided: the default DENY.
    result.effects.set(action, Effect.Deny);
    if (isTraced) setOwn(result.meta.actions, action, { reason: 'policy-miss' });
  }
  result.meta.effectiveDerivedRoles = layerResult.meta.effectiveDerivedRoles;
  if (isTraced) result.meta.resolution = trace;
  if (validationErrors !== null && validationErrors.length > 0) result.validationErrors = validationErrors;
  return result;
};

/** The effects of a result as the response has them: strings, or booleans on request. */
const responseActions = (effects, effectAsBoolean) => {
  const actions = {};
  for (const entry of effects) {
    setOwn(actions, entry[0], effectAsBoolean ? entry[1] === Effect.Allow : entry[1]);
  }
  return actions;
};

const responseResource = ({ id, kind, policyVersion, scope }) => {
  const resource = { id, kind };
  if (policyVersion) resource.policyVersion = policyVersion;
  const normalizedScope = normalizeScope(scope);
  if (normalizedScope) resource.scope = normalizedScope;
  return resource;
};

/** One entry of a `checkResources` response. */
const responseEntry = (resource, result, { effectAsBoolean, includeMeta }) => {
  const entry = {
    resource: responseResource(resource),
    actions: responseActions(result.effects, effectAsBoolean),
    outputs: [...result.outputs.values()],
  };
  // Facts about the request, not debugging metadata: not gated on includeMeta.
  if (result.validationErrors?.length) entry.validationErrors = result.validationErrors;
  if (includeMeta) entry.meta = result.meta;
  return entry;
};

/**
 * The response of a `checkResources` call that failed as a whole: one denied
 * entry per resource, since callers read results by position. The arguments may
 * be what failed, so nothing about them is taken for granted.
 */
const deniedEntries = (args, effectAsBoolean) => {
  const entries = [];
  const resources = Array.isArray(args?.resources) ? args.resources : [];
  for (const entry of resources) {
    const { resource, actions } = entry ?? {};
    if (typeof resource?.id !== 'string' || typeof resource.kind !== 'string') continue;
    const effects = new Map();
    for (const action of Array.isArray(actions) ? actions : []) {
      if (typeof action === 'string') effects.set(action, Effect.Deny);
    }
    entries.push({
      resource: responseResource(resource),
      actions: responseActions(effects, effectAsBoolean),
      outputs: [],
    });
  }
  return entries;
};

/** A `planResources` response; echoes the form of the request (`action` or `actions`), as Cerbos does. */
const planResponse = ({ callId, reqId, resource, action, actions, condition }) => {
  const response = { kerberosCallId: callId };
  if (reqId) response.reqId = reqId;
  if (action !== undefined) response.action = action;
  else if (actions !== undefined) response.actions = actions;
  response.resourceKind = resource?.kind;
  response.policyVersion = resource?.policyVersion ?? DEFAULT_VERSION;
  // oxlint-disable-next-line no-restricted-properties -- the field of a plan, not the array method
  response.filter = condition;
  return response;
};

/** What `afterResource` hooks see of a result. Frozen: a hook observes, it does not edit the response. */
const hookView = ({ effects, outputs, meta, validationErrors }) => {
  const view = { actions: Object.freeze(responseActions(effects, false)), outputs: [...outputs.values()] };
  if (validationErrors?.length) view.validationErrors = validationErrors;
  if (meta) view.meta = meta;
  return Object.freeze(view);
};

const failedHookView = (actions, error) => {
  const { effects } = failedResult(actions, error);
  return Object.freeze({
    actions: Object.freeze(responseActions(effects, false)),
    outputs: [],
    reason: 'evaluation-error',
    ...errorIdentity(error),
  });
};

module.exports = {
  completeResult,
  deniedEntries,
  evaluatePrincipalChain,
  failedHookView,
  failedResult,
  hookView,
  invalidAttributesResult,
  planResponse,
  responseEntry,
  withUndecided,
};
