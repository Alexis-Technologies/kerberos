const { createLimiter } = require('./async.js');
const { readEngineOptions } = require('./engine-options.js');
const { CachedDocuments } = require('./engine/cached-documents.js');
const { Evaluator } = require('./engine/evaluator.js');
const { EngineObserver } = require('./engine/observer.js');
const { createValidators, parseDerivedRoles, parsePolicy, parseWith } = require('./engine/parsing.js');
const { PolicyStore } = require('./engine/policy-store.js');
const { RelationRoles } = require('./engine/relation-roles.js');
const {
  deniedEntries,
  failedHookView,
  failedResult,
  hookView,
  planResponse,
  responseEntry,
} = require('./engine/results.js');
const { getScopeSearchChain, normalizeScope } = require('./engine/scopes.js');
const { toValidationError } = require('./error-tools.js');
const { KerberosValidationError } = require('./errors.js');
const { createRun, enrichRun, finishRun } = require('./lifecycle.js');
const { isAbsent } = require('./options.js');
const { PlanKind, countLeaves, toDebugString, toFilter } = require('./planning/nodes.js');
const { assertCheckResourcesArgs, assertIsAllowedArgs, assertPlanResourcesArgs } = require('./request-checks.js');
// Bundlers swap this for `./runtime/browser.js` through the `browser` map of
// package.json.
const { generateCallId, getChannel, getNow } = require('./runtime/node.js');
const { JsonSchemas, TypeBoxSchemas, ZodSchemas } = require('./schemas/index.js');
const { ALL_ACTIONS, Effect } = require('./tokens.js');
const { KerberosJsonSchemas, KerberosTypeBoxSchemas, KerberosZodSchemas } = require('./schemas/kerberos.js');
const { parseWithValidation, registerAjvKeywords } = require('./validation/index.js');

// Loaded on first use: many engines never plan a query, and cold start pays for
// every module.
let planner = null;
const loadPlanner = () => (planner ??= require('./planning/planner.js'));

/** How each public method checks its arguments: with the backend, or by shape without one. */
const createContracts = (validators) => ({
  IsAllowed: {
    validator: validators.isAllowedArgs,
    label: 'Invalid isAllowed arguments',
    assertShape: assertIsAllowedArgs,
  },
  CheckResources: {
    validator: validators.checkResourcesArgs,
    label: 'Invalid checkResources arguments',
    assertShape: assertCheckResourcesArgs,
  },
  PlanResources: {
    validator: validators.planResourcesArgs,
    label: 'Invalid planResources arguments',
    assertShape: assertPlanResourcesArgs,
  },
});

const parseArgs = ({ validator, label, assertShape }, args) => {
  if (validator === null) {
    assertShape(args, label);
    return args;
  }
  try {
    return validator.parse(args);
  } catch (error) {
    const refusal = toValidationError(error);
    const { details, cause = refusal } = refusal;
    throw new KerberosValidationError(`${label}: ${refusal.message}`, { cause, details });
  }
};

/** The request a resource is evaluated with, made of arguments that are already validated. */
const buildRequest = (run, args, resource, actions) => {
  const { principal, reqId, includeMeta } = args;
  const req = { principal, resource, P: principal, R: resource, actions, reqId, callId: run.callId, includeMeta };
  if (run.enriched) req.enriched = true;
  return req;
};

const refusePlan = (problem) => {
  throw new KerberosValidationError(`Invalid planResources arguments: ${problem}`);
};

/**
 * The actions to plan. The schemas leave `action` and `actions` optional, so
 * the rest is checked here: an empty list, for one, would plan an open query.
 */
const readPlanActions = ({ action, actions }) => {
  if (isAbsent(action) === isAbsent(actions)) refusePlan('provide exactly one of "action" or "actions"');
  const planned = isAbsent(action) ? [...actions] : [action];
  if (planned.length === 0) refusePlan('"actions" must not be empty');
  for (const name of planned) {
    if (typeof name !== 'string' || name === '') refusePlan('actions must be non-empty strings');
    if (name === ALL_ACTIONS) refusePlan(`the wildcard action "${ALL_ACTIONS}" cannot be planned`);
  }
  return planned;
};

/** Callers read results by position, so an enriched batch keeps its size. */
const assertSameBatchSize = (original, enriched) => {
  const expected = original.resources.length;
  const actual = Array.isArray(enriched.resources) ? enriched.resources.length : -1;
  if (actual === expected) return;
  throw new KerberosValidationError(
    `"resources" must keep the request's ${expected} entries (positional results), got ${actual}`,
  );
};

const scopeOf = (chain) => chain?.[0]?.scope ?? null;

/** The most specific scope each source has a policy at. */
const matchedScopes = (roles, { principalChain, resourceChain, roleChains }) => {
  const scopes = { principal: scopeOf(principalChain), resource: scopeOf(resourceChain), roles: {} };
  for (const role of roles) scopes.roles[role] = scopeOf(roleChains.get(role));
  return scopes;
};

/**
 * The engine: checks arguments, runs hooks, evaluates and shapes the response.
 * Finding policies is the `PolicyStore`'s job, evaluating them the
 * `Evaluator`'s, telling the outside about it the `EngineObserver`'s.
 */
class Kerberos {
  static generateCallId() {
    return generateCallId();
  }

  static normalizeScope(scope) {
    return normalizeScope(scope);
  }

  static getScopeSearchChain(scope) {
    return getScopeSearchChain(scope);
  }

  static parsePolicy(policy, options) {
    return parsePolicy(policy, options);
  }

  static parseDerivedRoles(roles, options) {
    return parseDerivedRoles(roles, options);
  }

  static parseRequest({ principal, resource, actions, reqId, callId, includeMeta }, options = {}) {
    const request = { principal, resource, P: principal, R: resource, actions, reqId, callId, includeMeta };
    return parseWithValidation(request, {
      ...options,
      buildJson: () => JsonSchemas.buildRequest(),
      buildTypeBox: (t) => TypeBoxSchemas.buildRequest(t),
      buildZod: (z) => ZodSchemas.buildRequest(z),
    });
  }

  static parseIsAllowedArgs(args, options) {
    return parseWith('buildIsAllowedArgs', args, options);
  }

  static parseCheckResourcesArgs(args, options) {
    return parseWith('buildCheckResourcesArgs', args, options);
  }

  static parsePlanResourcesArgs(args, options) {
    return parseWith('buildPlanResourcesArgs', args, options);
  }

  #contracts;

  #evaluator;

  #getCallId;

  #maxConcurrency;

  #observer;

  #onError;

  #relationRoles;

  #store;

  // `audit: { includeMeta: true }`: every request is traced for the logger. The
  // response still follows the flag of the request.
  #tracesForAudit;

  constructor(policies, derivedRoles, options = {}) {
    const settings = readEngineOptions(options);
    const { ajv, typebox, z } = settings;
    if (ajv) registerAjvKeywords(ajv);
    const validators = createValidators(settings);
    this.#contracts = createContracts(validators);
    this.#getCallId = settings.getCallId;
    this.#maxConcurrency = settings.maxConcurrency;
    this.#onError = settings.onError;

    const kindLabel = (kind) => this.#store.kindLabel(kind);
    this.#observer = new EngineObserver(settings, { getChannel, kindLabel, now: getNow });
    this.#tracesForAudit = settings.auditIncludeMeta && this.#observer.isLogging;
    const documents = new CachedDocuments(settings, this.#observer, getNow);
    const backends = { ajv, typebox, z };
    this.#store = new PolicyStore({ policies, derivedRoles, backends, validators, documents });
    this.#relationRoles = new RelationRoles(settings, this.#observer);
    this.#evaluator = new Evaluator(this.#store, this.#relationRoles, settings);
  }

  // Events (see src/events.js). There is no public `emit`: a consumer must not
  // be able to forge a `decision` in an audit pipeline.

  on(eventName, listener) {
    this.#observer.events.on(eventName, listener);
    return this;
  }

  once(eventName, listener) {
    this.#observer.events.once(eventName, listener);
    return this;
  }

  off(eventName, listener) {
    this.#observer.events.off(eventName, listener);
    return this;
  }

  removeAllListeners(eventName) {
    this.#observer.events.removeAllListeners(eventName);
    return this;
  }

  listenerCount(eventName) {
    return this.#observer.events.listenerCount(eventName);
  }

  isAllowed(args) {
    const run = this.#createRun('IsAllowed', args);
    let accepted = null;
    const evaluate = async (otel) => {
      accepted = this.#accept(run, args);
      if (this.#observer.hooks.enabled) accepted = await this.#enrich(run, accepted);
      const { action, resource } = accepted;
      const req = buildRequest(run, accepted, resource, [action]);
      const evaluated = this.#evaluateSingle(run, req, otel);
      // Awaiting a value that is there already would cost a turn of the loop.
      const result = evaluated instanceof Promise ? await evaluated : evaluated;
      this.#observer.decided(run, otel, [{ req, result }]);
      return result.effects.get(action) === Effect.Allow || result.effects.get(ALL_ACTIONS) === Effect.Allow;
    };
    const deny = (otel, error) => {
      // Denied decisions reach the audit log too, unless the arguments were
      // never accepted.
      if (accepted !== null) {
        const req = buildRequest(run, accepted, accepted.resource, [accepted.action]);
        this.#observer.decided(run, otel, [{ req, result: failedResult(req.actions, error) }]);
      }
      return false;
    };
    return this.#runRequest(run, evaluate, deny);
  }

  checkResources(args, effectAsBoolean = false) {
    const run = this.#createRun('CheckResources', args);
    const evaluate = async (otel) => {
      const accepted = this.#accept(run, args);
      const { principal, resources, reqId, includeMeta } = await this.#enrich(run, accepted, (enriched) =>
        assertSameBatchSize(accepted, enriched),
      );
      const reqs = [];
      for (const { resource, actions } of resources) {
        reqs.push(buildRequest(run, { principal, reqId, includeMeta }, resource, actions));
      }
      const settled = await this.#evaluateBatch(run, reqs, otel);
      const results = [];
      const decisions = [];
      for (let i = 0; i < reqs.length; i++) {
        const req = reqs[i];
        const { status, reason, value } = settled[i];
        // A resource that failed is denied on its own, whatever `onError` says.
        if (status === 'rejected') this.#observer.resourceFailed(run, otel, reason);
        const result = status === 'rejected' ? failedResult(req.actions, reason) : value;
        results.push(responseEntry(req.R, result, { effectAsBoolean, includeMeta }));
        decisions.push({ req, result });
      }
      this.#observer.decided(run, otel, decisions);
      const response = { results, kerberosCallId: run.callId };
      if (reqId) response.reqId = reqId;
      return response;
    };
    const deny = () => {
      const response = { results: deniedEntries(args, effectAsBoolean), kerberosCallId: run.callId };
      if (typeof args?.reqId === 'string') response.reqId = args.reqId;
      return response;
    };
    return this.#runRequest(run, evaluate, deny);
  }

  planResources(args) {
    const run = this.#createRun('PlanResources', args);
    const { callId } = run;
    const evaluate = async (otel) => {
      const accepted = this.#accept(run, args);
      // Before the hook: malformed arguments run no hook at all.
      readPlanActions(accepted);
      const { principal, resource, action, reqId, includeMeta, ...rest } = await this.#enrich(
        run,
        accepted,
        readPlanActions,
      );
      const actions = readPlanActions({ action, actions: rest.actions });
      const trace = includeMeta ? [] : null;
      const sources = await this.#evaluator.planSources(principal, resource, actions, trace);
      const { principalChain, scopes } = sources;
      const hasRelations = this.#relationRoles.enabled;
      const plan = { principal, resource, actions, principalChain, scopes, hasRelations, trace };
      const { node } = loadPlanner().buildResourcePlan(plan);
      const condition = toFilter(node);
      const counts = countLeaves(node);
      this.#observer.planned(run, otel, { principal, resource, actions, reqId, filterKind: condition.kind, counts });
      const response = planResponse({ callId, reqId, resource, action, actions, condition });
      if (includeMeta) {
        const filterDebug = toDebugString(node);
        response.meta = { filterDebug, matchedScopes: matchedScopes(principal.roles, sources), resolution: trace };
      }
      return response;
    };
    const deny = () =>
      planResponse({
        callId,
        reqId: args?.reqId,
        resource: args?.resource,
        action: typeof args?.action === 'string' ? args.action : undefined,
        actions: Array.isArray(args?.actions) ? [...args.actions] : undefined,
        condition: { kind: PlanKind.AlwaysDenied },
      });
    return this.#runRequest(run, evaluate, deny);
  }

  #createRun(reqKind, args) {
    return createRun({ reqKind, callId: this.#newCallId(), reqId: args?.reqId });
  }

  // User code outside the decision: when it throws, the request gets a
  // generated id and the failure is reported like that of any observer.
  #newCallId() {
    if (this.#getCallId === null) return generateCallId();
    try {
      return this.#getCallId();
    } catch (error) {
      this.#observer.sinkFailed(error, 'getCallId');
      return generateCallId();
    }
  }

  /**
   * What every public method goes through: the span, the start, error and end
   * reports, the request hooks and `onError`. `deny` builds the fail-closed
   * answer of the method.
   */
  #runRequest(run, evaluate, deny) {
    const startedAt = getNow();
    const { hooks } = this.#observer;
    return this.#observer.withSpan(run, async (otel) => {
      try {
        this.#observer.requestStarted(run);
        const response = await evaluate(otel);
        // Inside the `try`: what this hook throws follows `onError` like any
        // failure of the evaluation.
        if (run.ctx !== null) await finishRun(run, hooks, getNow() - startedAt, null, false);
        return response;
      } catch (error) {
        run.error = error;
        this.#observer.requestErrored(run, otel, error);
        // Malformed arguments are a programming error and always propagate.
        const failsClosed = this.#onError === 'deny' && !(error instanceof KerberosValidationError);
        // Once beforeRequest ran, onError and afterRequest run exactly once,
        // unless afterRequest is what failed.
        if (run.ctx !== null && !run.afterFired) {
          await hooks.onError(error, run.ctx);
          await finishRun(run, hooks, getNow() - startedAt, error, failsClosed);
        }
        if (!failsClosed) throw error;
        return deny(otel, error);
      } finally {
        this.#observer.requestFinished(run, otel, getNow() - startedAt);
      }
    });
  }

  #accept(run, args) {
    return parseArgs(this.#contracts[run.reqKind], args);
  }

  /**
   * Runs `beforeRequest`, which may replace the arguments. A replacement goes
   * through the checks of the method, and `check` for what must not change.
   */
  #enrich(run, args, check = null) {
    const { hooks } = this.#observer;
    if (!hooks.enabled) return args;
    const { reqKind, callId, reqId } = run;
    return enrichRun(run, hooks, { reqKind, callId, reqId }, args, (replacement) => {
      const enriched = this.#accept(run, replacement);
      if (check !== null) check(enriched);
      return enriched;
    });
  }

  #hasResourceHooks(run) {
    return run.ctx !== null && this.#observer.hooks.hasResourceHooks;
  }

  /**
   * What the resources of one request share: resolved relations, and policy
   * lookups when a batch reads them from a cache.
   */
  #createMemos(isBatch) {
    return {
      lookups: isBatch && this.#store.isAsync ? new Map() : null,
      relations: this.#relationRoles.enabled ? new Map() : null,
    };
  }

  /** The result, or a promise of it when something has to wait. */
  #evaluateSingle(run, req, otel) {
    const memos = this.#createMemos(false);
    if (this.#hasResourceHooks(run)) return this.#evaluateBetweenHooks(run, req, { index: 0, total: 1, memos, otel });
    return this.#evaluate(req, memos, otel);
  }

  #evaluate(req, memos, otel) {
    const trace = req.includeMeta || this.#tracesForAudit ? [] : null;
    if (this.#evaluator.isSync) return this.#evaluator.evaluateSync(req, trace);
    return this.#evaluator.evaluate(req, trace, memos, otel);
  }

  /** Every resource with its own outcome, shaped like the entries of `Promise.allSettled`. */
  async #evaluateBatch(run, reqs, otel) {
    const hasHooks = this.#hasResourceHooks(run);
    const memos = this.#createMemos(true);
    if (this.#evaluator.isSync && !hasHooks) {
      const settled = [];
      for (const req of reqs) {
        try {
          settled.push({ status: 'fulfilled', reason: null, value: this.#evaluate(req, memos, otel) });
        } catch (error) {
          settled.push({ status: 'rejected', reason: error, value: null });
        }
      }
      return settled;
    }
    const total = reqs.length;
    const limit = total > this.#maxConcurrency ? createLimiter(this.#maxConcurrency) : (task) => task();
    const evaluations = [];
    for (let index = 0; index < total; index++) {
      const req = reqs[index];
      const task = hasHooks
        ? () => this.#evaluateBetweenHooks(run, req, { index, total, memos, otel })
        : () => this.#evaluate(req, memos, otel);
      evaluations.push(limit(task));
    }
    return Promise.allSettled(evaluations);
  }

  async #evaluateBetweenHooks(run, req, { index, total, memos, otel }) {
    const { hooks } = this.#observer;
    const info = Object.freeze({ index, total, resource: req.R, actions: req.actions });
    let result = null;
    try {
      await hooks.beforeResource(run.ctx, info);
      result = await this.#evaluate(req, memos, otel);
    } catch (error) {
      // The hook still sees the denial; what it throws cannot hide the error.
      await hooks.afterResourceFailed(run.ctx, info, failedHookView(req.actions, error));
      throw error;
    }
    await hooks.afterResource(run.ctx, info, hookView(result));
    return result;
  }
}

module.exports = {
  Kerberos,
  KerberosJsonSchemas,
  KerberosTypeBoxSchemas,
  KerberosZodSchemas,
};
