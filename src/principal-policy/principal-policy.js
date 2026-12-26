const { cloneShapeTree, deepFreeze } = require('../freeze.js');

const { Effect } = require('../tokens.js');
const { setOwn } = require('../own-property.js');
const { assertPrincipalPolicy } = require('../policy-checks.js');
const { compileKindMatcher, compileMatcher, sanitizeResourceKind } = require('../matching.js');
const { createKeyedSelector } = require('../rule-index.js');
const { parseConditions, parseConstants, parseOutputs, parseVariables } = require('../policy-parsers.js');

/**
 * Represents a Cerbos-style principal policy: principal-specific overrides
 * bound to a single principal, targeting resource + action directly.
 */
class PrincipalPolicy {
  #shape = null;

  #rulesForKind = null;

  constructor(shape) {
    this.#shape = cloneShapeTree(shape);
    assertPrincipalPolicy(this.#shape?.principalPolicy);
    const body = this.#shape.principalPolicy;
    if (body.constants) body.constants = parseConstants(body.constants);
    if (body.variables) body.variables = parseVariables(body.variables);
    if (body.rules?.length) {
      const rules = [];
      for (const rule of body.rules) {
        const actions = [];
        for (const actionRule of rule.actions) {
          const parsedAction = {
            ...actionRule,
            condition: parseConditions(actionRule.condition),
            output: parseOutputs(actionRule.output),
          };
          // Glob-aware matchers, precompiled per rule (see ResourcePolicy);
          // non-enumerable so they never leak into serialized shapes.
          Object.defineProperty(parsedAction, 'actionMatcher', { value: compileMatcher([actionRule.action]) });
          actions.push(parsedAction);
        }
        const parsedRule = { ...rule, actions };
        Object.defineProperty(parsedRule, 'resourceMatcher', { value: compileKindMatcher(rule.resource) });
        rules.push(parsedRule);
      }
      body.rules = rules;
    }
    const indexedRules = body.rules ?? [];
    this.#rulesForKind = createKeyedSelector(indexedRules.length, (i, kind) =>
      indexedRules[i].resourceMatcher.matches(kind),
    );

    // Post-construction hardening: the parsed shape IS live evaluation state
    // (stored in the engine's policy Maps), and the constructor-time
    // duplicate/deny integrity guards would be bypassable by mutating
    // `policy.shape` afterwards. Frozen here, matching the codec's frozen
    // shared ASTs and the Relations module's frozen compiled refs.
    deepFreeze(this.#shape);
  }

  get principal() {
    return this.#shape.principalPolicy.principal;
  }

  get version() {
    return this.#shape.principalPolicy.version;
  }

  get scope() {
    const scope = this.#shape.principalPolicy.scope;
    if (!scope || scope === '.') return undefined;
    return scope;
  }

  get rules() {
    return this.#shape.principalPolicy.rules;
  }

  get shape() {
    return this.#shape;
  }

  #actionMeta(meta) {
    if (this.scope) meta.matchedScope = this.scope;
    return meta;
  }

  /**
   * Evaluates a request. Effects are always canonical
   * `EFFECT_ALLOW`/`EFFECT_DENY` strings — the `effectAsBoolean` response
   * format is applied at the response boundary. Actions with no fulfilled
   * rule are intentionally left unset so evaluation falls through to the
   * role/resource policy layers.
   */
  check(req) {
    const effects = new Map();
    const outputs = new Map();
    const metaSrcPrefix = `principal.${this.principal}.v${this.version}`;
    const metaSrcBase = this.scope ? `${metaSrcPrefix}/${this.scope}` : metaSrcPrefix;
    const meta = { actions: {}, effectiveDerivedRoles: [] };

    if (!req.actions?.length) return { effects, outputs, meta };

    // Skip the request copies when the policy declares neither constants nor
    // variables (the common case): conditions then read `C`/`V` as undefined
    // either way, and the hot path saves two object spreads per check.
    const constants = this.#shape.principalPolicy.constants?.get();
    const reqWithConstants = constants === undefined ? req : { ...req, constants, C: constants };

    const variables = this.#shape.principalPolicy.variables?.get(reqWithConstants);
    const reqWithVariables =
      variables === undefined ? reqWithConstants : { ...reqWithConstants, variables, V: variables };

    const rules = this.rules;
    // Cerbos compares SANITIZED kind names (see src/matching.js) — computed
    // once per check, not once per rule.
    const kind = sanitizeResourceKind(reqWithVariables.R.kind);
    const ruleIndices = this.#rulesForKind(kind);

    for (const action of reqWithVariables.actions) {
      // Replace the per-action effects array + double `includes` with flags.
      // A Deny rule pins the matched rule (Deny wins), otherwise the latest
      // fulfilled Allow rule is recorded.
      let matchedRule = null;
      let matched = false;
      let hasDeny = false;

      for (const i of ruleIndices) {
        const rule = rules[i];
        const actionRules = rule.actions;
        for (let j = 0; j < actionRules.length; j++) {
          const actionRule = actionRules[j];
          if (!actionRule.actionMatcher.matches(action)) continue;

          const isConditionFulfilled = actionRule.condition ? actionRule.condition.isFulfilled(reqWithVariables) : true;
          const metaSrc = `${metaSrcBase}#${actionRule.name || `UNNAMED_RULE_${i + 1}_${j + 1}`}`;

          const output = actionRule.output?.build(reqWithVariables, isConditionFulfilled, metaSrc);
          if (output) outputs.set(output.src, output);

          if (!isConditionFulfilled) continue;

          matched = true;
          const isDeny = actionRule.effect === Effect.Deny;
          if (isDeny || !hasDeny) matchedRule = metaSrc;
          if (isDeny) hasDeny = true;
        }
      }

      if (!matched) continue;

      setOwn(meta.actions, action, this.#actionMeta({ matchedPolicy: metaSrcBase, matchedRule }));

      effects.set(action, hasDeny ? Effect.Deny : Effect.Allow);
    }

    return { effects, outputs, meta };
  }
}

module.exports = { PrincipalPolicy };
