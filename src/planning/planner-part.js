const { KINDS } = require('../parts.js');
const { countLeaves, toDebugString, toFilter } = require('./nodes.js');
const { buildResourcePlan } = require('./planner.js');

/**
 * The `planner` part of an engine. It has no state, so it is an object and not
 * a factory. `sources` is what `Evaluator#planSources` collected with the
 * principal, the resource kind and the actions; the text for people is made
 * only when it is asked for.
 */
const planner = Object.freeze({
  kind: KINDS.planner,
  plan(sources, withDebug) {
    const { node } = buildResourcePlan(sources);
    return { condition: toFilter(node), counts: countLeaves(node), debug: withDebug ? toDebugString(node) : '' };
  },
});

module.exports = { planner };
