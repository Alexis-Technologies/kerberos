/** The kinds of a plan filter: a frozen object at runtime, a union of its values in the types. */
const PlanKind = Object.freeze({
  AlwaysAllowed: 'KIND_ALWAYS_ALLOWED',
  AlwaysDenied: 'KIND_ALWAYS_DENIED',
  Conditional: 'KIND_CONDITIONAL',
});

module.exports = { PlanKind };
