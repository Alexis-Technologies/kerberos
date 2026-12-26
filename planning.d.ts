import type { AnySchema, KerberosPlanner, KerberosSchema, PlanKind as Kind, PlanResourcesResponse } from './index.js';

/**
 * The query planner, as the `planner` option of an engine. `planResources`
 * needs it.
 *
 * ```ts
 * import { planner } from '@alexify/kerberos/planning';
 *
 * const kerberos = new Kerberos(policies, derivedRoles, { planner });
 * ```
 */
export const planner: KerberosPlanner;

/**
 * planResources filter outcome (Cerbos-compatible). Declared as a frozen const
 * object rather than a TypeScript `enum` so that the raw wire strings
 * (`'KIND_CONDITIONAL'`) — which is what a serialized plan actually carries —
 * are assignable to the `PlanKind` type. `PlanKind.Conditional` still works.
 */
export declare const PlanKind: {
  readonly AlwaysAllowed: 'KIND_ALWAYS_ALLOWED';
  readonly AlwaysDenied: 'KIND_ALWAYS_DENIED';
  readonly Conditional: 'KIND_CONDITIONAL';
};
export type PlanKind = Kind;

/**
 * Replaces every `relation` operand of a plan with
 * `in(request.resource.id, [ids])` via the supplied lookup (typically backed
 * by `RelationResolver.lookupResources` from `@alexify/kerberos/relations`),
 * then re-normalizes the filter. Returns a new response object.
 *
 * The lookup must return bare ids (`doc1`). `lookupResources` returns
 * references (`document:doc1`), so cut the type off: left on, no row matches,
 * and a DENY lets every forbidden row through.
 */
export function expandRelationOperands<S extends KerberosSchema = AnySchema>(
  planResponse: PlanResourcesResponse<S>,
  lookup: (args: { name: string; relation: string }) => Promise<Iterable<string>> | Iterable<string>,
): Promise<PlanResourcesResponse<S>>;

/** A query plan in the `@cerbos/core` SDK encoding (flattened operands) that the official Cerbos ORM adapters accept. */
export type CerbosSdkQueryPlan = {
  kind: PlanKind;
  condition?: unknown;
};

/**
 * Converts a `planResources` response (or its `filter`) from the HTTP-API
 * operand encoding Kerberos emits into the flattened `@cerbos/core` SDK
 * encoding consumed by `@cerbos/orm-prisma` / `@cerbos/orm-drizzle`.
 * Kerberos-only operators are rejected: materialize `relation` operands with
 * `expandRelationOperands` first; `opaque` plans need post-filtering.
 */
export declare function toCerbosQueryPlan(planOrFilter: {
  filter?: unknown;
  kind?: string;
  condition?: unknown;
}): CerbosSdkQueryPlan;
