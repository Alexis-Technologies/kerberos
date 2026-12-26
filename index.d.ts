/** Non-empty array that accepts both mutable and `as const` readonly literals. */
export type NonEmptyArray<T> = readonly [T, ...readonly T[]];

/**
 * A schema of any library that implements [Standard Schema](https://standardschema.dev):
 * metaschema, Zod 3.24+, Valibot, ArkType and others.
 */
export type StandardSchema = {
  readonly '~standard': {
    readonly version: 1;
    readonly vendor: string;
    readonly validate: (value: unknown) => StandardSchemaResult | Promise<StandardSchemaResult>;
  };
};

export type StandardSchemaResult =
  | { readonly value: unknown; readonly issues?: undefined }
  | { readonly issues: ReadonlyArray<StandardSchemaIssue> };

export type StandardSchemaIssue = {
  readonly message: string;
  readonly path?: ReadonlyArray<PropertyKey | { readonly key: PropertyKey }> | undefined;
};

/* -------------------------------------------------------------------------- *
 * Typed authoring
 *
 * Every public policy/request type below is generic over an optional
 * application schema `S` naming the resource kinds, the actions each kind
 * supports, their attribute bags, and the principal's roles/attributes. All
 * parameters default to `AnySchema`, which reproduces the untyped
 * (`string` / `Record<string, unknown>`) surface verbatim — declaring a schema
 * is purely opt-in and changes nothing at runtime.
 *
 * ```ts
 * type AppSchema = {
 *   principal: { roles: 'admin' | 'user'; attr: { department: string } };
 *   resources: {
 *     document: { actions: 'view' | 'edit'; attr: { ownerId: string } };
 *     invoice: { actions: 'view' | 'approve'; attr: { amount: number } };
 *   };
 * };
 *
 * const kerberos = new Kerberos<AppSchema>(policies, derivedRoles);
 * await kerberos.isAllowed({
 *   principal: { id: 'u1', roles: ['admin'], attr: { department: 'eng' } },
 *   resource: { kind: 'document', id: 'd1', attr: { ownerId: 'u1' } },
 *   action: 'view', // ← checked against `document`'s actions, not `invoice`'s
 * });
 * ```
 * -------------------------------------------------------------------------- */

/** One resource kind's contract: the actions it supports and its attribute bag. */
export type KerberosResourceContract = {
  actions?: string;
  attr?: Record<string, unknown>;
};

/** An application's authorization domain — the type argument of {@link Kerberos}. */
export type KerberosSchema = {
  principal?: { roles?: string; attr?: Record<string, unknown> };
  resources?: Record<string, KerberosResourceContract>;
};

/** The permissive default: any resource kind, any action, any attribute. */
export type AnySchema = {
  principal: { roles: string; attr: Record<string, unknown> };
  resources: Record<string, { actions: string; attr: Record<string, unknown> }>;
};

type ResourcesOf<S extends KerberosSchema> = S extends {
  resources: infer R extends Record<string, KerberosResourceContract>;
}
  ? R
  : AnySchema['resources'];

/** Resource kinds declared by the schema (`string` when untyped). */
export type ResourceKindOf<S extends KerberosSchema = AnySchema> = keyof ResourcesOf<S> & string;

/** Actions valid for one resource kind (`string` when untyped). */
export type ActionOf<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = ResourcesOf<S>[K & keyof ResourcesOf<S>] extends { actions: infer A extends string } ? A : string;

/** Attribute bag of one resource kind (`Record<string, unknown>` when untyped). */
export type ResourceAttrOf<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = ResourcesOf<S>[K & keyof ResourcesOf<S>] extends { attr: infer A extends Record<string, unknown> }
  ? A
  : Record<string, unknown>;

/** Roles the schema's principals may carry (`string` when untyped). */
export type PrincipalRoleOf<S extends KerberosSchema = AnySchema> = S extends {
  principal: { roles: infer R extends string };
}
  ? R
  : string;

/** Attribute bag of the schema's principals (`Record<string, unknown>` when untyped). */
export type PrincipalAttrOf<S extends KerberosSchema = AnySchema> = S extends {
  principal: { attr: infer A extends Record<string, unknown> };
}
  ? A
  : Record<string, unknown>;

export type RequestPrincipal<S extends KerberosSchema = AnySchema> = {
  id: string;
  roles: PrincipalRoleOf<S>[];
  policyVersion?: string;
  scope?: string;
  attr?: PrincipalAttrOf<S>;
};

export type RequestResource<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = {
  id: string;
  kind: K;
  policyVersion?: string;
  scope?: string;
  attr?: ResourceAttrOf<S, K>;
};

export type BaseRequest<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = {
  principal: RequestPrincipal<S>;
  P: RequestPrincipal<S>;
  resource: RequestResource<S, K>;
  R: RequestResource<S, K>;
  actions: ActionOf<S, K>[];
  reqId?: string;
  callId?: string;
  includeMeta?: boolean;
};

/**
 * Policy rule effects. Declared as a frozen const object (not a TypeScript
 * `enum`) so that plain JSON policy literals — `effect: 'EFFECT_ALLOW'` — are
 * assignable to the `Effect` type, which is what stored/serialized policies
 * actually contain. `Effect.Allow` keeps working as before.
 */
export declare const Effect: {
  readonly Allow: 'EFFECT_ALLOW';
  readonly Deny: 'EFFECT_DENY';
};
export type Effect = 'EFFECT_ALLOW' | 'EFFECT_DENY';

type ConstantsSchema = Record<string, unknown>;
type RequestWithConstants<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = BaseRequest<S, K> & Partial<{ C: ConstantsSchema; constants: ConstantsSchema }>;
export class Constants {
  constructor(schema: ConstantsSchema);
  get(): ConstantsSchema;
}

type VariablesSchema<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = Record<string, (req: RequestWithConstants<S, K>) => unknown>;
type RequestWithVariables<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = BaseRequest<S, K> & Partial<{ V: Record<string, unknown>; variables: Record<string, unknown> }>;
export class Variables<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> {
  constructor(schema: VariablesSchema<S, K>);
  get(req: RequestWithConstants<S, K>): Record<string, unknown>;
}

/** The `{ P, R, V, C, ... }` envelope handed to condition/variable/output callbacks. */
export type PolicyEvalRequest<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = RequestWithConstants<S, K> & RequestWithVariables<S, K>;

type ConditionSingleMatchExpression<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = (req: PolicyEvalRequest<S, K>) => boolean;
type ConditionMatch<S extends KerberosSchema = AnySchema, K extends ResourceKindOf<S> = ResourceKindOf<S>> =
  | ConditionSingleMatchExpression<S, K>
  | PolicyExprDescriptor
  | {
      any: NonEmptyArray<ConditionMatch<S, K>>;
    }
  | {
      all: NonEmptyArray<ConditionMatch<S, K>>;
    }
  | {
      none: NonEmptyArray<ConditionMatch<S, K>>;
    };
export type ConditionsSchema<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = {
  match: ConditionMatch<S, K>;
};
export class Conditions<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> {
  constructor(schema: ConditionsSchema<S, K>);
  isFulfilled(req: PolicyEvalRequest<S, K>, condition?: ConditionMatch<S, K>): boolean;
}

export type OutputsSchema<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> =
  | {
      when: {
        ruleActivated?: ((req: PolicyEvalRequest<S, K>) => unknown) | PolicyExprDescriptor;
        conditionNotMet?: ((req: PolicyEvalRequest<S, K>) => unknown) | PolicyExprDescriptor;
      };
    }
  | ((req: PolicyEvalRequest<S, K>) => unknown)
  | PolicyExprDescriptor;
export class Outputs<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> {
  constructor(schema: OutputsSchema<S, K>);
  build(req: PolicyEvalRequest<S, K>, isConditionFulfilled: boolean, src: string): {
    src: string;
    val: unknown;
  };
}

/** Classic condition-backed definition: parentRoles and condition required. */
type ConditionDerivedRolesDefinition<S extends KerberosSchema = AnySchema> = {
  name: string;
  parentRoles: NonEmptyArray<PrincipalRoleOf<S> | '*'>;
  condition: ConditionsSchema<S> | Conditions<S>;
};
/**
 * Relation-backed (ReBAC) definition: the role activates when the configured
 * `relations` resolver grants the named relation/permission on the request's
 * resource. `parentRoles` and `condition` become optional synchronous gates.
 */
type RelationDerivedRolesDefinition<S extends KerberosSchema = AnySchema> = {
  name: string;
  relation: string;
  parentRoles?: NonEmptyArray<PrincipalRoleOf<S> | '*'>;
  condition?: ConditionsSchema<S> | Conditions<S>;
};
type DerivedRolesDefinition<S extends KerberosSchema = AnySchema> =
  | ConditionDerivedRolesDefinition<S>
  | RelationDerivedRolesDefinition<S>;
export type DerivedRolesSchema<S extends KerberosSchema = AnySchema> = {
  name: string;
  description?: string;
  variables?: VariablesSchema<S> | Variables<S>;
  constants?: ConstantsSchema | Constants;
  definitions: NonEmptyArray<DerivedRolesDefinition<S>>;
};
export class DerivedRoles<S extends KerberosSchema = AnySchema> {
  constructor(schema: DerivedRolesSchema<S>);
  get(req: BaseRequest<S>): Set<string>;
  /** `names` limits the result to definitions with these names. */
  getRelationCandidates(req: BaseRequest<S>, names?: ReadonlySet<string>): Array<{ name: string; relation: string }>;
}

type BaseRule<S extends KerberosSchema = AnySchema, K extends ResourceKindOf<S> = ResourceKindOf<S>> = {
  name?: string;
  actions: NonEmptyArray<ActionOf<S, K> | '*'>;
  effect: Effect;
  condition?: ConditionsSchema<S, K> | Conditions<S, K>;
  output?: OutputsSchema<S, K> | Outputs<S, K>;
};
type RuleWithRoles<S extends KerberosSchema = AnySchema, K extends ResourceKindOf<S> = ResourceKindOf<S>> =
  BaseRule<S, K> & {
    roles: NonEmptyArray<PrincipalRoleOf<S> | '*'>;
  };
type RuleWithDerivedRoles<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = BaseRule<S, K> & {
  derivedRoles: NonEmptyArray<string>;
};
type Rule<S extends KerberosSchema = AnySchema, K extends ResourceKindOf<S> = ResourceKindOf<S>> =
  | RuleWithRoles<S, K>
  | RuleWithDerivedRoles<S, K>;
/**
 * One resource policy. When the schema declares resource kinds this is a
 * discriminated union over `resource:` — writing `resource: 'document'`
 * narrows every rule's `actions` and every condition's `R.attr` to that kind.
 */
/** One attribute-schema binding of a resource policy's `schemas:` block. */
export type AttributeSchemaRef = {
  /** Key into the engine's `schemas.definitions` map. */
  ref: string;
  /** Validation is skipped when EVERY requested action matches these globs. */
  ignoreWhen?: { actions: NonEmptyArray<string> | readonly string[] };
};

/** Cerbos-style attribute-schema declarations on a resource policy. */
export type ResourcePolicyAttributeSchemas = {
  principalSchema?: AttributeSchemaRef;
  resourceSchema?: AttributeSchemaRef;
};

export type ResourcePolicySchema<S extends KerberosSchema = AnySchema> = {
  [K in ResourceKindOf<S>]: {
    version: string;
    resource: K;
    scope?: string;
    rules: NonEmptyArray<Rule<S, K>>;
    variables?: VariablesSchema<S, K> | Variables<S, K>;
    constants?: ConstantsSchema | Constants;
    importDerivedRoles?: NonEmptyArray<string> | readonly string[];
    schemas?: ResourcePolicyAttributeSchemas;
  };
}[ResourceKindOf<S>];
export type ResourcePolicyRootSchema<S extends KerberosSchema = AnySchema> = {
  resourcePolicy: ResourcePolicySchema<S>;
};
export class ResourcePolicy<S extends KerberosSchema = AnySchema> {
  constructor(schema: ResourcePolicyRootSchema<S>);
  check(req: BaseRequest<S>, derivedRoles: Set<string>, effectAsBoolean?: boolean): {
    effects: Map<string, Effect | boolean>;
    outputs: Map<string, unknown>;
    meta: {
      actions: Record<string, { matchedPolicy?: string; matchedRule?: string; matchedScope?: string; reason?: KerberosDecisionReason }>;
      effectiveDerivedRoles: string[];
    };
  };
}

type PrincipalPolicyActionRuleSchema<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = {
  name?: string;
  action: ActionOf<S, K> | '*';
  effect: Effect;
  condition?: ConditionsSchema<S, K> | Conditions<S, K>;
  output?: OutputsSchema<S, K> | Outputs<S, K>;
};
/** Discriminated over `resource:` — the kind narrows each entry's `action`. */
type PrincipalPolicyRuleSchema<S extends KerberosSchema = AnySchema> = {
  [K in ResourceKindOf<S>]: {
    resource: K | '*';
    actions: NonEmptyArray<PrincipalPolicyActionRuleSchema<S, K>>;
  };
}[ResourceKindOf<S>];
export type PrincipalPolicySchema<S extends KerberosSchema = AnySchema> = {
  principal: string;
  version: string;
  scope?: string;
  rules: NonEmptyArray<PrincipalPolicyRuleSchema<S>>;
  variables?: VariablesSchema<S> | Variables<S>;
  constants?: ConstantsSchema | Constants;
};
export type PrincipalPolicyRootSchema<S extends KerberosSchema = AnySchema> = {
  principalPolicy: PrincipalPolicySchema<S>;
};
export class PrincipalPolicy<S extends KerberosSchema = AnySchema> {
  constructor(schema: PrincipalPolicyRootSchema<S>);
  check(req: BaseRequest<S>, effectAsBoolean?: boolean): {
    effects: Map<string, Effect | boolean>;
    outputs: Map<string, unknown>;
    meta: {
      actions: Record<string, { matchedPolicy?: string; matchedRule?: string; matchedScope?: string; reason?: KerberosDecisionReason }>;
      effectiveDerivedRoles: string[];
    };
  };
}

/** Discriminated over `resource:` — the kind narrows `allowActions`. */
type RolePolicyRuleSchema<S extends KerberosSchema = AnySchema> = {
  [K in ResourceKindOf<S>]: {
    name?: string;
    resource: K | '*';
    allowActions: NonEmptyArray<ActionOf<S, K> | '*'>;
    condition?: ConditionsSchema<S, K> | Conditions<S, K>;
    output?: OutputsSchema<S, K> | Outputs<S, K>;
  };
}[ResourceKindOf<S>];
export type RolePolicySchema<S extends KerberosSchema = AnySchema> = {
  role: PrincipalRoleOf<S>;
  version: string;
  scope?: string;
  parentRoles?: NonEmptyArray<PrincipalRoleOf<S>> | readonly PrincipalRoleOf<S>[];
  rules: NonEmptyArray<RolePolicyRuleSchema<S>>;
  variables?: VariablesSchema<S> | Variables<S>;
  constants?: ConstantsSchema | Constants;
};
export type RolePolicyRootSchema<S extends KerberosSchema = AnySchema> = {
  rolePolicy: RolePolicySchema<S>;
};
export class RolePolicy<S extends KerberosSchema = AnySchema> {
  constructor(schema: RolePolicyRootSchema<S>);
  check(req: BaseRequest<S>, effectAsBoolean?: boolean): {
    effects: Map<string, Effect | boolean>;
    outputs: Map<string, unknown>;
    meta: {
      actions: Record<string, { matchedPolicy?: string; matchedRule?: string; matchedScope?: string; reason?: KerberosDecisionReason }>;
    };
  };
}

export type KerberosPolicy<S extends KerberosSchema = AnySchema> =
  | ResourcePolicy<S>
  | ResourcePolicyRootSchema<S>
  | PrincipalPolicy<S>
  | PrincipalPolicyRootSchema<S>
  | RolePolicy<S>
  | RolePolicyRootSchema<S>;
export type KerberosDerivedRoles<S extends KerberosSchema = AnySchema> = DerivedRoles<S> | DerivedRolesSchema<S>;
/**
 * Decision-trace reason recorded for denied actions when `includeMeta` is set:
 * - `'policy-miss'` — no policy source produced a decision at all;
 * - `'rule-miss'` — a policy matched but no rule targeted the action/roles;
 * - `'condition-not-met'` — a rule targeted the action but its condition failed;
 * - `'evaluation-error'` — the resource's evaluation rejected inside a
 *   `checkResources` batch and failed closed (paired with `errorName`).
 */
export type KerberosDecisionReason =
  | 'policy-miss'
  | 'rule-miss'
  | 'condition-not-met'
  | 'evaluation-error'
  | 'invalid-attributes';

/** Relation-resolution record in the decision trace (`meta.resolution`). */
export type KerberosRelationsTraceEntry = {
  source: 'relations';
  /** Derived role name backed by the relation. */
  name: string;
  relation: string;
  matched: boolean;
  /** Present when a relation-backed role could not resolve at all. */
  reason?: 'no-relations-resolver';
};

/** Derived-roles import record in the decision trace (`meta.resolution`). */
export type KerberosDerivedRolesTraceEntry = {
  source: 'derivedRoles';
  /** Imported derived-roles definition set name. */
  name: string;
  /** False when the import resolved nowhere (in memory or cache). */
  matched: boolean;
  /** Present when the set was resolved from the cache instead of memory. */
  origin?: 'cache';
};

/** One policy-lookup record in the decision trace (`meta.resolution`). */
export type KerberosResolutionTraceEntry =
  | {
      source: 'principal' | 'role' | 'resource';
      id: string;
      version: string;
      scopesSearched: string[];
      /** Scope the policy was found at, or null when no policy matched. */
      matchedScope: string | null;
      /** Present when the policy was resolved from the cache instead of memory. */
      origin?: 'cache';
    }
  | KerberosRelationsTraceEntry
  | KerberosDerivedRolesTraceEntry;
/**
 * Parts of the engine that live in subpaths, so that a bundle without them stays
 * small. Each is an opaque value made by its subpath and passed as the option of
 * the same name; one value may serve several engines and resolvers.
 */
export type KerberosPart<Kind extends string> = { readonly kind: `kerberos:${Kind}` };
/** `planner` of `@alexify/kerberos/planning`. */
export type KerberosPlanner = KerberosPart<'planner'>;
/** `createPolicyCache()` of `@alexify/kerberos/caching`. */
export type KerberosPolicyCache = KerberosPart<'cache'>;
/** `createLogger()` of `@alexify/kerberos/logging`. */
export type KerberosLoggerPart = KerberosPart<'logger'>;
/** `createTelemetry()` of `@alexify/kerberos/telemetry`. */
export type KerberosTelemetryPart = KerberosPart<'telemetry'>;

/** An expression as it is stored; nothing else may stand beside `$expr`. */
export type PolicyExprDescriptor = { $expr: string };

/** What turns a stored document into one the policy classes take; `createSafeExprCodec` of `/codec` makes one. */
export type PolicyCodec = { deserialize(document: unknown): unknown };

/** What every error class of the package takes besides the message. */
export interface KerberosErrorOptions<Code extends string = KerberosErrorCode> {
  /** Why the call failed. Each class has a default. */
  code?: Code;
  /** What was thrown underneath: a driver error, a user callback, a parser. */
  cause?: unknown;
  /** Structured data about the failure, such as validation issues. */
  details?: unknown;
}

/** One finding about a wrong shape, in the `details` of the error. */
export interface KerberosIssue {
  /** JSON pointer to the value, or `''` for the root. */
  path: string;
  message: string;
}

export type KerberosConfigErrorCode =
  | 'ALX_ERR_INVALID_OPTION'
  | 'ALX_ERR_INVALID_LISTENER'
  | 'ALX_ERR_INVALID_ARGUMENT';

export type KerberosPolicyErrorCode =
  | 'ALX_ERR_INVALID_POLICY'
  | 'ALX_ERR_DUPLICATE_POLICY'
  | 'ALX_ERR_DUPLICATE_DERIVED_ROLE'
  | 'ALX_ERR_UNRESOLVED_DERIVED_ROLE'
  | 'ALX_ERR_ASYNC_CONDITION'
  | 'ALX_ERR_CONDITION_FAILED';

export type KerberosValidationErrorCode =
  | 'ALX_ERR_VALIDATION'
  | 'ALX_ERR_SCOPE_TOO_DEEP'
  | 'ALX_ERR_SCHEMA_NOT_FOUND'
  | 'ALX_ERR_PLAN_NOT_TRANSLATABLE'
  | 'ALX_ERR_INVALID_OPTION';

export type KerberosCacheErrorCode = 'ALX_ERR_CACHE_READ' | 'ALX_ERR_CACHE_TIMEOUT' | 'ALX_ERR_UNAVAILABLE';

export type KerberosCodecErrorCode = 'ALX_ERR_CORRUPT_DOCUMENT';

export type KerberosExprErrorCode =
  | 'ALX_ERR_EXPR_SYNTAX'
  | 'ALX_ERR_EXPR_FORBIDDEN'
  | 'ALX_ERR_EXPR_LIMIT'
  | 'ALX_ERR_EXPR_TYPE';

export type KerberosRelationsErrorCode =
  | 'ALX_ERR_RELATION_SCHEMA'
  | 'ALX_ERR_RELATION_TUPLE'
  | 'ALX_ERR_RELATION_DEPTH'
  | 'ALX_ERR_RELATION_TRUNCATED'
  | 'ALX_ERR_RELATION_TIMEOUT'
  | 'ALX_ERR_RELATION_LOOKUP'
  | 'ALX_ERR_REVERSE_INDEX'
  | 'ALX_ERR_CAVEAT_FAILED'
  | 'ALX_ERR_INVALID_ARGUMENT';

export type KerberosHookErrorCode = 'ALX_ERR_HOOK_FAILED' | 'ALX_ERR_HOOK_TIMEOUT';

/**
 * Every code an error of the main entry and of `/relations` can carry. Branch
 * on `error.code`, never on the message. Removing or renaming a code is a
 * breaking change. `/cerbos` and `/loader` declare theirs in their own types.
 */
export type KerberosErrorCode =
  | KerberosConfigErrorCode
  | KerberosPolicyErrorCode
  | KerberosValidationErrorCode
  | KerberosCacheErrorCode
  | KerberosCodecErrorCode
  | KerberosExprErrorCode
  | KerberosRelationsErrorCode
  | KerberosHookErrorCode;

/**
 * Thrown for a wrong option, event name, listener or helper argument, where the
 * mistake is made. Extends `TypeError`, which these cases threw before 5.0.
 */
export class KerberosConfigError extends TypeError {
  constructor(message: string, options?: KerberosErrorOptions<KerberosConfigErrorCode>);
  name: 'KerberosConfigError';
  readonly code: KerberosConfigErrorCode;
  readonly details: unknown;
}

/**
 * Thrown for a policy or derived-roles document the engine refuses to run, and
 * for a condition or variable of one that threw while it was evaluated (then
 * `cause` is what it threw, and the failure follows `onError`).
 */
export class KerberosPolicyError extends Error {
  constructor(message: string, options?: KerberosErrorOptions<KerberosPolicyErrorCode>);
  name: 'KerberosPolicyError';
  readonly code: KerberosPolicyErrorCode;
  /** `KerberosIssue[]` when the shape of the document is wrong. */
  readonly details: unknown;
}

/** Thrown when a `{ $expr }` uses a construct outside the safe allowlist, exceeds a limit or cannot be parsed. */
export class KerberosExprError extends Error {
  constructor(message: string, options?: KerberosErrorOptions<KerberosExprErrorCode>);
  name: 'KerberosExprError';
  readonly code: KerberosExprErrorCode;
  readonly details: unknown;
}

/** Thrown when a cache backend fails after exhausting the configured retry attempts. */
export class KerberosCacheError extends Error {
  constructor(message: string, options?: KerberosErrorOptions<KerberosCacheErrorCode>);
  name: 'KerberosCacheError';
  readonly code: KerberosCacheErrorCode;
  readonly details: unknown;
}

/** Thrown when a cached document cannot be deserialized or constructed. */
export class KerberosCodecError extends Error {
  constructor(message: string, options?: KerberosErrorOptions<KerberosCodecErrorCode>);
  name: 'KerberosCodecError';
  readonly code: KerberosCodecErrorCode;
  readonly details: unknown;
}

/** Thrown when request arguments fail validation. Always propagates regardless of `onError`. */
export class KerberosValidationError extends Error {
  constructor(message: string, options?: KerberosErrorOptions<KerberosValidationErrorCode>);
  name: 'KerberosValidationError';
  readonly code: KerberosValidationErrorCode;
  /** `KerberosIssue[]` when the shape of the arguments is wrong. */
  readonly details: unknown;
}

/**
 * Thrown for ReBAC failures: an invalid relation schema or tuple (at
 * construction), a guard hit while resolving (`maxDepth`, `maxResults`, the
 * reverse-index contract), or a resolver that did not answer.
 */
export class KerberosRelationsError extends Error {
  constructor(message: string, options?: KerberosErrorOptions<KerberosRelationsErrorCode>);
  name: 'KerberosRelationsError';
  readonly code: KerberosRelationsErrorCode;
  readonly details: unknown;
}

/**
 * Thrown when a lifecycle hook (`hooks` option) throws, times out
 * (`hooksTimeoutMs` — `timedOut: true`) or returns an invalid replacement for
 * the request arguments (`cause` is then the `KerberosValidationError`).
 * `hook` names the failing hook and `cause` carries the original error. In
 * the engine it follows the `onError` option like any evaluation-phase error;
 * the built-in relations resolver always propagates it. Hooks that run on an
 * already-failed request or resource (`afterRequest` with `success: false`,
 * `afterResource` with a `reason`, `onError`) are swallowed instead and never
 * mask the original error.
 */
export class KerberosHookError extends Error {
  constructor(
    message: string,
    options?: KerberosErrorOptions<KerberosHookErrorCode> & { hook?: KerberosHookName | null; timedOut?: boolean },
  );
  name: 'KerberosHookError';
  readonly code: KerberosHookErrorCode;
  readonly details: unknown;
  hook: KerberosHookName | null;
  /** True when the hook exceeded `hooksTimeoutMs`. */
  timedOut: boolean;
  cause?: unknown;
}

export type KerberosHookName = 'beforeRequest' | 'afterRequest' | 'beforeResource' | 'afterResource' | 'onError';

/** Which public method a hook or event belongs to. */
export type KerberosRequestKind = 'IsAllowed' | 'CheckResources' | 'PlanResources';

/**
 * The context every hook of one request shares — one frozen object: the
 * request kind, the `kerberosCallId` correlation id, the caller's `reqId` and
 * `args`, the VALIDATED arguments the engine evaluates (without a validation
 * backend these are the caller's own objects). After `beforeRequest` returned
 * a replacement, `args` reads the replacement and `enriched` is true.
 * Assigning `ctx.args` throws in strict mode — mutation is not the contract;
 * enrich by returning a replacement. Discriminated on `reqKind`, so
 * `ctx.args` narrows to that method's argument shape.
 */
export type KerberosHookContext<S extends KerberosSchema = AnySchema> =
  | { reqKind: 'IsAllowed'; callId: string; reqId?: string; readonly args: IsAllowedArgs<S>; readonly enriched: boolean }
  | {
      reqKind: 'CheckResources';
      callId: string;
      reqId?: string;
      readonly args: CheckResourcesArgs<S>;
      readonly enriched: boolean;
    }
  | {
      reqKind: 'PlanResources';
      callId: string;
      reqId?: string;
      readonly args: PlanResourcesArgs<S>;
      readonly enriched: boolean;
    };

/** The argument shapes a `beforeRequest` hook may return as a replacement (matching the request's `reqKind`). */
export type KerberosRequestArgs<S extends KerberosSchema = AnySchema> =
  | IsAllowedArgs<S>
  | CheckResourcesArgs<S>
  | PlanResourcesArgs<S>;

/** Outcome handed to `afterRequest`. */
export type KerberosRequestSummary = {
  /** False when the request failed — including when `onError: 'deny'` converted the failure into a fail-closed result. */
  success: boolean;
  durationMs: number;
  /** The evaluation error (on failure). */
  error?: unknown;
  /** Set when the failure was converted into a fail-closed result (`onError: 'deny'`). */
  failClosed?: true;
  /** Set when `beforeRequest` replaced the arguments. */
  enriched?: true;
};

/** Which resource of the request a per-resource hook is firing for. */
export type KerberosResourceHookInfo<S extends KerberosSchema = AnySchema> = {
  /** Zero-based position in the request's resources (always 0 of 1 for `isAllowed`). */
  index: number;
  total: number;
  resource: RequestResource<S>;
  actions: string[];
};

/**
 * Evaluation result handed to `afterResource` — canonical `EFFECT_*` strings,
 * never the `effectAsBoolean` view; frozen (shallow). A resource whose
 * evaluation failed (or whose `beforeResource` threw) still reaches
 * `afterResource` with its fail-closed view: every action `EFFECT_DENY`,
 * `reason: 'evaluation-error'` and the error's `errorName` — the same marker
 * the `decision` event and the audit entry carry.
 */
export type KerberosResourceHookResult = {
  actions: Record<string, Effect>;
  outputs: unknown[];
  validationErrors?: AttributeValidationError[];
  meta?: CheckResourcesResult['meta'];
  reason?: 'evaluation-error';
  errorName?: string;
  errorCode?: string;
};

/** The global `AbortSignal` where the project's `lib` or `@types/node` declares one. */
export type KerberosAbortSignal = typeof globalThis extends { AbortSignal: { prototype: infer Signal } }
  ? Signal
  : { readonly aborted: boolean; readonly reason: unknown };

/** The last argument of every hook; `signal` is aborted when this call exceeds `hooksTimeoutMs`. */
export type KerberosHookCall = { readonly signal: KerberosAbortSignal };

/**
 * Lifecycle hooks — configured up front, AWAITED inside the request flow
 * (sync or async functions). A hook vetoes by throwing: `beforeRequest`,
 * `beforeResource`, `afterResource` and a successful request's
 * `afterRequest` surface as `KerberosHookError` and follow `onError`
 * (`'throw'` propagates, `'deny'` fails closed); inside a `checkResources`
 * batch a throwing per-resource hook only fails THAT resource (all its
 * actions DENY with `reason: 'evaluation-error'`). `onError`, `afterRequest`
 * after a failed request and `afterResource` after a failed resource are
 * swallowed (counted under `kerberos.observability.failures{sink: 'hooks'}`,
 * warned once). `beforeRequest` may ENRICH the request by returning a
 * replacement arguments object (re-validated; evaluated instead of the
 * original; marked `enriched` on the audit entry, the span, the events and
 * the summary) — every other return value is ignored. Malformed arguments
 * (`KerberosValidationError`) fire no hook at all. Unknown keys or
 * non-function values are rejected at construction; `hooksTimeoutMs` bounds
 * every invocation.
 */
export type KerberosHooks<S extends KerberosSchema = AnySchema> = {
  /**
   * Once per request, after argument validation and before any evaluation.
   * Return a replacement arguments object to enrich the request (an invalid
   * one fails the request as `KerberosHookError`); return nothing to keep it.
   */
  beforeRequest?: (
    ctx: KerberosHookContext<S>,
    call: KerberosHookCall,
  ) => void | KerberosRequestArgs<S> | Promise<void | KerberosRequestArgs<S>>;
  /** Once per request, on success, failure AND the `onError: 'deny'` fallback path. */
  afterRequest?: (ctx: KerberosHookContext<S>, summary: KerberosRequestSummary, call: KerberosHookCall) => void | Promise<void>;
  /** Before each resource evaluation (`isAllowed`, `checkResources`; not `planResources`). Forces the async evaluation driver. */
  beforeResource?: (
    ctx: KerberosHookContext<S>,
    info: KerberosResourceHookInfo<S>,
    call: KerberosHookCall,
  ) => void | Promise<void>;
  /** After each resource evaluation — successful (throwing vetoes) or failed (`result.reason`; a throw is swallowed). */
  afterResource?: (
    ctx: KerberosHookContext<S>,
    info: KerberosResourceHookInfo<S>,
    result: KerberosResourceHookResult,
    call: KerberosHookCall,
  ) => void | Promise<void>;
  /** When the request fails — receives the error before `afterRequest`. Always swallowed. */
  onError?: (error: unknown, ctx: KerberosHookContext<S>, call: KerberosHookCall) => void | Promise<void>;
};

/** Identity-only projections carried by event payloads (never the attribute bags). */
export type KerberosEventPrincipal = { id: string; roles: string[] };
export type KerberosEventResource = { kind: string; id: string; scope?: string; policyVersion?: string };

export type KerberosRequestEventBase = { callId: string; reqKind: KerberosRequestKind; reqId?: string };

export type KerberosRequestStartEvent = KerberosRequestEventBase;
export type KerberosRequestErrorEvent = KerberosRequestEventBase & { error: string; errorName?: string; errorCode?: string };
export type KerberosRequestEndEvent = KerberosRequestEventBase & {
  durationMs: number;
  /** False on failure — also when `onError: 'deny'` returned a fail-closed result. */
  success: boolean;
  error?: string;
  errorName?: string;
  errorCode?: string;
  /** Set when a `beforeRequest` hook replaced the arguments. */
  enriched?: true;
};
export type KerberosDecisionEvent = KerberosRequestEventBase & {
  /** Position of the resource in the request. */
  index: number;
  principal: KerberosEventPrincipal;
  resource: KerberosEventResource;
  actions: Record<string, Effect>;
  /** Present for fail-closed decisions (a resource whose evaluation threw). */
  reason?: 'evaluation-error';
  errorName?: string;
  errorCode?: string;
  /** Set when a `beforeRequest` hook replaced the arguments (the decision was made on the enriched request). */
  enriched?: true;
};
export type KerberosPlanEvent = KerberosRequestEventBase & {
  principal: KerberosEventPrincipal;
  resource: { kind: string; id?: string; scope?: string; policyVersion?: string };
  actions: string[];
  filterKind: PlanKind;
  opaqueCount: number;
  relationCount: number;
  enriched?: true;
};
export type KerberosRelationsResolvedEvent = {
  callId: string;
  principal: KerberosEventPrincipal;
  resource: KerberosEventResource;
  relations: string[];
  granted: string[];
  /** Which resolver method served the request (`list` when the resolver has one). */
  mode: 'list' | 'check';
  durationMs: number;
};
export type KerberosCacheBreakerEvent = { state: 'open' | 'half-open' | 'closed' };
/** Policy-cache reads carry no `callId`: the lookup path has no request context. */
export type KerberosCacheEvent = { key: string; error?: string; errorName?: string; errorCode?: string };

/**
 * Events emitted by {@link Kerberos}. Subscribe with `kerberos.on(name, …)` to
 * feed metrics or alerting without parsing audit logs. Emission is
 * synchronous and fire-and-forget: a listener that throws (or returns a
 * rejecting promise) is contained, counted under
 * `kerberos.observability.failures{sink: 'events'}` and warned once — it can
 * never affect a decision. Every request-scoped payload carries the
 * `kerberosCallId` of its request; payloads are fresh plain objects that never
 * contain `Error` instances or attribute bags. There is deliberately no
 * `'error'` event and no public `emit`.
 */
export type KerberosEvents = {
  'request:start': (event: KerberosRequestStartEvent) => void;
  'request:end': (event: KerberosRequestEndEvent) => void;
  'request:error': (event: KerberosRequestErrorEvent) => void;
  /** One per evaluated resource (fail-closed decisions included). */
  decision: (event: KerberosDecisionEvent) => void;
  plan: (event: KerberosPlanEvent) => void;
  'relations:resolved': (event: KerberosRelationsResolvedEvent) => void;
  'cache:hit': (event: KerberosCacheEvent) => void;
  'cache:miss': (event: KerberosCacheEvent) => void;
  'cache:error': (event: KerberosCacheEvent) => void;
  /** The circuit breaker of the cache (`retry.breaker`) changed its state. */
  'cache:breaker': (event: KerberosCacheBreakerEvent) => void;
};

/**
 * ReBAC delegation contract for the `relations` option. Any object with a
 * `check` method works — a SQL/ORM-backed resolver of your join tables, or the
 * built-in Zanzibar-lite resolver from `@alexify/kerberos/relations`. `list`
 * is an optional batch fast path (called first when present). The `memo` Map
 * is request-scoped and shared across all resources of a `checkResources`
 * batch — resolvers may use it to share subproblems.
 */
export type KerberosRelationsResolver<S extends KerberosSchema = AnySchema> = {
  check(
    args: { principal: RequestPrincipal<S>; resource: RequestResource<S>; relation: string },
    opts?: { memo?: Map<string, unknown> | null; callId?: string | null; signal?: KerberosAbortSignal },
  ): boolean | Promise<boolean>;
  list?(
    args: { principal: RequestPrincipal<S>; resource: RequestResource<S>; relations: string[] },
    opts?: { memo?: Map<string, unknown> | null; callId?: string | null; signal?: KerberosAbortSignal },
  ): Set<string> | string[] | Promise<Set<string> | string[]>;
};

export type KerberosOptions<S extends KerberosSchema = AnySchema> = {
  /**
   * The audit log and the diagnostics: `createLogger(pino())` of
   * `@alexify/kerberos/logging`, or `createLogger()` for the console. `false`
   * silences the console warnings about failing observers as well.
   */
  logger?: KerberosLoggerPart | false | null;
  /** Spans and metrics: `createTelemetry({ api })` of `@alexify/kerberos/telemetry`. */
  telemetry?: KerberosTelemetryPart | null;
  /** Policies that live in a store: `createPolicyCache(store)` of `@alexify/kerberos/caching`. */
  cache?: KerberosPolicyCache | null;
  /** What `planResources` needs: `planner` of `@alexify/kerberos/planning`. Without it the method rejects. */
  planner?: KerberosPlanner | null;
  /** ReBAC resolver used for relation-backed derived roles. */
  relations?: KerberosRelationsResolver<S> | null;
  /**
   * Bound on each `relations.check`/`relations.list` call; a hung resolver
   * fails as `KerberosRelationsError` instead of hanging authorization, and the
   * `signal` of the call is aborted. Default 5000 ms; `0` waits without a limit.
   */
  relationsTimeoutMs?: number;
  /**
   * Engine-level audit enrichment. `{ includeMeta: true }` runs decision
   * tracing for every request when a logger is attached, so audit entries
   * carry `meta.resolution` and the `policy-miss` reason regardless of the
   * caller's per-request `includeMeta` flag (the response stays gated on the
   * request flag).
   */
  audit?: { includeMeta?: boolean } | null;
  /**
   * Caps how many resources of a `checkResources` batch evaluate
   * concurrently (each chain issues its own cache reads). Default 64;
   * `Infinity` lifts the limit.
   */
  maxConcurrency?: number;
  /**
   * Evaluation-phase error handling. `'throw'` (default) propagates errors to
   * the caller; `'deny'` converts them to fail-closed results — `isAllowed` →
   * `false`, `checkResources` → one all-DENY result per requested resource
   * (positional parity with the request; entries that cannot be echoed back
   * from malformed arguments are skipped), `planResources` → a
   * `KIND_ALWAYS_DENIED` filter. Malformed arguments always throw
   * `KerberosValidationError` regardless of this option.
   */
  onError?: 'throw' | 'deny';
  /**
   * Attribute-schema enforcement (Cerbos `schemas` parity): maps the schema
   * refs declared by resource policies to actual validators and picks the
   * enforcement level. Absent (or `enforcement: 'none'`) → schema references
   * in policies are inert, matching Cerbos's own default.
   */
  schemas?: KerberosAttributeSchemasOptions | null;
  getCallId?: () => string;
  /**
   * Lifecycle hooks (see {@link KerberosHooks}): awaited user callbacks around
   * every request / resource evaluation. Hook failures follow `onError`;
   * `beforeResource`/`afterResource` switch evaluation to the async driver.
   */
  hooks?: KerberosHooks<S> | null;
  /**
   * Bounds every awaited hook invocation; a hook that neither resolves nor
   * rejects fails as `KerberosHookError` (`timedOut: true`, following the
   * hook's throwing/swallowing rule) instead of hanging authorization.
   * Default 5000 ms; `0` waits without a limit.
   */
  hooksTimeoutMs?: number | null;
  /**
   * Listener-leak detection for the events façade: the first subscription
   * past this count (per event name) logs one warning — subscribe once at
   * startup, not per request. Never a limit. Default 10; `0` disables.
   */
  maxListeners?: number | null;
};

/** One Cerbos-shaped attribute validation failure. */
export type AttributeValidationError = {
  /** JSON-pointer-ish path of the failing attribute (`'/amount'`; `''` for whole-bag failures). */
  path: string;
  message: string;
  source: 'SOURCE_PRINCIPAL' | 'SOURCE_RESOURCE';
};

/**
 * How one attribute schema is given:
 *
 * - a Standard Schema of any library. It must validate synchronously;
 * - a function that returns error messages (nothing or an empty list = valid),
 *   or `false` with the reasons in its `errors`, as a compiled Ajv schema does;
 * - a JSON Schema, which `compile` turns into one of the two.
 *
 * Only the verdict is used: conditions read the attributes of the request, not
 * the output of the schema.
 */
export type AttributeSchemaDefinition =
  | StandardSchema
  | ((value: unknown) => void | null | boolean | Array<string | { path?: string; message?: string }>)
  | Record<string, unknown>;

export type KerberosAttributeSchemasOptions = {
  /** `'reject'` (default when the option is set) denies invalid requests; `'warn'` only reports; `'none'` disables. */
  enforcement?: 'none' | 'warn' | 'reject';
  /** Maps the `ref` strings used in policies' `schemas:` blocks to validators. */
  definitions?: Record<string, AttributeSchemaDefinition>;
  /**
   * Makes a validator of every definition that is a JSON Schema, for example
   * `(schema) => ajv.compile(schema)`. Called once per definition at
   * construction.
   */
  compile?: (schema: Record<string, unknown>, ref: string) => AttributeSchemaDefinition;
};

/** Wildcard action token used in policy rules. */
export const ALL_ACTIONS: '*';
/** Wildcard role token used in resource policy rules. */
export const ALL_ROLES: '*';
/** Wildcard resource token used in principal/role policy rules. */
export const ALL_RESOURCES: '*';
/** Default policy version used when a request omits `policyVersion`. */
export const DEFAULT_VERSION: 'default';
/** The base (empty) scope every scope search chain ends with. */
export const BASE_SCOPE: '';

/** What a plan filter is (Cerbos-compatible). The constants are `PlanKind` of the `/planning` subpath. */
export type PlanKind = 'KIND_ALWAYS_ALLOWED' | 'KIND_ALWAYS_DENIED' | 'KIND_CONDITIONAL';

/**
 * One operand of a planResources condition tree: a literal, a reference to an
 * unknown resource field (`request.resource.id` / `request.resource.attr.*`)
 * or a nested expression. Operators follow the Cerbos vocabulary
 * (`and/or/not/eq/ne/lt/le/gt/ge/in/add/sub/mult/div/mod/index/list`) plus the
 * Kerberos extensions `opaque` (statically unplannable condition — post-filter
 * required) and `relation` (ReBAC dependency — see expandRelationOperands).
 */
export type PlanExpressionOperand =
  | { value: unknown }
  | { variable: string }
  | { expression: { operator: string; operands: PlanExpressionOperand[] } };

export type PlanFilter = {
  kind: PlanKind;
  /** Present only for KIND_CONDITIONAL. */
  condition?: PlanExpressionOperand;
};

/** planResources plans over a resource KIND: no `id`, `attr` = KNOWN fields. */
export type RequestPlanResource<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = {
  kind: K;
  policyVersion?: string;
  scope?: string;
  attr?: Partial<ResourceAttrOf<S, K>>;
};

export type PlanResourcesArgs<
  S extends KerberosSchema = AnySchema,
  K extends ResourceKindOf<S> = ResourceKindOf<S>,
> = {
  reqId?: string;
  principal: RequestPrincipal<S>;
  resource: RequestPlanResource<S, K>;
  /** Exactly one of `action` / `actions` must be provided. */
  action?: ActionOf<S, K>;
  /** Multiple actions plan the conjunction (Cerbos AND semantics). */
  actions?: ActionOf<S, K>[];
  includeMeta?: boolean;
};

export type PlanResourcesResponse<S extends KerberosSchema = AnySchema> = {
  reqId?: string;
  kerberosCallId: string;
  /** Echo of the request form: `action` for single-action requests… */
  action?: ActionOf<S>;
  /** …or `actions` for multi-action requests. */
  actions?: ActionOf<S>[];
  resourceKind: ResourceKindOf<S>;
  policyVersion: string;
  filter: PlanFilter;
  meta?: {
    /** Human-readable s-expression rendering of the condition. */
    filterDebug: string;
    matchedScopes: {
      principal: string | null;
      resource: string | null;
      roles: Record<string, string | null>;
    };
    resolution: KerberosResolutionTraceEntry[];
  };
};

/** One entry of a `checkResources` batch — the kind narrows its `actions`. */
export type CheckResourcesEntry<S extends KerberosSchema = AnySchema> = {
  [K in ResourceKindOf<S>]: { resource: RequestResource<S, K>; actions: ActionOf<S, K>[] };
}[ResourceKindOf<S>];

export type IsAllowedArgs<S extends KerberosSchema = AnySchema, K extends ResourceKindOf<S> = ResourceKindOf<S>> = {
  reqId?: string;
  principal: RequestPrincipal<S>;
  resource: RequestResource<S, K>;
  action: ActionOf<S, K>;
  includeMeta?: boolean;
};

export type CheckResourcesArgs<S extends KerberosSchema = AnySchema> = {
  reqId?: string;
  principal: RequestPrincipal<S>;
  resources: CheckResourcesEntry<S>[];
  includeMeta?: boolean;
};

/** `E` is `Effect` by default and `boolean` when `effectAsBoolean` is set. */
export type CheckResourcesResult<S extends KerberosSchema = AnySchema, E = Effect> = {
  resource: Pick<RequestResource<S>, 'id' | 'kind' | 'policyVersion' | 'scope'>;
  actions: Record<ActionOf<S>, E>;
  outputs: unknown[];
  /**
   * Attribute-schema validation failures (`schemas` engine option). Present —
   * regardless of `includeMeta` — whenever validation ran and failed: under
   * `enforcement: 'reject'` the actions are all denied, under `'warn'` the
   * decision is unaffected.
   */
  validationErrors?: AttributeValidationError[];
  meta?: {
    actions: Record<string, {
      matchedPolicy?: string;
      matchedRule?: string;
      matchedScope?: string;
      reason?: KerberosDecisionReason;
      /** Error class name for `'evaluation-error'` fail-closed denials. */
      errorName?: string;
      /** The `ALX_ERR_*` code of that error — what alerts should match. */
      errorCode?: string;
    }>;
    /**
     * Every active imported derived role. Relation-backed roles are listed
     * only when a rule of the requested actions references them (only those
     * are resolved).
     */
    effectiveDerivedRoles: string[];
    resolution?: KerberosResolutionTraceEntry[];
  };
};

export type CheckResourcesResponse<S extends KerberosSchema = AnySchema, E = Effect> = {
  reqId?: string;
  kerberosCallId: string;
  results: CheckResourcesResult<S, E>[];
};

export class Kerberos<S extends KerberosSchema = AnySchema> {
  constructor(policies: KerberosPolicy<S>[], derivedRoles: KerberosDerivedRoles<S>[], options?: KerberosOptions<S>);
  static generateCallId(): string;
  static normalizeScope(scope?: string): string;
  static getScopeSearchChain(scope?: string): string[];
  /** The policy as an instance of its class; a shape is checked, an instance returned as it is. */
  static parsePolicy(policy: unknown): ResourcePolicy | PrincipalPolicy | RolePolicy;
  /** A derived-roles set as an instance; a shape is checked, an instance returned as it is. */
  static parseDerivedRoles(roles: unknown): DerivedRoles;
  /** Checks a request and builds the object conditions receive (`P`, `R` and the rest). */
  static parseRequest(request: {
    principal: RequestPrincipal;
    resource: RequestResource;
    actions: string[];
    reqId?: string;
    callId?: string;
    includeMeta?: boolean;
  }): Record<string, unknown>;
  /** Checks `isAllowed` arguments and returns them; throws `KerberosValidationError`. */
  static parseIsAllowedArgs(args: unknown): IsAllowedArgs;
  /** Checks `checkResources` arguments and returns them; throws `KerberosValidationError`. */
  static parseCheckResourcesArgs(args: unknown): CheckResourcesArgs;
  /** Checks `planResources` arguments and returns them; throws `KerberosValidationError`. */
  static parsePlanResourcesArgs(args: unknown): PlanResourcesArgs;
  /**
   * Whether the principal may perform one action on one resource. Rejects with
   * the error of a failed evaluation, or resolves to `false` with
   * `onError: 'deny'`; malformed arguments always reject.
   */
  isAllowed<K extends ResourceKindOf<S>>(args: IsAllowedArgs<S, K>): Promise<boolean>;
  /** Subscribes to a lifecycle event (see {@link KerberosEvents}). Chainable; unknown event names are type errors (and a `TypeError` at runtime). */
  on<E extends keyof KerberosEvents>(event: E, listener: KerberosEvents[E]): this;
  once<E extends keyof KerberosEvents>(event: E, listener: KerberosEvents[E]): this;
  off<E extends keyof KerberosEvents>(event: E, listener: KerberosEvents[E]): this;
  removeAllListeners(event?: keyof KerberosEvents): this;
  listenerCount(event: keyof KerberosEvents): number;
  /**
   * Evaluates several resources and actions for one principal.
   * `results[i]` answers `resources[i]`. A resource whose evaluation fails is
   * denied on its own and does not fail the others.
   */
  checkResources(args: CheckResourcesArgs<S>, effectAsBoolean: true): Promise<CheckResourcesResponse<S, boolean>>;
  checkResources(args: CheckResourcesArgs<S>, effectAsBoolean?: false): Promise<CheckResourcesResponse<S, Effect>>;
  checkResources(
    args: CheckResourcesArgs<S>,
    effectAsBoolean?: boolean,
  ): Promise<CheckResourcesResponse<S, Effect | boolean>>;
  /**
   * The condition a resource must meet for the principal to perform the
   * action, as a filter for a database query. With several actions, all of them
   * must be allowed.
   */
  planResources<K extends ResourceKindOf<S>>(args: PlanResourcesArgs<S, K>): Promise<PlanResourcesResponse<S>>;
}
