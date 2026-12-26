import type { PolicyCodec, PolicyExprDescriptor } from './index.js';

/** What {@link createSafeExprCodec} returns: both directions, and the pieces they are made of. */
export type SafeExprCodec = PolicyCodec & {
  isExprDescriptor(value: unknown): value is PolicyExprDescriptor;
  compileExpr(expr: string): (ctx: Record<string, unknown>) => unknown;
  serialize(policyShape: unknown): unknown;
};

/**
 * Creates the built-in security-first policy codec.
 *
 * Requires a pre-configured `jsep` instance: the caller registers the jsep
 * plugins before passing it.
 *
 * ```ts
 * import jsep from 'jsep';
 * import jsepObject from '@jsep-plugin/object';
 * import jsepTernary from '@jsep-plugin/ternary';
 * import jsepNew from '@jsep-plugin/new';
 *
 * jsep.plugins.register(jsepObject, jsepTernary, jsepNew);
 * jsep.addUnaryOp('typeof');
 *
 * const codec = createSafeExprCodec({ jsep });
 * const policy = deserializePolicy(document, codec);
 * const cache = createPolicyCache(keyv, { codec });
 * ```
 */
export function createSafeExprCodec(options: {
  jsep: (expr: string) => unknown;
  roots?: string[];
  /**
   * Semantics of `<`, `<=`, `>`, `>=`. `'strict'` (default) follows CEL:
   * number/number, string/string and boolean/boolean compare, every other
   * pairing throws `KerberosExprError` instead of coercing. `'js'` restores
   * JavaScript coercion (`"500" < 1000` === true).
   */
  relational?: 'strict' | 'js';
  /** Max distinct cached expression ASTs (FIFO eviction). Default 1000. */
  maxCachedExprs?: number;
  /** Max expression string length in characters. Default 4096. */
  maxExprLength?: number;
  /** Max AST nesting depth. Default 32. */
  maxDepth?: number;
  /** Max length of strings BUILT by expressions (repeat/padStart/padEnd). Default 1_000_000; Infinity disables. */
  maxBuiltStringLength?: number;
}): SafeExprCodec;

/**
 * Serializes a policy/derived-roles shape into a JSON-safe document.
 * Throws `KerberosExprError` if any raw JS function is encountered.
 * Pass `{ jsep }` to also validate each `{ $expr }` string via full AST parse.
 */
export function serializePolicy(shape: unknown, options?: { jsep?: (expr: string) => unknown }): unknown;

/**
 * Deserializes a JSON-safe policy/derived-roles document using the provided codec.
 * Requires `codec.deserialize` (e.g. from `createSafeExprCodec({ jsep })`).
 */
export function deserializePolicy(json: unknown, codec: PolicyCodec): unknown;
