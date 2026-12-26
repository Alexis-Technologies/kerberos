import type { StandardSchema } from './index.js';

/** The part of `@alexify/metaschema` (4.0 or later) that {@link createSchemas} needs. */
export type MetaschemaLike<TSchema extends StandardSchema = StandardSchema> = {
  Schema: new (name: string, definition: never) => TSchema;
  Model: new (types: never, entities: never) => unknown;
};

/** The five documents of the package, by the name of their root key. */
export type KerberosDocumentSchemas<TSchema> = {
  /** `{ resourcePolicy: { ... } }`. */
  resourcePolicy: TSchema;
  /** `{ principalPolicy: { ... } }`. */
  principalPolicy: TSchema;
  /** `{ rolePolicy: { ... } }`. */
  rolePolicy: TSchema;
  /** `{ name, definitions, ... }`. */
  derivedRoles: TSchema;
  /** `{ relationSchema: { ... } }` of the `/relations` resolver. */
  relationSchema: TSchema;
};

export type KerberosSchemas<TSchema> = {
  /** Arguments of the three public methods, for the body of an endpoint. */
  args: {
    isAllowed: TSchema;
    checkResources: TSchema;
    planResources: TSchema;
  };
  /**
   * Policies as data, the way they are stored: conditions, outputs and
   * variables are `{ $expr }`. They export to JSON Schema.
   */
  documents: KerberosDocumentSchemas<TSchema>;
  /**
   * Policies in code: conditions, outputs and variables are functions or
   * instances of their classes. JSON Schema cannot express those fields.
   */
  policies: KerberosDocumentSchemas<TSchema>;
  /** The `meta` of a `checkResources` result with `includeMeta`. */
  meta: TSchema;
};

/**
 * The shapes of the package as metaschema schemas, for documents that are
 * checked before they are stored, request bodies and policy editors. The engine
 * needs none of this: it checks the same shapes on its own.
 *
 * What spans several documents stays with the engine: imports that resolve,
 * duplicate policies, the syntax of an expression.
 *
 * ```ts
 * import * as metaschema from '@alexify/metaschema';
 * import { createSchemas } from '@alexify/kerberos/schemas';
 *
 * const { documents } = createSchemas(metaschema);
 * const { valid, errors } = documents.resourcePolicy.check(document);
 * ```
 */
export function createSchemas<TSchema extends StandardSchema>(
  metaschema: MetaschemaLike<TSchema>,
): KerberosSchemas<TSchema>;
