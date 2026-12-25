const { parseRelationSchemaShape } = require('./validation/index.js');

const { Conditions } = require('../conditions/index.js');
const { KerberosRelationsError } = require('../errors.js');
const { messageOf } = require('../error-tools.js');
const { isAbsent, isRecord } = require('../options.js');

const schemaError = (message, cause) => new KerberosRelationsError(message, cause === undefined ? {} : { cause });
const tupleError = (message) => new KerberosRelationsError(message, { code: 'ALX_ERR_RELATION_TUPLE' });

// Characters reserved by the tuple/reference grammar. Names (definition,
// relation, permission, caveat) must never contain them, so string references
// like `document:readme#viewer@user:emilia` always parse unambiguously.
// `|` is reserved too: it is the field delimiter of admission keys
// (`buildAdmissionKey`) and arrow-edge keys — allowing it in names would make
// those encodings ambiguous ((`a`,`b|c`) vs (`a|b`,`c`) collide).
const RESERVED_NAME_CHARS = /[\s:#@*|]/;

const SUBJECT_WILDCARD_ID = '*';

const assertName = (kind, name, refuse = schemaError) => {
  if (typeof name !== 'string' || !name.length || RESERVED_NAME_CHARS.test(name)) {
    throw refuse(
      `Invalid ${kind} name "${name}" — names must be non-empty and must not contain whitespace, ":", "#", "@", "*" or "|"`,
    );
  }
  return name;
};

/**
 * Canonical key of an allowed-subject shape. Each relation precomputes the Set
 * of admissible keys at compile time, turning per-entry admission checks (one
 * per tuple/document entry) into a single O(1) Set lookup.
 */
const buildAdmissionKey = (type, relation, wildcard, caveat) =>
  `${type}|${relation ?? ''}|${wildcard ? '*' : ''}|${caveat ?? ''}`;

// An unknown key is refused everywhere: next to a known one it would be skipped,
// and a misspelled `caveat` or `all` grants more than the schema says.
const ROOT = new Set(['description', 'caveats', 'definitions']);
const DEFINITION = new Set(['relations', 'permissions']);
const SUBJECT_TYPE = new Set(['type', 'relation', 'wildcard', 'caveat']);
const EXCLUSION = new Set(['base', 'subtract']);
const TUPLE = new Set(['resource', 'relation', 'subject', 'caveat']);
const TUPLE_CAVEAT = new Set(['name', 'context']);

/** The operators of a permission and the keys each of them takes. */
const PERMISSION_OPERATORS = {
  via: new Set(['via', 'permission', 'all']),
  anyOf: new Set(['anyOf']),
  allOf: new Set(['allOf']),
  exclude: new Set(['exclude']),
};

const assertKeys = (record, keys, where, refuse = schemaError) => {
  for (const key of Object.keys(record)) if (!keys.has(key)) throw refuse(`${where} has an unknown key "${key}"`);
};

const assertFlag = (value, key, where) => {
  if (!isAbsent(value) && typeof value !== 'boolean') throw schemaError(`${where} — "${key}" must be a boolean`);
};

const toMap = (record) => {
  const map = new Map();
  for (const key of Object.keys(record)) map.set(key, record[key]);
  return map;
};

/** The string forms of a subject type: `user`, `user:*` and `group#member`. */
const parseSubjectTypeRef = (text) => {
  if (text.endsWith(':*')) return { type: text.slice(0, -2), wildcard: true };
  const hash = text.indexOf('#');
  return hash === -1 ? { type: text } : { type: text.slice(0, hash), relation: text.slice(hash + 1) };
};

// Deep-freezes a compiled rewrite node (children/base/subtract arrays included).
const freezeRewriteNode = (node) => {
  if (node.children) {
    for (const child of node.children) freezeRewriteNode(child);
    Object.freeze(node.children);
  }
  if (node.base) freezeRewriteNode(node.base);
  if (node.subtract) {
    for (const child of node.subtract) freezeRewriteNode(child);
    Object.freeze(node.subtract);
  }
  return Object.freeze(node);
};

/** Parses an object reference string (`type:id`) into its parts. */
const parseObjectRef = (ref, label = 'object') => {
  if (typeof ref !== 'string') {
    throw tupleError(`Invalid ${label} reference — expected a "type:id" string`);
  }
  const separator = ref.indexOf(':');
  if (separator <= 0 || separator === ref.length - 1) {
    throw tupleError(`Invalid ${label} reference "${ref}" — expected "type:id"`);
  }
  return { type: ref.slice(0, separator), id: ref.slice(separator + 1) };
};

/**
 * Parses a subject reference string (`type:id`, `type:*` or `type:id#relation`)
 * into its parts. A `*` id denotes the type-wide wildcard subject.
 */
const parseSubjectRef = (ref) => {
  if (typeof ref !== 'string') {
    throw tupleError('Invalid subject reference — expected a "type:id" string');
  }
  let base = ref;
  let relation = null;
  const hash = ref.indexOf('#');
  if (hash !== -1) {
    relation = ref.slice(hash + 1);
    base = ref.slice(0, hash);
    if (!relation) throw tupleError(`Invalid subject reference "${ref}" — empty subject relation`);
  }
  const { type, id } = parseObjectRef(base, 'subject');
  if (relation !== null && id === SUBJECT_WILDCARD_ID) {
    throw tupleError(`Invalid subject reference "${ref}" — a wildcard subject cannot have a relation`);
  }
  return { type, id, relation };
};

/**
 * Parses a relationship tuple in either the canonical string form
 * (`resourceType:id#relation@subjectType:id[#subjectRelation]`) or the object
 * form (`{ resource, relation, subject, caveat? }`).
 */
const parseTuple = (raw) => {
  if (typeof raw === 'string') {
    // Resource ids must not contain `#`/`@` so the first `#` and the first `@`
    // after it are unambiguous separators (subject ids may still contain `@`,
    // e.g. email-like ids).
    const hash = raw.indexOf('#');
    const at = hash === -1 ? -1 : raw.indexOf('@', hash + 1);
    if (hash === -1 || at === -1) {
      throw tupleError(`Invalid tuple "${raw}" — expected "resourceType:id#relation@subjectType:id[#subjectRelation]"`);
    }
    return {
      resource: parseObjectRef(raw.slice(0, hash), 'resource'),
      relation: assertName('relation', raw.slice(hash + 1, at), tupleError),
      subject: parseSubjectRef(raw.slice(at + 1)),
      caveat: null,
    };
  }

  if (isRecord(raw)) {
    assertKeys(raw, TUPLE, 'A tuple', tupleError);
    let caveat = null;
    if (!isAbsent(raw.caveat)) {
      const isCaveat = isRecord(raw.caveat) && typeof raw.caveat.name === 'string';
      if (!isCaveat || !(isAbsent(raw.caveat.context) || isRecord(raw.caveat.context))) {
        throw tupleError('Invalid tuple caveat — expected { name, context? }');
      }
      assertKeys(raw.caveat, TUPLE_CAVEAT, 'A tuple caveat', tupleError);
      caveat = { name: raw.caveat.name, context: raw.caveat.context ?? null };
    }
    return {
      resource: parseObjectRef(raw.resource, 'resource'),
      relation: assertName('relation', raw.relation, tupleError),
      subject: parseSubjectRef(raw.subject),
      caveat,
    };
  }

  throw tupleError('Invalid tuple — expected a canonical string or a { resource, relation, subject } object');
};

/**
 * Compiled ReBAC schema: definitions with relations (allowed subject types)
 * and permissions (userset-rewrite trees), plus a caveat registry.
 *
 * The compiled representation mirrors SpiceDB's `core.UsersetRewrite` algebra:
 * permission expressions lower to `{ kind: 'ref' | 'arrow' | 'union' |
 * 'intersection' | 'exclusion' }` nodes. All cross-references are validated
 * fail-fast at construction — an invalid schema must never make it into a
 * running resolver.
 */
class RelationSchema {
  /** Parses a relation schema shape with the configured validation backend. */
  static parseShape(shape, options = {}) {
    return parseRelationSchemaShape(shape, options);
  }

  /**
   * Builds the caveat condition for a definition. JSON-authored caveats use
   * `{ match: { $expr } }` descriptors and require a codec to compile — the
   * same eval-free path used for dynamic policies.
   */
  static parseCaveat(name, def, options = {}) {
    if (def instanceof Conditions) return def;
    if (!def || typeof def !== 'object' || !Object.prototype.hasOwnProperty.call(def, 'match')) {
      throw schemaError(`Caveat "${name}" must define a "match" condition`);
    }

    let shape = def;
    const match = def.match;
    if (match && typeof match === 'object' && Object.prototype.hasOwnProperty.call(match, '$expr')) {
      if (typeof options.codec?.deserialize !== 'function') {
        throw schemaError(
          `Caveat "${name}" uses an { $expr } descriptor — provide a codec ` +
            "(e.g. createSafeExprCodec({ jsep, roots: ['P', 'ctx'] })) to compile it",
        );
      }
      try {
        shape = options.codec.deserialize(def);
      } catch (error) {
        throw schemaError(`Failed to compile caveat "${name}": ${messageOf(error)}`, error);
      }
    }

    // `schema`/`codec` are relation-schema options and must not leak into the
    // Conditions parser (an explicit schema there would validate the wrong shape).
    const { schema, codec, ...conditionOptions } = options;
    try {
      return new Conditions(shape, conditionOptions);
    } catch (error) {
      throw schemaError(`Invalid caveat "${name}": ${messageOf(error)}`, error);
    }
  }

  #shape = null;

  /** @type {Map<string, Conditions>} */
  #caveats = new Map();

  /** @type {Map<string, { relations: Map<string, unknown[]>, permissions: Map<string, unknown> }>} */
  #definitions = new Map();

  constructor(shape, options = {}) {
    this.#shape = RelationSchema.parseShape(shape, options);
    const root = this.#shape?.relationSchema;
    if (!isRecord(root)) throw schemaError('A relation schema must define a "relationSchema" object');
    assertKeys(root, ROOT, 'relationSchema');
    this.#compileCaveats(root.caveats, options);
    this.#compileDefinitions(root.definitions);
  }

  get shape() {
    return this.#shape;
  }

  // Introspection getters return defensive copies: the compiled schema is an
  // authorization integrity boundary — handing out the live Maps would let
  // post-construction mutation bypass every fail-fast compile check.
  get definitions() {
    const copy = new Map();
    for (const type of this.#definitions.keys()) {
      const { relations, permissions } = this.#definitions.get(type);
      copy.set(type, { relations: new Map(relations), permissions: new Map(permissions) });
    }
    return copy;
  }

  get caveats() {
    return new Map(this.#caveats);
  }

  hasDefinition(type) {
    return this.#definitions.has(type);
  }

  /** Returns the normalized allowed-subject refs of a relation, or undefined. */
  getRelationSubjects(type, name) {
    return this.#definitions.get(type)?.relations.get(name)?.refs;
  }

  /**
   * Returns the precomputed admission-key Set of a relation (see
   * `buildAdmissionKey`), or undefined when `name` is not a relation.
   */
  getRelationAdmission(type, name) {
    return this.#definitions.get(type)?.relations.get(name)?.admission;
  }

  /** Returns the compiled rewrite node of a permission, or undefined. */
  getPermissionNode(type, name) {
    return this.#definitions.get(type)?.permissions.get(name);
  }

  /** Whether `name` is checkable on `type` (declared as a relation or a permission). */
  isCheckable(type, name) {
    const definition = this.#definitions.get(type);
    return Boolean(definition && (definition.relations.has(name) || definition.permissions.has(name)));
  }

  getCaveat(name) {
    return this.#caveats.get(name);
  }

  #compileCaveats(caveats, options) {
    if (caveats === undefined || caveats === null) return;
    if (typeof caveats !== 'object' || Array.isArray(caveats)) {
      throw schemaError('relationSchema.caveats must be an object of named caveats');
    }
    for (const name of Object.keys(caveats)) {
      assertName('caveat', name);
      this.#caveats.set(name, RelationSchema.parseCaveat(name, caveats[name], options));
    }
  }

  #compileDefinitions(definitions) {
    if (!definitions || typeof definitions !== 'object' || Array.isArray(definitions)) {
      throw schemaError('relationSchema.definitions must be a non-empty object');
    }
    const types = Object.keys(definitions);
    if (types.length === 0) {
      throw schemaError('relationSchema.definitions must declare at least one definition');
    }

    // Pass 1: register every definition with raw members so cross-definition
    // references validate in pass 2 regardless of declaration order.
    for (const type of types) {
      const def = definitions[type];
      assertName('definition', type);
      if (!isRecord(def)) throw schemaError(`Definition "${type}" must be an object`);
      assertKeys(def, DEFINITION, `Definition "${type}"`);
      for (const key of DEFINITION) {
        if (!isAbsent(def[key]) && !isRecord(def[key])) {
          throw schemaError(`Definition "${type}" — "${key}" must be an object`);
        }
      }
      const relations = toMap(def.relations ?? {});
      const permissions = toMap(def.permissions ?? {});
      for (const name of relations.keys()) assertName('relation', name);
      for (const name of permissions.keys()) {
        assertName('permission', name);
        if (relations.has(name)) {
          throw schemaError(`Definition "${type}" declares "${name}" as both a relation and a permission`);
        }
      }
      this.#definitions.set(type, { relations, permissions });
    }

    // Pass 2: normalize subject refs (building both the ref list and the
    // O(1) admission-key Set in the same pass), then compile permission
    // expressions. Relations are normalized before permissions so arrow
    // validation can rely on the normalized tupleset refs of the same
    // definition.
    for (const type of types) {
      const { relations, permissions } = this.#definitions.get(type);
      for (const name of relations.keys()) {
        const refs = relations.get(name);
        if (!Array.isArray(refs) || !refs.length) {
          throw schemaError(`Relation "${type}#${name}" must declare a non-empty array of subject types`);
        }
        const normalizedRefs = [];
        const admission = new Set();
        for (const ref of refs) {
          // Refs and rewrite nodes are frozen at compile time — the compiled
          // schema is an integrity boundary and must stay immutable. (Freezing
          // a Set does not disable .add, so the admission Set is documented
          // read-only instead.)
          const normalized = Object.freeze(this.#normalizeSubjectTypeRef(ref, `${type}#${name}`));
          normalizedRefs.push(normalized);
          admission.add(
            buildAdmissionKey(normalized.type, normalized.relation, normalized.wildcard, normalized.caveat),
          );
        }
        relations.set(name, { refs: Object.freeze(normalizedRefs), admission });
      }
      for (const name of permissions.keys()) {
        const node = this.#compilePermissionExpr(type, name, permissions.get(name));
        permissions.set(name, freezeRewriteNode(node));
      }
    }
  }

  // 'user' | 'user:*' | 'group#member' | { type, relation?, wildcard?, caveat? }
  #normalizeSubjectTypeRef(raw, where) {
    const ref = typeof raw === 'string' ? parseSubjectTypeRef(raw) : raw;
    if (!isRecord(ref)) throw schemaError(`Relation "${where}" has an invalid subject type reference`);
    assertKeys(ref, SUBJECT_TYPE, `A subject type of relation "${where}"`);
    assertFlag(ref.wildcard, 'wildcard', `Relation "${where}"`);
    const { type } = ref;
    const relation = ref.relation ?? null;
    const wildcard = ref.wildcard === true;
    const caveat = ref.caveat ?? null;

    assertName('subject type', type);
    if (relation !== null) assertName('subject relation', relation);
    if (caveat !== null) assertName('caveat', caveat);
    if (wildcard && relation !== null) {
      throw schemaError(`Relation "${where}" — a wildcard subject type cannot have a subject relation`);
    }
    if (!this.#definitions.has(type)) {
      throw schemaError(`Relation "${where}" references unknown definition "${type}"`);
    }
    if (relation !== null) {
      // Subject relations must reference RELATIONS, never permissions: the
      // reverse index / subject-closure BFS walks stored tuples only and
      // cannot expand a computed permission — admitting one here would make
      // check() and lookupResources() disagree (silent false negatives).
      const target = this.#definitions.get(type);
      if (!target.relations.has(relation)) {
        const hint = target.permissions.has(relation)
          ? ' — subject relations must reference a relation, not a permission'
          : '';
        throw schemaError(`Relation "${where}" references unknown subject relation "${type}#${relation}"${hint}`);
      }
    }
    if (caveat !== null && !this.#caveats.has(caveat)) {
      throw schemaError(`Relation "${where}" references unknown caveat "${caveat}"`);
    }

    return { type, relation, wildcard, caveat };
  }

  #compileChildren(type, permName, children, operator) {
    if (!Array.isArray(children) || !children.length) {
      throw schemaError(`Permission "${type}#${permName}" — "${operator}" must be a non-empty array`);
    }
    const compiledChildren = [];
    for (const child of children) compiledChildren.push(this.#compilePermissionExpr(type, permName, child));
    return compiledChildren;
  }

  #compilePermissionExpr(type, permName, expr) {
    const where = `${type}#${permName}`;

    if (typeof expr === 'string') {
      if (expr === permName) {
        // Direct self-reference can never terminate — it would only hit the
        // runtime depth guard. (Indirect cycles through other permissions are
        // still only caught at runtime, like in SpiceDB.)
        throw schemaError(`Permission "${where}" directly references itself`);
      }
      if (!this.isCheckable(type, expr)) {
        throw schemaError(`Permission "${where}" references unknown relation or permission "${expr}"`);
      }
      return { kind: 'ref', name: expr };
    }

    if (!isRecord(expr)) throw schemaError(`Permission "${where}" has an invalid expression`);

    // Own-property checks only: a prototype-injected operator key must not be
    // able to steer which branch compiles (mirrors Kerberos.parsePolicy).
    const has = (key) => Object.prototype.hasOwnProperty.call(expr, key);
    const operators = [];
    for (const operator of Object.keys(PERMISSION_OPERATORS)) if (has(operator)) operators.push(operator);
    if (operators.length !== 1) {
      throw schemaError(`Permission "${where}" must use exactly one of "via", "anyOf", "allOf" or "exclude"`);
    }
    assertKeys(expr, PERMISSION_OPERATORS[operators[0]], `Permission "${where}"`);
    assertFlag(expr.all, 'all', `Permission "${where}"`);

    if (has('anyOf')) return { kind: 'union', children: this.#compileChildren(type, permName, expr.anyOf, 'anyOf') };
    if (has('allOf')) {
      return { kind: 'intersection', children: this.#compileChildren(type, permName, expr.allOf, 'allOf') };
    }
    if (has('exclude')) {
      const exclude = expr.exclude;
      if (!isRecord(exclude) || !Object.prototype.hasOwnProperty.call(exclude, 'base')) {
        throw schemaError(`Permission "${where}" — "exclude" must be a { base, subtract } object`);
      }
      assertKeys(exclude, EXCLUSION, `Permission "${where}" — "exclude"`);
      return {
        kind: 'exclusion',
        base: this.#compilePermissionExpr(type, permName, exclude.base),
        subtract: this.#compileChildren(type, permName, exclude.subtract, 'exclude.subtract'),
      };
    }

    // Arrow (tuple-to-userset): via must be a relation of this definition whose
    // subject types are all direct object refs — SpiceDB forbids wildcards and
    // subject relations in tupleset relations, which keeps traversal
    // unambiguous. The target must exist on every reachable type.
    const via = expr.via;
    const target = expr.permission;
    if (typeof target !== 'string' || !target.length) {
      throw schemaError(`Permission "${where}" — arrow requires a "permission" target name`);
    }
    const tupleset = this.#definitions.get(type).relations.get(via)?.refs;
    if (!tupleset) {
      throw schemaError(`Permission "${where}" — arrow "via" must reference a relation of "${type}" (got "${via}")`);
    }
    for (const ref of tupleset) {
      if (ref.wildcard || ref.relation !== null) {
        throw schemaError(
          `Permission "${where}" cannot arrow through "${via}" — tupleset relations must contain only direct object subject types (no wildcards or subject relations)`,
        );
      }
      if (!this.isCheckable(ref.type, target)) {
        throw schemaError(
          `Permission "${where}" — arrow target "${target}" does not exist on "${ref.type}" (reached via "${via}")`,
        );
      }
    }
    return { kind: 'arrow', via, target, all: expr.all === true };
  }
}

module.exports = {
  RelationSchema,
  buildAdmissionKey,
  parseObjectRef,
  parseSubjectRef,
  parseTuple,
};
