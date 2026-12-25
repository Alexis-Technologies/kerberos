const { JsonSchemas, TypeBoxSchemas, ZodSchemas } = require('../../schemas/index.js');

// Deny reasons recorded in meta.actions entries (see KerberosDecisionReason in
// index.d.ts): 'policy-miss' entries carry NO matchedPolicy at all, which is
// why every action-metadata field below is optional. 'evaluation-error' marks
// fail-closed denials from a rejected per-resource evaluation in
// checkResources (paired with errorName and errorCode).
const DECISION_REASONS = ['policy-miss', 'rule-miss', 'condition-not-met', 'evaluation-error', 'invalid-attributes'];

const POLICY_TRACE_SOURCES = ['principal', 'role', 'resource'];

class MetadataZodSchemas extends ZodSchemas {
  static buildActionMetadata(z) {
    return z.object({
      matchedPolicy: z.string().optional(),
      matchedRule: z.string().optional(),
      matchedScope: z.string().optional(),
      reason: z.enum(DECISION_REASONS).optional(),
      errorName: z.string().optional(),
      errorCode: z.string().optional(),
    });
  }

  static buildActionsMetadata(z) {
    return z.record(z.string(), MetadataZodSchemas.buildActionMetadata(z));
  }

  static buildResolutionTraceEntry(z) {
    return z.union([
      z.object({
        source: z.enum(POLICY_TRACE_SOURCES),
        id: z.string(),
        version: z.string(),
        scopesSearched: z.array(z.string()),
        matchedScope: z.string().nullable(),
        origin: z.literal('cache').optional(),
      }),
      z.object({
        source: z.literal('relations'),
        name: z.string(),
        relation: z.string(),
        matched: z.boolean(),
        reason: z.literal('no-relations-resolver').optional(),
      }),
      z.object({
        source: z.literal('derivedRoles'),
        name: z.string(),
        matched: z.boolean(),
        origin: z.literal('cache').optional(),
      }),
    ]);
  }

  static buildShape(z) {
    return z.object({
      actions: MetadataZodSchemas.buildActionsMetadata(z),
      effectiveDerivedRoles: z.array(z.string()).optional(),
      resolution: z.array(MetadataZodSchemas.buildResolutionTraceEntry(z)).optional(),
    });
  }
}

class MetadataJsonSchemas extends JsonSchemas {
  static buildActionMetadata() {
    return JsonSchemas.buildObjectShape(
      {
        matchedPolicy: { type: 'string' },
        matchedRule: { type: 'string' },
        matchedScope: { type: 'string' },
        reason: { type: 'string', enum: DECISION_REASONS },
        errorName: { type: 'string' },
        errorCode: { type: 'string' },
      },
      [],
    );
  }

  static buildActionsMetadata() {
    return JsonSchemas.buildRecordShape(MetadataJsonSchemas.buildActionMetadata());
  }

  static buildResolutionTraceEntry() {
    return {
      // `anyOf` (not a `type` array) keeps the schema valid under Ajv strict
      // mode without the allowUnionTypes option.
      anyOf: [
        JsonSchemas.buildObjectShape(
          {
            source: { type: 'string', enum: POLICY_TRACE_SOURCES },
            id: { type: 'string' },
            version: { type: 'string' },
            scopesSearched: { type: 'array', items: { type: 'string' } },
            matchedScope: { anyOf: [{ type: 'string' }, { type: 'null' }] },
            origin: { type: 'string', enum: ['cache'] },
          },
          ['source', 'id', 'version', 'scopesSearched', 'matchedScope'],
        ),
        JsonSchemas.buildObjectShape(
          {
            source: { type: 'string', enum: ['relations'] },
            name: { type: 'string' },
            relation: { type: 'string' },
            matched: { type: 'boolean' },
            reason: { type: 'string', enum: ['no-relations-resolver'] },
          },
          ['source', 'name', 'relation', 'matched'],
        ),
        JsonSchemas.buildObjectShape(
          {
            source: { type: 'string', enum: ['derivedRoles'] },
            name: { type: 'string' },
            matched: { type: 'boolean' },
            origin: { type: 'string', enum: ['cache'] },
          },
          ['source', 'name', 'matched'],
        ),
      ],
    };
  }

  static buildShape() {
    return JsonSchemas.buildObjectShape(
      {
        actions: MetadataJsonSchemas.buildActionsMetadata(),
        effectiveDerivedRoles: {
          type: 'array',
          items: { type: 'string' },
        },
        resolution: {
          type: 'array',
          items: MetadataJsonSchemas.buildResolutionTraceEntry(),
        },
      },
      ['actions'],
    );
  }
}

const literalsOf = (t, values) => {
  const literals = [];
  for (const value of values) literals.push(t.Literal(value));
  return t.Union(literals);
};

class MetadataTypeBoxSchemas extends TypeBoxSchemas {
  static buildActionMetadata(t) {
    return t.Object({
      matchedPolicy: t.Optional(t.String()),
      matchedRule: t.Optional(t.String()),
      matchedScope: t.Optional(t.String()),
      reason: t.Optional(literalsOf(t, DECISION_REASONS)),
      errorName: t.Optional(t.String()),
      errorCode: t.Optional(t.String()),
    });
  }

  static buildActionsMetadata(t) {
    return t.Record(t.String(), MetadataTypeBoxSchemas.buildActionMetadata(t));
  }

  static buildResolutionTraceEntry(t) {
    return t.Union([
      t.Object({
        source: literalsOf(t, POLICY_TRACE_SOURCES),
        id: t.String(),
        version: t.String(),
        scopesSearched: t.Array(t.String()),
        matchedScope: t.Union([t.String(), t.Null()]),
        origin: t.Optional(t.Literal('cache')),
      }),
      t.Object({
        source: t.Literal('relations'),
        name: t.String(),
        relation: t.String(),
        matched: t.Boolean(),
        reason: t.Optional(t.Literal('no-relations-resolver')),
      }),
      t.Object({
        source: t.Literal('derivedRoles'),
        name: t.String(),
        matched: t.Boolean(),
        origin: t.Optional(t.Literal('cache')),
      }),
    ]);
  }

  static buildShape(t) {
    return t.Object({
      actions: MetadataTypeBoxSchemas.buildActionsMetadata(t),
      effectiveDerivedRoles: t.Optional(t.Array(t.String())),
      resolution: t.Optional(t.Array(MetadataTypeBoxSchemas.buildResolutionTraceEntry(t))),
    });
  }
}

module.exports = {
  MetadataJsonSchemas,
  MetadataTypeBoxSchemas,
  MetadataZodSchemas,
};
