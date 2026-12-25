const { ResourcePolicy } = require('../resource-policy/index.js');
const { PrincipalPolicy } = require('../principal-policy/index.js');
const { RolePolicy } = require('../role-policy/index.js');
const { DerivedRoles } = require('../derived-roles/index.js');
const { JsonSchemas, TypeBoxSchemas, ZodSchemas } = require('./index.js');

class KerberosZodSchemas extends ZodSchemas {
  static buildResourcePolicyInstance(z) {
    return z.instanceof(ResourcePolicy);
  }

  static buildPrincipalPolicyInstance(z) {
    return z.instanceof(PrincipalPolicy);
  }

  static buildRolePolicyInstance(z) {
    return z.instanceof(RolePolicy);
  }

  static buildDerivedRolesInstance(z) {
    return z.instanceof(DerivedRoles);
  }

  static buildIsAllowedArgs(z) {
    return z.object({
      reqId: z.string().optional(),
      principal: ZodSchemas.buildRequestPrincipal(z),
      action: z.string(),
      resource: ZodSchemas.buildRequestResource(z),
      includeMeta: z.boolean().optional(),
    });
  }

  static buildCheckResourcesArgs(z) {
    return z.object({
      reqId: z.string().optional(),
      principal: ZodSchemas.buildRequestPrincipal(z),
      resources: z
        .array(
          z.object({
            resource: ZodSchemas.buildRequestResource(z),
            actions: z.array(z.string()).nonempty(),
          }),
        )
        .nonempty(),
      includeMeta: z.boolean().optional(),
    });
  }

  // Exactly-one-of action/actions is enforced in planResources itself (a
  // manual check keeps the three backends' schemas simple and identical).
  static buildPlanResourcesArgs(z) {
    return z.object({
      reqId: z.string().optional(),
      principal: ZodSchemas.buildRequestPrincipal(z),
      resource: ZodSchemas.buildRequestPlanResource(z),
      action: z.string().optional(),
      actions: z.array(z.string()).nonempty().optional(),
      includeMeta: z.boolean().optional(),
    });
  }
}

class KerberosJsonSchemas extends JsonSchemas {
  static buildResourcePolicyInstance() {
    return JsonSchemas.buildInstanceOfShape(ResourcePolicy);
  }

  static buildPrincipalPolicyInstance() {
    return JsonSchemas.buildInstanceOfShape(PrincipalPolicy);
  }

  static buildRolePolicyInstance() {
    return JsonSchemas.buildInstanceOfShape(RolePolicy);
  }

  static buildDerivedRolesInstance() {
    return JsonSchemas.buildInstanceOfShape(DerivedRoles);
  }

  static buildIsAllowedArgs() {
    return JsonSchemas.buildObjectShape(
      {
        reqId: { type: 'string' },
        principal: JsonSchemas.buildRequestPrincipal(),
        action: { type: 'string' },
        resource: JsonSchemas.buildRequestResource(),
        includeMeta: { type: 'boolean' },
      },
      ['principal', 'action', 'resource'],
    );
  }

  static buildCheckResourcesArgs() {
    return JsonSchemas.buildObjectShape(
      {
        reqId: { type: 'string' },
        principal: JsonSchemas.buildRequestPrincipal(),
        resources: JsonSchemas.buildNonEmptyArrayShape(
          JsonSchemas.buildObjectShape(
            {
              resource: JsonSchemas.buildRequestResource(),
              actions: JsonSchemas.buildNonEmptyArrayShape({ type: 'string' }),
            },
            ['resource', 'actions'],
          ),
        ),
        includeMeta: { type: 'boolean' },
      },
      ['principal', 'resources'],
    );
  }

  static buildPlanResourcesArgs() {
    return JsonSchemas.buildObjectShape(
      {
        reqId: { type: 'string' },
        principal: JsonSchemas.buildRequestPrincipal(),
        resource: JsonSchemas.buildRequestPlanResource(),
        action: { type: 'string' },
        actions: JsonSchemas.buildNonEmptyArrayShape({ type: 'string' }),
        includeMeta: { type: 'boolean' },
      },
      ['principal', 'resource'],
    );
  }
}

class KerberosTypeBoxSchemas extends TypeBoxSchemas {
  static buildResourcePolicyInstance(t) {
    return TypeBoxSchemas.buildInstanceOfShape(t, ResourcePolicy);
  }

  static buildPrincipalPolicyInstance(t) {
    return TypeBoxSchemas.buildInstanceOfShape(t, PrincipalPolicy);
  }

  static buildRolePolicyInstance(t) {
    return TypeBoxSchemas.buildInstanceOfShape(t, RolePolicy);
  }

  static buildDerivedRolesInstance(t) {
    return TypeBoxSchemas.buildInstanceOfShape(t, DerivedRoles);
  }

  static buildIsAllowedArgs(t) {
    return t.Object({
      reqId: t.Optional(t.String()),
      principal: TypeBoxSchemas.buildRequestPrincipal(t),
      action: t.String(),
      resource: TypeBoxSchemas.buildRequestResource(t),
      includeMeta: t.Optional(t.Boolean()),
    });
  }

  static buildCheckResourcesArgs(t) {
    return t.Object({
      reqId: t.Optional(t.String()),
      principal: TypeBoxSchemas.buildRequestPrincipal(t),
      resources: TypeBoxSchemas.buildNonEmptyArrayShape(
        t,
        t.Object({
          resource: TypeBoxSchemas.buildRequestResource(t),
          actions: TypeBoxSchemas.buildNonEmptyArrayShape(t, t.String()),
        }),
      ),
      includeMeta: t.Optional(t.Boolean()),
    });
  }

  static buildPlanResourcesArgs(t) {
    return t.Object({
      reqId: t.Optional(t.String()),
      principal: TypeBoxSchemas.buildRequestPrincipal(t),
      resource: TypeBoxSchemas.buildRequestPlanResource(t),
      action: t.Optional(t.String()),
      actions: t.Optional(TypeBoxSchemas.buildNonEmptyArrayShape(t, t.String())),
      includeMeta: t.Optional(t.Boolean()),
    });
  }
}

module.exports = {
  KerberosJsonSchemas,
  KerberosTypeBoxSchemas,
  KerberosZodSchemas,
};
