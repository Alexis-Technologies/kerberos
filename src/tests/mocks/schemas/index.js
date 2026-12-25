const { JsonSchemas, TypeBoxSchemas, ZodSchemas } = require('../../../schemas/index.js');

/** A record of mocks is keyed by name, so its entries need none. */
const withoutName = (required) => {
  const keys = [];
  for (const key of required) if (key !== 'name') keys.push(key);
  return keys;
};

class PrincipalMockZodSchemas extends ZodSchemas {
  static buildShape(z) {
    return z.object({ ...ZodSchemas.buildRequestPrincipal(z).shape, name: z.string() });
  }
}

class PrincipalMockJsonSchemas extends JsonSchemas {
  static buildShape() {
    return JsonSchemas.buildObjectShape(
      {
        ...JsonSchemas.buildRequestPrincipal().properties,
        name: { type: 'string' },
      },
      [...JsonSchemas.buildRequestPrincipal().required, 'name'],
    );
  }
}

class PrincipalMockTypeBoxSchemas extends TypeBoxSchemas {
  static buildShape(t) {
    return t.Object({
      ...TypeBoxSchemas.buildRequestPrincipal(t).properties,
      name: t.String(),
    });
  }
}

class PrincipalsMockZodSchemas extends PrincipalMockZodSchemas {
  static buildShape(z, PrincipalMock) {
    const principalShape = PrincipalMockZodSchemas.buildShape(z);
    return z.union([
      z.array(z.instanceof(PrincipalMock)).nonempty(),
      z.record(principalShape.shape.name, principalShape.omit({ name: true })),
    ]);
  }
}

class PrincipalsMockJsonSchemas extends PrincipalMockJsonSchemas {
  static buildShape(PrincipalMock) {
    return {
      anyOf: [
        JsonSchemas.buildNonEmptyArrayShape(JsonSchemas.buildInstanceOfShape(PrincipalMock)),
        JsonSchemas.buildRecordShape({
          ...PrincipalMockJsonSchemas.buildShape(),
          required: withoutName(PrincipalMockJsonSchemas.buildShape().required),
          properties: {
            ...PrincipalMockJsonSchemas.buildShape().properties,
          },
        }),
      ],
    };
  }
}

class PrincipalsMockTypeBoxSchemas extends PrincipalMockTypeBoxSchemas {
  static buildShape(t, PrincipalMock) {
    return t.Union([
      TypeBoxSchemas.buildNonEmptyArrayShape(t, TypeBoxSchemas.buildInstanceOfShape(t, PrincipalMock)),
      t.Record(
        t.String(),
        t.Object({
          id: t.String(),
          policyVersion: t.Optional(t.String()),
          scope: t.Optional(TypeBoxSchemas.buildScopeString(t)),
          roles: TypeBoxSchemas.buildNonEmptyArrayShape(t, t.String()),
          attr: t.Optional(TypeBoxSchemas.buildUnknownRecordShape(t)),
        }),
      ),
    ]);
  }
}

class ResourceMockZodSchemas extends ZodSchemas {
  static buildShape(z) {
    return z.object({ ...ZodSchemas.buildRequestResource(z).shape, name: z.string() });
  }
}

class ResourceMockJsonSchemas extends JsonSchemas {
  static buildShape() {
    return JsonSchemas.buildObjectShape(
      {
        ...JsonSchemas.buildRequestResource().properties,
        name: { type: 'string' },
      },
      [...JsonSchemas.buildRequestResource().required, 'name'],
    );
  }
}

class ResourceMockTypeBoxSchemas extends TypeBoxSchemas {
  static buildShape(t) {
    return t.Object({
      ...TypeBoxSchemas.buildRequestResource(t).properties,
      name: t.String(),
    });
  }
}

class ResourcesMockZodSchemas extends ResourceMockZodSchemas {
  static buildShape(z, ResourceMock) {
    const resourceShape = ResourceMockZodSchemas.buildShape(z);
    return z.union([
      z.array(z.instanceof(ResourceMock)).nonempty(),
      z.record(resourceShape.shape.name, resourceShape.omit({ name: true })),
    ]);
  }
}

class ResourcesMockJsonSchemas extends ResourceMockJsonSchemas {
  static buildShape(ResourceMock) {
    return {
      anyOf: [
        JsonSchemas.buildNonEmptyArrayShape(JsonSchemas.buildInstanceOfShape(ResourceMock)),
        JsonSchemas.buildRecordShape({
          ...ResourceMockJsonSchemas.buildShape(),
          required: withoutName(ResourceMockJsonSchemas.buildShape().required),
          properties: {
            ...ResourceMockJsonSchemas.buildShape().properties,
          },
        }),
      ],
    };
  }
}

class ResourcesMockTypeBoxSchemas extends ResourceMockTypeBoxSchemas {
  static buildShape(t, ResourceMock) {
    return t.Union([
      TypeBoxSchemas.buildNonEmptyArrayShape(t, TypeBoxSchemas.buildInstanceOfShape(t, ResourceMock)),
      t.Record(
        t.String(),
        t.Object({
          id: t.String(),
          kind: t.String(),
          policyVersion: t.Optional(t.String()),
          scope: t.Optional(TypeBoxSchemas.buildScopeString(t)),
          attr: t.Optional(TypeBoxSchemas.buildUnknownRecordShape(t)),
        }),
      ),
    ]);
  }
}

module.exports = {
  PrincipalMockJsonSchemas,
  PrincipalMockTypeBoxSchemas,
  PrincipalMockZodSchemas,
  PrincipalsMockJsonSchemas,
  PrincipalsMockTypeBoxSchemas,
  PrincipalsMockZodSchemas,
  ResourceMockJsonSchemas,
  ResourceMockTypeBoxSchemas,
  ResourceMockZodSchemas,
  ResourcesMockJsonSchemas,
  ResourcesMockTypeBoxSchemas,
  ResourcesMockZodSchemas,
};
