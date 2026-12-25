import type {
  Effect,
  Kerberos,
  RequestPrincipal,
  RequestResource,
} from './index.js';

export type PrincipalMockSchema = RequestPrincipal & { name: string };
export class PrincipalMock {
  constructor(schema: PrincipalMockSchema);
  get id(): string;
  get name(): string;
  get roles(): string[];
  get attr(): Record<string, unknown> | undefined;
  get policyVersion(): string | undefined;
  get scope(): string | undefined;
}

export type PrincipalsMockSchema =
  | [PrincipalMock, ...PrincipalMock[]]
  | Record<string, Omit<PrincipalMockSchema, 'name'>>;
export class PrincipalsMock {
  constructor(schemas: PrincipalsMockSchema);
  get mocks(): PrincipalMock[];
  get(name: string): PrincipalMock | undefined;
}

export type ResourceMockSchema = RequestResource & { name: string };
export class ResourceMock {
  constructor(schema: ResourceMockSchema);
  get id(): string;
  get name(): string;
  get kind(): string;
  get attr(): Record<string, unknown> | undefined;
  get policyVersion(): string | undefined;
  get scope(): string | undefined;
}

export type ResourcesMockSchema =
  | [ResourceMock, ...ResourceMock[]]
  | Record<string, Omit<ResourceMockSchema, 'name'>>;
export class ResourcesMock {
  constructor(schemas: ResourcesMockSchema);
  get mocks(): ResourceMock[];
  get(name: string): ResourceMock | undefined;
  getById(id: string): ResourceMock | undefined;
}

export type Describe = (name: string, fn: () => void) => void;
export type It = (name: string, fn: () => void) => void;
export type Assert = {
  ok(value: unknown, message?: string): void;
  strictEqual(actual: unknown, expected: unknown, message?: string): void;
};

export type KerberosTestInputSchema = {
  principals: PrincipalsMock | string[];
  resources: ResourcesMock | string[];
  actions: string[] | Set<string>;
};
export type KerberosTestExpectedItemSchema = {
  principal: PrincipalMock | string;
  resource: ResourceMock | string;
  actions: Record<string, Effect | boolean>;
  /** Optional: deep-compared against the checkResources response outputs for this resource. */
  outputs?: unknown[];
};
export type KerberosTestSchema = {
  name: string;
  input: KerberosTestInputSchema;
  expected: KerberosTestExpectedItemSchema[];
};
export class KerberosTest {
  constructor(schema: KerberosTestSchema, kerberos?: Kerberos);
  run(
    {
      kerberos,
      principals,
      resources,
      effectAsBoolean,
    }: {
      kerberos?: Kerberos;
      principals?: PrincipalsMock[];
      resources?: ResourcesMock[];
      effectAsBoolean?: boolean;
    },
    { describe, it, assert }: { describe: Describe; it: It; assert: Assert },
  ): void;
}

export type TestsPolicySchema = {
  name: string;
  principals: PrincipalsMock | PrincipalsMockSchema;
  resources: ResourcesMock | ResourcesMockSchema;
  tests: KerberosTest[] | KerberosTestSchema[];
};
export class KerberosTests {
  constructor(kerberos: Kerberos, policies: [TestsPolicySchema, ...TestsPolicySchema[]]);
  static parseTests(tests: unknown, kerberos?: Kerberos): KerberosTest[];
  static buildPrincipalsMock(principals: unknown): PrincipalsMock;
  static buildResourcesMock(resources: unknown): ResourcesMock;
  run(
    { effectAsBoolean }: { effectAsBoolean?: boolean },
    { describe, it, assert }: { describe: Describe; it: It; assert: Assert },
  ): void;
}
