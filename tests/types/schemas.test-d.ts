import * as metaschema from '@alexify/metaschema';
import { expectAssignable, expectError, expectType } from 'tsd';

import type { StandardSchema } from '../../index.js';
import { createSchemas } from '../../schemas.js';

const { args, documents, meta, policies } = createSchemas(metaschema);

for (const schema of [
  args.isAllowed,
  documents.resourcePolicy,
  policies.derivedRoles,
  documents.relationSchema,
  meta,
]) {
  expectAssignable<StandardSchema>(schema);
  expectType<boolean>(schema.check({}).valid);
}

expectError(createSchemas({}));
expectError(documents.resourcePolicies);
