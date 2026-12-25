import { Schema } from '@alexify/metaschema';
import Ajv from 'ajv';
import { expectAssignable, expectError, expectNotAssignable } from 'tsd';
import { z } from 'zod';

import { Kerberos } from '../../index.js';
import type { AttributeSchemaDefinition, KerberosOptions, StandardSchema } from '../../index.js';

const ajv = new Ajv();

// Schemas of any library that implements Standard Schema.
expectAssignable<StandardSchema>(z.object({ amount: z.number() }));
expectAssignable<StandardSchema>(Schema.from({ amount: 'number' }));
expectNotAssignable<StandardSchema>({ type: 'object' });

// A function, a compiled Ajv schema and a JSON Schema.
expectAssignable<AttributeSchemaDefinition>((attr: unknown) => (attr ? [] : ['missing']));
expectAssignable<AttributeSchemaDefinition>(ajv.compile({ type: 'object' }));
expectAssignable<AttributeSchemaDefinition>({ type: 'object', required: ['amount'] });
expectNotAssignable<AttributeSchemaDefinition>('expense.json');

expectAssignable<KerberosOptions>({
  schemas: { enforcement: 'warn', definitions: { a: { type: 'object' } }, compile: (schema) => ajv.compile(schema) },
});

// The backends of 4.x.
expectError(new Kerberos([], [], { z }));
expectError(new Kerberos([], [], { ajv }));
