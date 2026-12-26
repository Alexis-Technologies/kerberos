# Errors

Every error the package throws is one of its own classes with a `code` that starts with `ALX_ERR_`. Branch on `error.code`: the message is for people and may change, a code is part of the API and changes only in a major version.

```javascript
try {
  await kerberos.isAllowed(request);
} catch (error) {
  if (error.code === 'ALX_ERR_CACHE_TIMEOUT') return retryLater(error);
  throw error;
}
```

- `cause` is what failed underneath: a driver error, a user callback, a parser. Codes of Node.js and of other packages stay on it, so a missing policy file is `error.cause.code === 'ENOENT'`.
- `details` holds structured data. When arguments have the wrong shape, it is a list of `{ path, message }`, the path as a JSON pointer.
- Evaluation-phase errors follow the [`onError`](/guide/configuration#options) option. `KerberosValidationError` always throws.

## Classes

| Class | Thrown for | Exported from |
| ----- | ---------- | ------------- |
| `KerberosConfigError` | A wrong option, event name, listener or helper argument. Extends `TypeError`. | main entry |
| `KerberosPolicyError` | A policy or derived-roles document the engine refuses, or a condition of one that threw. | main entry |
| `KerberosValidationError` | Malformed method arguments (always propagates — a programming error, not a deny). | main entry |
| `KerberosCacheError` | A read of the store that keeps failing after the [`retry`](/guide/configuration#options) attempts. | main entry |
| `KerberosCodecError` | A cached policy or tuple document that is corrupt or fails to deserialize (see [Dynamic tuples](/guide/relations-resolver#dynamic-tuples-cache-backed)). | main entry |
| `KerberosExprError` | A `{ $expr }` string outside the [safe allowlist](/reference/safe-builtins), over a codec limit or not parseable. | main entry |
| `KerberosRelationsError` | An invalid relation schema or tuple, a guard hit while resolving, or a resolver that did not answer. | main entry |
| `KerberosHookError` | A lifecycle hook that threw, exceeded `hooksTimeoutMs` (`timedOut: true`) or returned an invalid replacement. `hook` names it. Follows `onError` in the engine, always propagates from the resolver; see [Hooks & events](/guide/hooks#error-contract). | main entry |
| `KerberosImportError` | A Cerbos document the importer cannot translate. `line` is set for YAML. | `/cerbos` |
| `KerberosLoaderError` | A policy file or bundle that cannot be read or trusted. `file` names it. | `/loader` |

## Codes

| Code | Class | When |
| ---- | ----- | ---- |
| `ALX_ERR_INVALID_OPTION` | `KerberosConfigError`, `KerberosValidationError` | A constructor option is missing, has the wrong type or is out of range. The validation class: an attribute-schema validator returned something other than a list. |
| `ALX_ERR_INVALID_LISTENER` | `KerberosConfigError` | An unknown event name, or a listener that is not a function. |
| `ALX_ERR_INVALID_ARGUMENT` | `KerberosConfigError`, `KerberosRelationsError` | A helper or a resolver method was called with the wrong arguments. |
| `ALX_ERR_INVALID_POLICY` | `KerberosPolicyError` | A policy or derived-roles document is malformed: an unknown effect or key, a rule that reaches nobody, an expression that was not compiled. |
| `ALX_ERR_DUPLICATE_POLICY` | `KerberosPolicyError` | Two policies share a name, version and scope, or two derived-roles sets a name. |
| `ALX_ERR_DUPLICATE_DERIVED_ROLE` | `KerberosPolicyError` | A derived role has two definitions, in one set or in two sets that one policy imports. |
| `ALX_ERR_UNRESOLVED_DERIVED_ROLE` | `KerberosPolicyError` | A policy imports a set, or a rule names a role, that nobody defines. |
| `ALX_ERR_ASYNC_CONDITION` | `KerberosPolicyError` | A condition or a variable returned a promise. |
| `ALX_ERR_CONDITION_FAILED` | `KerberosPolicyError` | A condition or variable function threw. `cause` is what it threw. |
| `ALX_ERR_VALIDATION` | `KerberosValidationError` | The arguments of a method are malformed. |
| `ALX_ERR_SCOPE_TOO_DEEP` | `KerberosValidationError` | A scope has more than 16 segments. |
| `ALX_ERR_SCHEMA_NOT_FOUND` | `KerberosValidationError` | A policy names an attribute schema that `schemas.definitions` does not hold. |
| `ALX_ERR_PLAN_NOT_TRANSLATABLE` | `KerberosValidationError` | `toCerbosQueryPlan` met a `relation` or `opaque` operand, or something that is not a plan. |
| `ALX_ERR_CACHE_READ` | `KerberosCacheError` | `cache.get` kept failing. |
| `ALX_ERR_CACHE_TIMEOUT` | `KerberosCacheError` | `cache.get` did not answer within `retry.timeoutMs`. |
| `ALX_ERR_UNAVAILABLE` | `KerberosCacheError` | The circuit of `retry.breaker` is open. `details.retryAfterMs` says when the next read is tried. |
| `ALX_ERR_CORRUPT_DOCUMENT` | `KerberosCodecError` | A cached document cannot be read. |
| `ALX_ERR_EXPR_SYNTAX` | `KerberosExprError` | An expression cannot be parsed. |
| `ALX_ERR_EXPR_FORBIDDEN` | `KerberosExprError` | An expression uses a name, operator, method or node outside the allowlist, or a raw function was serialized. |
| `ALX_ERR_EXPR_LIMIT` | `KerberosExprError` | An expression, or a string it builds, exceeds a codec limit. |
| `ALX_ERR_EXPR_TYPE` | `KerberosExprError` | A value has the wrong type: a comparison across types, a property of `null`, a method on a map, a condition that is truthy but not `true`. |
| `ALX_ERR_RELATION_SCHEMA` | `KerberosRelationsError` | The relation schema is invalid. |
| `ALX_ERR_RELATION_TUPLE` | `KerberosRelationsError` | A tuple, or an entry of a relation document, is malformed or not allowed by the schema. |
| `ALX_ERR_RELATION_DEPTH` | `KerberosRelationsError` | Resolving went deeper than `maxDepth`: the graph is recursive or too deep. |
| `ALX_ERR_RELATION_TRUNCATED` | `KerberosRelationsError` | A lookup found more than `maxResults` (unless `onTruncated` is `'ignore'`). |
| `ALX_ERR_RELATION_TIMEOUT` | `KerberosRelationsError` | The `relations` resolver did not answer within `relationsTimeoutMs`. |
| `ALX_ERR_RELATION_LOOKUP` | `KerberosRelationsError` | The `relations` resolver, or the lookup given to `expandRelationOperands`, failed or returned no list. `cause` is its error. |
| `ALX_ERR_REVERSE_INDEX` | `KerberosRelationsError` | `lookupResources` over cached tuples without `reverseIndex: true`. |
| `ALX_ERR_CAVEAT_FAILED` | `KerberosRelationsError` | The condition of a caveat threw. |
| `ALX_ERR_HOOK_FAILED` | `KerberosHookError` | A hook threw or returned invalid arguments. |
| `ALX_ERR_HOOK_TIMEOUT` | `KerberosHookError` | A hook did not settle within `hooksTimeoutMs`. |
| `ALX_ERR_IMPORT_SYNTAX` | `KerberosImportError` | The YAML, JSON or CEL is malformed. |
| `ALX_ERR_IMPORT_UNSUPPORTED` | `KerberosImportError` | The document is valid, and uses something Kerberos does not support. |
| `ALX_ERR_LOADER_READ` | `KerberosLoaderError` | A file or directory cannot be read. `cause` is the filesystem error. |
| `ALX_ERR_LOADER_WRITE` | `KerberosLoaderError` | The bundle cannot be written. The filesystem error is the `cause`. |
| `ALX_ERR_LOADER_FORMAT` | `KerberosLoaderError` | A file is not a policy document or a bundle. |
| `ALX_ERR_BUNDLE_INTEGRITY` | `KerberosLoaderError` | The content of a bundle does not match its stamp. |
