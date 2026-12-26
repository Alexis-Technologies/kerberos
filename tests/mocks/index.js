module.exports = {
  ...require('./derived-roles/common-roles.js'),
  ...require('./testdata/principals.js'),
  ...require('./testdata/resources.js'),
  ...require('./expense-policy.js'),
  ...require('./principal-policy.js'),
  ...require('./role-policy.js'),
  ...require('./expense-test.js'),
};
