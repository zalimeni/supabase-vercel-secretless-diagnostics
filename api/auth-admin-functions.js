const { runAuthAdminFunctionsDiagnostics, serve } = require('../diagnostics-core');

module.exports = serve('Auth admin and functions', runAuthAdminFunctionsDiagnostics);
