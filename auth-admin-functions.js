// Probes of Supabase Auth admin, Edge Functions and Storage with Vercel Integration resource tokens.
// T is the resource token minted without a role (the gateway default, service_role). T_pg is minted with role
// postgres. P is the publishable key. Each case sends one fixed request to the project URL, and the result
// records the HTTP status, the error code fields of the body, the sb-error-code header and the layer that answered.
// Tokens, the publishable key and Authorization values never appear in a result.

const { redact } = require('./cross-tenant');

const GROUP = 'auth_admin_and_functions';
const PROBE_TIMEOUT_MS = 10_000;
const MAX_TEXT_CHARS = 200;
const TOKEN_PREFIX_CHARS = 12;
const TOKEN_CLAIMS = ['iss', 'sub', 'role', 'environment'];
const ERROR_FIELDS = ['code', 'error_code', 'error', 'statusCode'];
const SB_ERROR_HEADER = 'sb-error-code';
const UPPER_SNAKE_RE = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/;
const VERCEL_ISS_PREFIX = 'https://integrations.vercel.com/';
const BAD_JWT_MESSAGE = 'invalid JWT: unable to parse or verify signature';
const ADMIN_USERS_PATH = '/auth/v1/admin/users?per_page=1';

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const cut = (value) => String(value).slice(0, MAX_TEXT_CHARS);

function decodeClaims(token) {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    return isObject(payload) ? payload : null;
  } catch {
    return null;
  }
}

// Keeps the listed claims, and only scalar values.
function pickClaims(claims) {
  const picked = {};
  for (const name of TOKEN_CLAIMS) {
    const value = claims?.[name];
    if (typeof value === 'string') picked[name] = cut(value);
    else if (typeof value === 'number' || typeof value === 'boolean') picked[name] = value;
  }
  return picked;
}

// The token summary: at most the first characters of the token and the unverified claims iss, sub, role, environment.
function describeToken(token) {
  const claims = pickClaims(decodeClaims(token));
  return {
    prefix: token.slice(0, TOKEN_PREFIX_CHARS),
    ...Object.fromEntries(TOKEN_CLAIMS.map((name) => [name, claims[name] ?? null])),
  };
}

// Tells which layer answered. `path` is the request path, `headers` holds the response headers that matter
// (lower-case names) and `body` is the parsed JSON body (or null).
function classifyLayer({ path, headers, body }) {
  const b = isObject(body) ? body : {};
  const under = (prefix) => path.startsWith(prefix);
  if ('authorization_present' in b) return 'function';
  if (under('/functions/v1') && headers?.[SB_ERROR_HEADER]) return 'functions-ingress';
  if (under('/functions/v1') && typeof b.code === 'string' && UPPER_SNAKE_RE.test(b.code) && 'message' in b) {
    return 'functions-ingress';
  }
  if ('message' in b && 'hint' in b) return 'gateway';
  if (under('/auth/v1') && ('error_code' in b || (typeof b.msg === 'string' && typeof b.code === 'number'))) return 'gotrue';
  if (under('/storage/v1') && (Array.isArray(body) || 'statusCode' in b || 'error' in b)) return 'storage';
  // Outside /functions/v1 the gateway also sets sb-error-code (e.g. UNAUTHORIZED_MISSING_API_KEY).
  if (headers?.[SB_ERROR_HEADER]) return 'gateway';
  return 'unknown';
}

// The fields that the probe functions return. Only these are kept.
function pickFunctionFields(body) {
  return {
    function: typeof body.function === 'string' ? cut(body.function) : null,
    authorization_present: body.authorization_present === true,
    authorization_claims: isObject(body.authorization_claims) ? pickClaims(body.authorization_claims) : null,
    apikey_present: body.apikey_present === true,
    sb_api_key_present: body.sb_api_key_present === true,
    header_names: Array.isArray(body.header_names)
      ? body.header_names.filter((n) => typeof n === 'string').slice(0, 100).map(cut)
      : [],
  };
}

// Reduces a response to the fields that the results keep. The text is redacted before it is parsed.
function summarizeResponse({ path, status, headers = {}, text = '', secrets = [] }) {
  const safeText = redact(text, secrets);
  let body = null;
  try {
    body = JSON.parse(safeText);
  } catch {}
  const summary = { status, layer: classifyLayer({ path, headers, body }) };
  if (isObject(body)) {
    for (const name of ERROR_FIELDS) {
      if (typeof body[name] === 'string') summary[name] = cut(body[name]);
      else if (typeof body[name] === 'number') summary[name] = body[name];
    }
    const message = body.msg ?? body.message;
    if (typeof message === 'string') summary.message = cut(message);
    if (summary.layer === 'function') summary.function = pickFunctionFields(body);
  } else if (safeText) {
    summary.message = cut(safeText);
  }
  if (headers[SB_ERROR_HEADER]) summary.sb_error_code = cut(redact(headers[SB_ERROR_HEADER], secrets));
  return summary;
}

const firstMismatch = (...checks) => checks.find(([ok]) => !ok)?.[1] ?? null;
const isRejection = (status) => status === 401 || status === 403;

const badJwt = (o) =>
  firstMismatch(
    [o.status === 403, `expected HTTP 403, got ${o.status}`],
    [o.layer === 'gotrue', `expected layer gotrue, got ${o.layer}`],
    [o.error_code === 'bad_jwt', `expected error_code bad_jwt, got ${o.error_code ?? 'none'}`],
    [o.message?.startsWith(BAD_JWT_MESSAGE), `message does not start with "${BAD_JWT_MESSAGE}"`],
  );

const invalidAsymmetricJwt = (o) =>
  firstMismatch(
    [o.status === 401, `expected HTTP 401, got ${o.status}`],
    [o.layer === 'functions-ingress', `expected layer functions-ingress, got ${o.layer}`],
    [o.code === 'UNAUTHORIZED_ASYMMETRIC_JWT', `expected code UNAUTHORIZED_ASYMMETRIC_JWT, got ${o.code ?? 'none'}`],
    [o.message === 'Invalid JWT', `expected message "Invalid JWT", got "${o.message ?? 'none'}"`],
  );

const FORWARDED_BRANCH = 'flag on: the ingress accepted the request with the apikey header only';
const REJECTED_BRANCH = 'flag off: the ingress rejected the request with UNAUTHORIZED_NO_AUTH_HEADER';

// A case sends `method path` with the Authorization header from token (a name in tokens) and the apikey header
// when `apikey` is true. `match(observed)` returns null on a match or the reason for a mismatch.
// `outcome(observed)` is for cases that accept more than one outcome or only record it.
const CASES = [
  {
    id: 'A1',
    method: 'GET',
    path: ADMIN_USERS_PATH,
    token: 'T',
    apikey: true,
    request: 'GET /auth/v1/admin/users?per_page=1 with Authorization: Bearer T and apikey: P',
    expected: `HTTP 403 from gotrue, error_code bad_jwt, message starts with "${BAD_JWT_MESSAGE}"`,
    match: badJwt,
  },
  {
    id: 'A2',
    method: 'GET',
    path: ADMIN_USERS_PATH,
    token: 'T',
    apikey: false,
    request: 'GET /auth/v1/admin/users?per_page=1 with Authorization: Bearer T and no apikey',
    expected: 'HTTP 401 or 403 from gateway, message about the missing API key',
    match: (o) =>
      firstMismatch(
        [isRejection(o.status), `expected HTTP 401 or 403, got ${o.status}`],
        [o.layer === 'gateway', `expected layer gateway, got ${o.layer}`],
        [/api key/i.test(o.message ?? ''), `message does not mention the API key: "${o.message ?? 'none'}"`],
      ),
  },
  {
    id: 'A3',
    method: 'GET',
    path: ADMIN_USERS_PATH,
    token: null,
    apikey: true,
    request: 'GET /auth/v1/admin/users?per_page=1 with apikey: P and no Authorization',
    expected: 'HTTP 401 or 403 from gotrue (caller is not admin), error_code other than bad_jwt',
    match: (o) =>
      firstMismatch(
        [isRejection(o.status), `expected HTTP 401 or 403, got ${o.status}`],
        [o.layer === 'gotrue', `expected layer gotrue, got ${o.layer}`],
        [o.error_code !== 'bad_jwt', 'error_code is bad_jwt, so GoTrue treated the apikey as an invalid JWT'],
      ),
  },
  {
    id: 'A4',
    method: 'GET',
    path: ADMIN_USERS_PATH,
    token: 'T_pg',
    apikey: true,
    request: 'GET /auth/v1/admin/users?per_page=1 with Authorization: Bearer T_pg and apikey: P',
    expected: `HTTP 403 from gotrue, error_code bad_jwt, message starts with "${BAD_JWT_MESSAGE}"`,
    match: badJwt,
  },
  {
    id: 'F1',
    method: 'POST',
    path: '/functions/v1/probe-verify',
    token: 'T',
    apikey: false,
    request: 'POST /functions/v1/probe-verify with Authorization: Bearer T',
    expected: 'HTTP 401 from functions-ingress, code UNAUTHORIZED_ASYMMETRIC_JWT, message "Invalid JWT"',
    match: invalidAsymmetricJwt,
  },
  {
    id: 'F2',
    method: 'POST',
    path: '/functions/v1/probe-verify',
    token: 'T',
    apikey: true,
    request: 'POST /functions/v1/probe-verify with Authorization: Bearer T and apikey: P',
    expected: 'HTTP 401 from functions-ingress, code UNAUTHORIZED_ASYMMETRIC_JWT, message "Invalid JWT"',
    match: invalidAsymmetricJwt,
  },
  {
    id: 'F3',
    method: 'POST',
    path: '/functions/v1/probe-noverify',
    token: 'T',
    apikey: false,
    request: 'POST /functions/v1/probe-noverify with Authorization: Bearer T',
    expected: `HTTP 200 from the function, authorization_claims.iss starts with ${VERCEL_ISS_PREFIX}, sb_api_key_present false`,
    match: (o) =>
      firstMismatch(
        [o.status === 200, `expected HTTP 200, got ${o.status}`],
        [o.layer === 'function', `expected layer function, got ${o.layer}`],
        [
          o.function?.authorization_claims?.iss?.startsWith(VERCEL_ISS_PREFIX),
          `authorization_claims.iss does not start with ${VERCEL_ISS_PREFIX}: ${o.function?.authorization_claims?.iss ?? 'none'}`,
        ],
        [o.function?.sb_api_key_present === false, 'sb_api_key_present is not false'],
      ),
  },
  {
    id: 'F4',
    method: 'POST',
    path: '/functions/v1/probe-verify',
    token: null,
    apikey: true,
    request: 'POST /functions/v1/probe-verify with apikey: P and no Authorization',
    expected: 'HTTP 200 from the function (flag on) or HTTP 401 from functions-ingress with code UNAUTHORIZED_NO_AUTH_HEADER (flag off)',
    outcome: (o) => {
      if (o.status === 200 && o.layer === 'function') {
        return { status: 'pass', detail: `${FORWARDED_BRANCH}; sb_api_key_present ${o.function.sb_api_key_present}.` };
      }
      if (o.status === 401 && o.layer === 'functions-ingress' && o.code === 'UNAUTHORIZED_NO_AUTH_HEADER') {
        return { status: 'pass', detail: `${REJECTED_BRANCH}.` };
      }
      return { status: 'fail', detail: `Neither documented outcome: HTTP ${o.status} from ${o.layer}, code ${o.code ?? 'none'}.` };
    },
  },
  {
    id: 'S1',
    method: 'GET',
    path: '/storage/v1/bucket',
    token: 'T',
    apikey: true,
    request: 'GET /storage/v1/bucket with Authorization: Bearer T and apikey: P',
    expected: 'unknown; the outcome is recorded',
    outcome: (o) => ({ status: 'warn', detail: `No prediction. Recorded: HTTP ${o.status} from ${o.layer}.` }),
  },
];

// Compares one observed response with the prediction of its case. Returns { status, expected, actual, detail }.
function evaluateCase(def, observed) {
  const base = { expected: def.expected, actual: observed };
  if (observed.status === null) return { status: 'fail', ...base, detail: `Request failed: ${observed.message ?? 'no response'}` };
  if (def.outcome) return { ...def.outcome(observed), ...base };
  const reason = def.match(observed);
  return reason ? { status: 'fail', ...base, detail: reason } : { status: 'pass', ...base, detail: null };
}

async function probeCase(def, { baseUrl, apikey, tokens, fetchImpl }) {
  const secrets = [tokens.T, tokens.T_pg, apikey];
  const headers = {
    ...(def.token && { Authorization: `Bearer ${tokens[def.token]}` }),
    ...(def.apikey && { apikey }),
    ...(def.method === 'POST' && { 'content-type': 'application/json' }),
  };
  try {
    const res = await fetchImpl(`${baseUrl}${def.path}`, {
      method: def.method,
      headers,
      ...(def.method === 'POST' && { body: '{}' }),
      redirect: 'manual',
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    const sbError = res.headers.get(SB_ERROR_HEADER);
    return summarizeResponse({
      path: def.path,
      status: res.status,
      headers: sbError ? { [SB_ERROR_HEADER]: sbError } : {},
      text: await res.text(),
      secrets,
    });
  } catch (err) {
    return { status: null, layer: 'unknown', message: cut(redact(err.message, secrets)) };
  }
}

// tokens: { T, T_pg } (a missing token was not minted). tokenErrors: { T, T_pg } with { error, status } for each
// token that was not minted. Returns the data that the auth_admin_and_functions checks read.
async function runAuthAdminFunctions({ baseUrl, apikey, tokens, tokenErrors = {}, fetchImpl = (...args) => fetch(...args) }) {
  const tokenSummary = Object.fromEntries(
    ['T', 'T_pg'].map((name) => [
      name,
      tokens[name]
        ? describeToken(tokens[name])
        : { error: tokenErrors[name]?.error ?? 'not minted', status: tokenErrors[name]?.status ?? null },
    ]),
  );
  const missing = (def) => {
    if (def.token && !tokens[def.token]) return `${def.token} was not minted: ${tokenSummary[def.token].error}`;
    if (def.apikey && !apikey) return 'No publishable key (SUPABASE_PUBLISHABLE_KEY) is set.';
    return null;
  };
  const entries = await Promise.all(
    CASES.map(async (def) => {
      const reason = missing(def);
      return [def.id, reason ? { skipped: reason } : await probeCase(def, { baseUrl, apikey, tokens, fetchImpl })];
    }),
  );
  return { tokens: tokenSummary, cases: Object.fromEntries(entries) };
}

module.exports = {
  GROUP,
  CASES,
  classifyLayer,
  summarizeResponse,
  evaluateCase,
  describeToken,
  runAuthAdminFunctions,
};
