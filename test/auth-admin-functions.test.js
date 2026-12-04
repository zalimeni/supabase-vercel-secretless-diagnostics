const test = require('node:test');
const assert = require('node:assert/strict');
const {
  GROUP, CASES, classifyLayer, summarizeResponse, evaluateCase, runAuthAdminFunctions,
} = require('../auth-admin-functions');
const { runChecks } = require('../checks');
const { oidcData } = require('./helpers');

const b64 = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const jwt = (payload, signature = 'c2ln') => `${b64({ alg: 'RS256', kid: 'k1' })}.${b64(payload)}.${signature}`;
const ISS = 'https://integrations.vercel.com/oac_abc123';
const T = jwt({ iss: ISS, sub: 'store_1', role: 'service_role', environment: 'production', aud: 'not-shown' }, 'sigT');
const T_PG = jwt({ iss: ISS, sub: 'store_1', role: 'postgres', environment: 'production' }, 'sigPG');
const P = 'sb_publishable_testkey';
const BASE = 'https://abcdefghijklmnopqrst.supabase.co';
const case_ = (id) => CASES.find((c) => c.id === id);

const BAD_JWT = { code: 403, error_code: 'bad_jwt', msg: 'invalid JWT: unable to parse or verify signature, token is malformed' };
const GATEWAY_NO_KEY = { message: 'No API key found in request', hint: 'No `apikey` request header or url param was found.' };
const NOT_ADMIN = { code: 403, error_code: 'not_admin', msg: 'User not allowed' };
const INGRESS_ASYMMETRIC = { code: 'UNAUTHORIZED_ASYMMETRIC_JWT', message: 'Invalid JWT' };
const INGRESS_NO_AUTH = { code: 'UNAUTHORIZED_NO_AUTH_HEADER', message: 'Missing authorization header' };
const functionBody = (extra = {}) => ({
  function: 'probe-noverify',
  authorization_present: true,
  authorization_claims: { iss: ISS, sub: 'store_1', role: 'service_role', environment: 'production' },
  apikey_present: false,
  sb_api_key_present: false,
  header_names: ['authorization', 'host'],
  ...extra,
});

// Reduces a canned response the same way the probes do.
const observe = (id, status, body, headers = {}) =>
  summarizeResponse({ path: case_(id).path, status, headers, text: typeof body === 'string' ? body : JSON.stringify(body) });
const evaluate = (id, status, body, headers) => evaluateCase(case_(id), observe(id, status, body, headers));

test('classifyLayer: function', () => {
  assert.equal(classifyLayer({ path: '/functions/v1/probe-verify', headers: {}, body: functionBody() }), 'function');
});

test('classifyLayer: functions-ingress by sb-error-code header or by an UPPER_SNAKE code under /functions/v1', () => {
  assert.equal(classifyLayer({ path: '/functions/v1/x', headers: { 'sb-error-code': 'X' }, body: null }), 'functions-ingress');
  assert.equal(classifyLayer({ path: '/functions/v1/x', headers: {}, body: INGRESS_ASYMMETRIC }), 'functions-ingress');
  assert.equal(classifyLayer({ path: '/auth/v1/x', headers: {}, body: INGRESS_ASYMMETRIC }), 'unknown');
  assert.equal(classifyLayer({ path: '/functions/v1/x', headers: {}, body: { code: 'not_upper', message: 'm' } }), 'unknown');
});

test('classifyLayer: gateway', () => {
  assert.equal(classifyLayer({ path: '/auth/v1/admin/users', headers: {}, body: GATEWAY_NO_KEY }), 'gateway');
  // Observed on staging: the gateway sets sb-error-code outside /functions/v1 too.
  const noKey = { message: 'No API key found in request' };
  const header = { 'sb-error-code': 'UNAUTHORIZED_MISSING_API_KEY' };
  assert.equal(classifyLayer({ path: '/auth/v1/admin/users', headers: header, body: noKey }), 'gateway');
});

test('classifyLayer: gotrue by error_code, or by msg with a numeric code, under /auth/v1', () => {
  assert.equal(classifyLayer({ path: '/auth/v1/admin/users', headers: {}, body: BAD_JWT }), 'gotrue');
  assert.equal(classifyLayer({ path: '/auth/v1/admin/users', headers: {}, body: { code: 403, msg: 'User not allowed' } }), 'gotrue');
  assert.equal(classifyLayer({ path: '/rest/v1/x', headers: {}, body: BAD_JWT }), 'unknown');
});

test('classifyLayer: storage by statusCode or error under /storage/v1', () => {
  assert.equal(classifyLayer({ path: '/storage/v1/bucket', headers: {}, body: { statusCode: '403', error: 'Unauthorized', message: 'm' } }), 'storage');
  assert.equal(classifyLayer({ path: '/storage/v1/bucket', headers: {}, body: { error: 'x' } }), 'storage');
  assert.equal(classifyLayer({ path: '/auth/v1/x', headers: {}, body: { error: 'x' } }), 'unknown');
  // Observed on staging: GET /storage/v1/bucket returned 200 with [].
  assert.equal(classifyLayer({ path: '/storage/v1/bucket', headers: {}, body: [] }), 'storage');
});

test('classifyLayer: unknown for a missing, empty or non-object body', () => {
  for (const body of [null, {}, 'text', 5]) {
    assert.equal(classifyLayer({ path: '/storage/v1/bucket', headers: {}, body }), 'unknown');
  }
});

test('summarizeResponse keeps the error code fields, a short message and the sb-error-code header', () => {
  const o = summarizeResponse({
    path: '/storage/v1/bucket',
    status: 400,
    headers: { 'sb-error-code': 'SOME_CODE' },
    text: JSON.stringify({ statusCode: '400', error: 'InvalidJWT', message: 'm'.repeat(500), extra: 'dropped' }),
  });
  assert.equal(o.status, 400);
  assert.equal(o.statusCode, '400');
  assert.equal(o.error, 'InvalidJWT');
  assert.equal(o.message.length, 200);
  assert.equal(o.sb_error_code, 'SOME_CODE');
  assert.ok(!('extra' in o));
});

test('summarizeResponse keeps only the function fields and the claims iss, sub, role, environment', () => {
  const body = functionBody({ authorization_claims: { iss: ISS, sub: 's', role: 'r', environment: 'e', aud: 'dropped', exp: 1 }, secret: 'dropped' });
  const o = observe('F3', 200, body);
  assert.deepEqual(o.function.authorization_claims, { iss: ISS, sub: 's', role: 'r', environment: 'e' });
  assert.deepEqual(Object.keys(o.function).sort(), [
    'apikey_present', 'authorization_claims', 'authorization_present', 'function', 'header_names', 'sb_api_key_present',
  ]);
});

test('A1 and A4 pass on 403 gotrue bad_jwt and fail on other answers', () => {
  for (const id of ['A1', 'A4']) {
    assert.equal(evaluate(id, 403, BAD_JWT).status, 'pass');
    const wrongStatus = evaluate(id, 401, BAD_JWT);
    assert.equal(wrongStatus.status, 'fail');
    assert.match(wrongStatus.detail, /HTTP 403/);
    const wrongCode = evaluate(id, 403, NOT_ADMIN);
    assert.equal(wrongCode.status, 'fail');
    assert.match(wrongCode.detail, /bad_jwt/);
    const wrongMessage = evaluate(id, 403, { ...BAD_JWT, msg: 'other' });
    assert.match(wrongMessage.detail, /message does not start/);
    assert.match(evaluate(id, 200, { users: [] }).detail, /HTTP 403/);
  }
});

test('A2 passes when the gateway rejects the missing API key and fails otherwise', () => {
  assert.equal(evaluate('A2', 401, GATEWAY_NO_KEY).status, 'pass');
  assert.match(evaluate('A2', 403, BAD_JWT).detail, /layer gateway/);
  assert.match(evaluate('A2', 401, { message: 'Vercel OIDC token environment not allowed', hint: 'h' }).detail, /API key/);
  assert.match(evaluate('A2', 200, {}).detail, /HTTP 401 or 403/);
});

test('A3 passes on a GoTrue rejection other than bad_jwt and fails on bad_jwt', () => {
  assert.equal(evaluate('A3', 403, NOT_ADMIN).status, 'pass');
  assert.equal(evaluate('A3', 401, { code: 401, error_code: 'no_authorization', msg: 'm' }).status, 'pass');
  const bad = evaluate('A3', 403, BAD_JWT);
  assert.equal(bad.status, 'fail');
  assert.match(bad.detail, /bad_jwt/);
  assert.match(evaluate('A3', 401, GATEWAY_NO_KEY).detail, /layer gotrue/);
});

test('F1 and F2 pass on 401 UNAUTHORIZED_ASYMMETRIC_JWT from the ingress and fail otherwise', () => {
  for (const id of ['F1', 'F2']) {
    assert.equal(evaluate(id, 401, INGRESS_ASYMMETRIC).status, 'pass');
    assert.match(evaluate(id, 401, INGRESS_NO_AUTH).detail, /UNAUTHORIZED_ASYMMETRIC_JWT/);
    assert.match(evaluate(id, 401, { ...INGRESS_ASYMMETRIC, message: 'Other' }).detail, /Invalid JWT/);
    assert.match(evaluate(id, 200, functionBody()).detail, /HTTP 401/);
  }
});

test('F3 passes when the function sees the Vercel iss and no sb-api-key, and fails otherwise', () => {
  assert.equal(evaluate('F3', 200, functionBody()).status, 'pass');
  const flagged = evaluate('F3', 200, functionBody({ sb_api_key_present: true }));
  assert.equal(flagged.status, 'fail');
  assert.match(flagged.detail, /sb_api_key_present/);
  const otherIss = evaluate('F3', 200, functionBody({ authorization_claims: { iss: 'https://other.example/' } }));
  assert.match(otherIss.detail, /iss does not start/);
  assert.match(evaluate('F3', 401, INGRESS_ASYMMETRIC).detail, /HTTP 200/);
});

test('F4 passes in both documented branches and records which one', () => {
  const on = evaluate('F4', 200, functionBody({ authorization_present: false, authorization_claims: null, apikey_present: true, sb_api_key_present: true }));
  assert.equal(on.status, 'pass');
  assert.match(on.detail, /flag on/);
  assert.match(on.detail, /sb_api_key_present true/);
  const off = evaluate('F4', 401, INGRESS_NO_AUTH);
  assert.equal(off.status, 'pass');
  assert.match(off.detail, /flag off/);
  const other = evaluate('F4', 401, INGRESS_ASYMMETRIC);
  assert.equal(other.status, 'fail');
  assert.match(other.detail, /Neither documented outcome/);
});

test('S1 records the outcome as a warning', () => {
  const r = evaluate('S1', 400, { statusCode: '400', error: 'InvalidJWT', message: 'Invalid Compact JWS' });
  assert.equal(r.status, 'warn');
  assert.match(r.detail, /HTTP 400 from storage/);
  assert.equal(r.actual.error, 'InvalidJWT');
});

test('a failed request fails the row with the reason', () => {
  const r = evaluateCase(case_('A1'), { status: null, layer: 'unknown', message: 'fetch failed' });
  assert.equal(r.status, 'fail');
  assert.match(r.detail, /fetch failed/);
});

// answer(url, init) -> { status, body, headers }
function fakeFetch(answer) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    const { status = 200, body = {}, headers = {} } = answer(new URL(url), init);
    return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers });
  };
  return { fetchImpl, calls };
}

const PREDICTED = (url, init) => {
  const { pathname } = url;
  const auth = init.headers.Authorization;
  const apikey = init.headers.apikey;
  if (pathname === '/auth/v1/admin/users') {
    if (!apikey) return { status: 401, body: GATEWAY_NO_KEY };
    return auth ? { status: 403, body: BAD_JWT } : { status: 403, body: NOT_ADMIN };
  }
  if (pathname === '/functions/v1/probe-verify') {
    if (auth) return { status: 401, body: INGRESS_ASYMMETRIC };
    return { status: 401, body: INGRESS_NO_AUTH, headers: { 'sb-error-code': 'UNAUTHORIZED_NO_AUTH_HEADER' } };
  }
  if (pathname === '/functions/v1/probe-noverify') return { body: functionBody() };
  return { status: 400, body: { statusCode: '400', error: 'InvalidJWT', message: 'Invalid Compact JWS' } };
};

const run = (answer, overrides = {}) => {
  const { fetchImpl, calls } = fakeFetch(answer);
  const promise = runAuthAdminFunctions({ baseUrl: BASE, apikey: P, tokens: { T, T_pg: T_PG }, fetchImpl, ...overrides });
  return promise.then((data) => ({ data, calls }));
};

const checkResults = async (data) => {
  const { results, summary } = await runChecks({ ...oidcData(), auth_admin_functions: data }, {}, { env: {}, now: () => 0, include: [GROUP] });
  return { results, summary, byId: Object.fromEntries(results.map((r) => [r.id, r])) };
};

test('the probes send the matrix requests', async () => {
  const { calls } = await run(PREDICTED);
  const call = (path) => calls.filter((c) => c.url === `${BASE}${path}`);
  const [a1, a2, a3, a4] = ['A1', 'A2', 'A3', 'A4'].map((id) => calls[CASES.findIndex((c) => c.id === id)]);
  assert.equal(calls.length, CASES.length);
  assert.deepEqual(a1.init.headers, { Authorization: `Bearer ${T}`, apikey: P });
  assert.deepEqual(a2.init.headers, { Authorization: `Bearer ${T}` });
  assert.deepEqual(a3.init.headers, { apikey: P });
  assert.deepEqual(a4.init.headers, { Authorization: `Bearer ${T_PG}`, apikey: P });
  assert.equal(a1.url, `${BASE}/auth/v1/admin/users?per_page=1`);
  assert.equal(call('/functions/v1/probe-verify').length, 3);
  const f1 = calls[CASES.findIndex((c) => c.id === 'F1')];
  assert.equal(f1.init.method, 'POST');
  assert.equal(f1.init.body, '{}');
  assert.equal(f1.init.headers['content-type'], 'application/json');
  assert.equal(calls[CASES.findIndex((c) => c.id === 'S1')].url, `${BASE}/storage/v1/bucket`);
});

test('the checks pass on predicted answers; the token row shows only a prefix and the claims', async () => {
  const { data } = await run(PREDICTED);
  const { results, byId } = await checkResults(data);
  assert.equal(results.length, CASES.length + 1);
  assert.equal(results[0].id, 'auth_admin_functions_tokens');
  assert.equal(byId.auth_admin_functions_tokens.status, 'pass');
  assert.deepEqual(byId.auth_admin_functions_tokens.actual.T, {
    prefix: T.slice(0, 12), iss: ISS, sub: 'store_1', role: 'service_role', environment: 'production',
  });
  assert.equal(byId.auth_admin_functions_tokens.actual.T_pg.role, 'postgres');
  for (const def of CASES) {
    const expectedStatus = def.id === 'S1' ? 'warn' : 'pass';
    assert.equal(byId[def.id].status, expectedStatus, `${def.id}: ${byId[def.id].detail}`);
  }
  assert.ok(results.every((r) => r.group === GROUP));
});

test('a mismatching answer fails only its row', async () => {
  const { data } = await run((url, init) => (url.pathname === '/auth/v1/admin/users' && init.headers.Authorization === `Bearer ${T_PG}`
    ? { status: 200, body: { users: [] } }
    : PREDICTED(url, init)));
  const { byId } = await checkResults(data);
  assert.equal(byId.A4.status, 'fail');
  assert.match(byId.A4.detail, /HTTP 403/);
  assert.equal(byId.A1.status, 'pass');
});

test('a request error fails its row without a crash', async () => {
  const fetchImpl = async (url) => {
    if (url.includes('/storage/')) throw new Error(`connect failed with ${T}`);
    return new Response(JSON.stringify(BAD_JWT), { status: 403 });
  };
  const data = await runAuthAdminFunctions({ baseUrl: BASE, apikey: P, tokens: { T, T_pg: T_PG }, fetchImpl });
  const { byId } = await checkResults(data);
  assert.equal(byId.S1.status, 'fail');
  assert.match(byId.S1.detail, /Request failed: connect failed with <redacted>/);
});

test('when T was not minted, the rows that need it are skipped with the mint error', async () => {
  const { data, calls } = await run(PREDICTED, {
    tokens: { T: undefined, T_pg: T_PG },
    tokenErrors: { T: { error: 'mint failed: 403', status: 403 } },
  });
  const { byId } = await checkResults(data);
  assert.equal(byId.auth_admin_functions_tokens.status, 'fail');
  assert.match(byId.auth_admin_functions_tokens.detail, /T was not minted: mint failed: 403 \(HTTP 403\)/);
  for (const id of ['A1', 'A2', 'F1', 'F2', 'F3', 'S1']) {
    assert.equal(byId[id].status, 'skip', id);
    assert.match(byId[id].detail, /T was not minted: mint failed: 403/);
  }
  assert.equal(byId.A4.status, 'pass');
  assert.equal(byId.A3.status, 'pass');
  assert.equal(byId.F4.status, 'pass');
  assert.equal(calls.length, 3);
});

test('without a publishable key, the rows that send apikey are skipped', async () => {
  const { data } = await run(PREDICTED, { apikey: undefined });
  const { byId } = await checkResults(data);
  assert.equal(byId.A1.status, 'skip');
  assert.match(byId.A1.detail, /SUPABASE_PUBLISHABLE_KEY/);
  assert.equal(byId.A2.status, 'pass');
});

test('the group is skipped when the probes did not run', async () => {
  for (const data of [undefined, { skipped: 'Not on the Vercel OIDC path.' }]) {
    const { results, summary } = await runChecks(oidcData(data === undefined ? {} : { auth_admin_functions: data }), {}, { env: {}, now: () => 0, include: [GROUP] });
    assert.equal(results.length, CASES.length + 1);
    assert.ok(results.every((r) => r.status === 'skip'));
    assert.equal(summary.skipped, results.length);
  }
});

test('runChecks exclude drops the group from the main checks', async () => {
  const data = { ...oidcData(), auth_admin_functions: await run(PREDICTED).then((r) => r.data) };
  const rest = await runChecks(data, {}, { env: {}, now: () => 0, exclude: ['cross_tenant', GROUP] });
  assert.ok(rest.results.every((r) => r.group !== GROUP));
});

test('no full token or publishable key appears in the results when the server echoes them', async () => {
  const echo = (url, init) => {
    const auth = init.headers.Authorization;
    const echoed = [auth, init.headers.apikey, T, T_PG].filter(Boolean).join(' | ');
    const body = (extra) => ({ ...extra, authorization: auth, debug: echoed });
    if (url.pathname.startsWith('/functions/v1/probe-')) {
      return { status: 200, body: functionBody({ authorization_claims: { iss: ISS, sub: T, role: P, environment: echoed }, debug: echoed }) };
    }
    if (url.pathname.startsWith('/auth/')) return { status: 403, body: body({ code: 403, error_code: 'bad_jwt', msg: `invalid JWT: unable to parse or verify signature, got ${echoed}` }) };
    return { status: 400, body: body({ statusCode: '400', error: T, message: echoed }), headers: { 'sb-error-code': T_PG } };
  };
  const { data } = await run(echo);
  const { results } = await checkResults(data);
  const text = JSON.stringify({ data, results });
  for (const secret of [T, T_PG, P, `Bearer ${T}`, `Bearer ${T_PG}`]) {
    assert.ok(!text.includes(secret), `leaked ${secret.slice(0, 16)}...`);
  }
  assert.ok(text.includes('<redacted>'));
  assert.ok(!/authorization["']?\s*:\s*["']Bearer/i.test(text));
});

test('a non-JSON body is redacted before it is kept', () => {
  const o = summarizeResponse({ path: '/storage/v1/bucket', status: 502, text: `<html>bad gateway ${T}</html>`, secrets: [T] });
  assert.equal(o.layer, 'unknown');
  assert.equal(o.message, '<html>bad gateway <redacted></html>');
});
