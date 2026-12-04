// Shared handler of the probe-verify and probe-noverify Edge Functions. It reports which auth headers
// reach the function. It never returns a header value or a token.

const CLAIMS = ['iss', 'sub', 'role', 'environment'];
// The Edge Functions ingress reads the gateway-minted API-key JWT from this header.
const SB_API_KEY_HEADER = 'sb-api-key';

// Decodes the payload of a JWT without verifying it. Returns null if the value is not a JWT.
function decodeClaims(token: string): Record<string, unknown> | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
    const payload = JSON.parse(new TextDecoder().decode(bytes));
    return payload !== null && typeof payload === 'object' && !Array.isArray(payload) ? payload : null;
  } catch {
    return null;
  }
}

export function handleProbe(name: string, req: Request): Response {
  const authorization = req.headers.get('authorization');
  const bearer = /^Bearer\s+(.+)$/i.exec(authorization ?? '')?.[1];
  const payload = bearer ? decodeClaims(bearer.trim()) : null;
  const claims = payload ? Object.fromEntries(CLAIMS.filter((c) => c in payload).map((c) => [c, payload[c]])) : null;
  const body = {
    function: name,
    authorization_present: authorization !== null,
    authorization_claims: claims,
    apikey_present: req.headers.has('apikey'),
    sb_api_key_present: req.headers.has(SB_API_KEY_HEADER),
    header_names: [...req.headers.keys()].sort(),
  };
  return new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json' } });
}
