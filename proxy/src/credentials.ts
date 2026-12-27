/**
 * Keep upstream service credentials in the proxy process.
 *
 * Agent requests never supply the Authorization header used for the
 * upstream hop. Configured upstream credentials stay in this process
 * environment and are not copied into MCP results.
 */

const STRIPPED_REQUEST_HEADERS = [
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
  'api-key',
  'x-auth-token',
];

export function upstreamAuthHeaders(): Record<string, string> {
  const headers: Record<string, string> = {};
  const bearer = process.env.CERBERUS_UPSTREAM_AUTHORIZATION;
  if (bearer && bearer.length > 0) {
    headers.authorization = bearer;
  }
  const apiKey = process.env.CERBERUS_UPSTREAM_API_KEY;
  if (apiKey && apiKey.length > 0) {
    headers['x-api-key'] = apiKey;
  }
  return headers;
}

export function stripAgentCredentialHeaders(
  headers: Record<string, string | string[] | undefined>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (STRIPPED_REQUEST_HEADERS.includes(key.toLowerCase())) continue;
    if (typeof value === 'string') out[key] = value;
  }
  return out;
}

export function redactSecrets(text: string): string {
  return text
    .replace(/(authorization\s*[:=]\s*)(\S+)/gi, '$1[redacted]')
    .replace(/(api[_-]?key\s*[:=]\s*)(\S+)/gi, '$1[redacted]')
    .replace(/\b(sk|rk|ghp|xox)[-_A-Za-z0-9]{8,}\b/g, '[redacted]');
}

export function childEnvWithoutProxySecrets(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const next = { ...env };
  // Proxy-held upstream HTTP credentials stay in this process. A stdio
  // server receives only credentials the operator intended for that child.
  delete next.CERBERUS_APPROVAL_KEY;
  delete next.CERBERUS_SNAPSHOT_SECRET;
  delete next.CERBERUS_LIMIT_STORE;
  delete next.CERBERUS_CATALOG_STORE;
  delete next.CERBERUS_UPSTREAM_AUTHORIZATION;
  delete next.CERBERUS_UPSTREAM_API_KEY;
  delete next.CERBERUS_APPROVE_CATALOG;
  delete next.CERBERUS_OWNER_PRIVATE_KEY;
  delete next.CERBERUS_OWNER_KEY_PATH;
  delete next.CERBERUS_LIMIT_HMAC_KEY;
  return next;
}
