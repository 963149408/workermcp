import { signJwt, timingSafeEqual, verifyJwt, verifyPkce } from "./crypto";
import type { Env } from "./types";

const DEFAULT_CLIENT_ID = "grok-mcp-client";
const DEFAULT_DEV_SECRET = "workermcp-insecure-dev-secret-change-in-prod";

export function getOAuthSecret(env: Env): string {
  return env.OAUTH_SECRET || DEFAULT_DEV_SECRET;
}

export function getConfiguredClientId(env: Env): string {
  return env.OAUTH_CLIENT_ID || DEFAULT_CLIENT_ID;
}

export function isAllowedClientId(clientId: string, env: Env): boolean {
  if (!clientId) return false;
  const configured = getConfiguredClientId(env);
  if (configured === "*") return true;
  if (clientId === configured) return true;
  // Support Dynamic Client Registration (RFC 7591) client IDs
  if (clientId.startsWith("dcr_")) return true;
  return false;
}

export const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, WWW-Authenticate",
};

function jsonResponse(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function oauthError(error: string, description: string, status = 400): Response {
  return jsonResponse(
    { error, error_description: description },
    status,
    { "Cache-Control": "no-store", Pragma: "no-cache" }
  );
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * RFC 9728: OAuth 2.0 Protected Resource Metadata
 */
export function handleProtectedResourceMetadata(request: Request): Response {
  const origin = new URL(request.url).origin;
  return jsonResponse({
    resource: `${origin}/mcp`,
    authorization_servers: [origin],
    scopes_supported: ["mcp:tools"],
    bearer_methods_supported: ["header"],
  });
}

/**
 * RFC 8414: OAuth 2.0 Authorization Server Metadata
 */
export function handleAuthServerMetadata(request: Request): Response {
  const origin = new URL(request.url).origin;
  return jsonResponse({
    issuer: origin,
    authorization_endpoint: `${origin}/oauth/authorize`,
    token_endpoint: `${origin}/oauth/token`,
    registration_endpoint: `${origin}/oauth/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
    code_challenge_methods_supported: ["S256", "plain"],
    scopes_supported: ["mcp:tools"],
  });
}

/**
 * RFC 7591: Dynamic Client Registration (stateless)
 */
export async function handleRegister(request: Request, env: Env): Promise<Response> {
  let body: Record<string, unknown> = {};
  try {
    body = (await request.json()) as Record<string, unknown>;
  } catch {
    return oauthError("invalid_client_metadata", "Invalid JSON body");
  }

  const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
  if (redirectUris.length === 0) {
    return oauthError("invalid_redirect_uri", "redirect_uris is required");
  }

  const clientId = `dcr_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const now = Math.floor(Date.now() / 1000);

  return jsonResponse(
    {
      client_id: clientId,
      client_id_issued_at: now,
      client_name: typeof body.client_name === "string" ? body.client_name : "MCP Client",
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      configured_static_client_id: getConfiguredClientId(env),
    },
    201
  );
}

interface AuthorizeParams {
  client_id: string;
  redirect_uri: string;
  response_type: string;
  state: string;
  scope: string;
  code_challenge: string;
  code_challenge_method: string;
}

function renderAuthorizePage(params: AuthorizeParams, requiresPassword: boolean, errorMsg?: string): Response {
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>授权访问 WorkerMCP</title>
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a;
      color: #e2e8f0;
      display: flex;
      align-items: center;
      justify-content: center;
      min-height: 100vh;
      margin: 0;
      padding: 16px;
    }
    .card {
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 12px;
      max-width: 420px;
      width: 100%;
      padding: 28px;
      box-shadow: 0 20px 40px rgba(0,0,0,0.4);
    }
    h1 { font-size: 20px; margin: 0 0 8px; color: #f8fafc; }
    p { font-size: 14px; color: #94a3b8; margin: 0 0 20px; line-height: 1.5; }
    .meta {
      background: #0f172a;
      border: 1px solid #334155;
      border-radius: 8px;
      padding: 12px;
      font-size: 13px;
      margin-bottom: 20px;
      word-break: break-all;
    }
    .meta div { margin-bottom: 6px; }
    .meta div:last-child { margin-bottom: 0; }
    .label { color: #64748b; }
    .error {
      background: rgba(239, 68, 68, 0.15);
      border: 1px solid #ef4444;
      color: #fca5a5;
      padding: 10px 12px;
      border-radius: 8px;
      font-size: 13px;
      margin-bottom: 16px;
    }
    input[type="password"] {
      width: 100%;
      box-sizing: border-box;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid #475569;
      background: #0f172a;
      color: #f8fafc;
      font-size: 14px;
      margin-bottom: 16px;
    }
    .actions { display: flex; gap: 10px; }
    button {
      flex: 1;
      padding: 10px 16px;
      border-radius: 8px;
      border: none;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
    }
    .approve { background: #3b82f6; color: white; }
    .approve:hover { background: #2563eb; }
    .deny { background: #334155; color: #cbd5e1; }
    .deny:hover { background: #475569; }
  </style>
</head>
<body>
  <div class="card">
    <h1>授权 MCP 连接</h1>
    <p>应用请求通过 OAuth 访问你的 WorkerMCP 工具服务。</p>
    <div class="meta">
      <div><span class="label">客户端 ID:</span> ${escapeHtml(params.client_id)}</div>
      <div><span class="label">权限范围:</span> ${escapeHtml(params.scope || "mcp:tools")}</div>
      <div><span class="label">回调地址:</span> ${escapeHtml(params.redirect_uri)}</div>
    </div>
    ${errorMsg ? `<div class="error">${escapeHtml(errorMsg)}</div>` : ""}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="${escapeHtml(params.client_id)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(params.redirect_uri)}" />
      <input type="hidden" name="response_type" value="${escapeHtml(params.response_type)}" />
      <input type="hidden" name="state" value="${escapeHtml(params.state)}" />
      <input type="hidden" name="scope" value="${escapeHtml(params.scope)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(params.code_challenge)}" />
      <input type="hidden" name="code_challenge_method" value="${escapeHtml(params.code_challenge_method)}" />
      ${
        requiresPassword
          ? `<input type="password" name="password" placeholder="请输入授权密码 (AUTH_PASSWORD)" required autofocus />`
          : ""
      }
      <div class="actions">
        <button type="submit" name="action" value="deny" class="deny">拒绝</button>
        <button type="submit" name="action" value="approve" class="approve">同意授权</button>
      </div>
    </form>
  </div>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}

/**
 * OAuth 2.0 / 2.1 Authorization Endpoint: GET & POST /oauth/authorize
 */
export async function handleAuthorize(request: Request, env: Env): Promise<Response> {
  if (request.method === "GET") {
    const url = new URL(request.url);
    const params: AuthorizeParams = {
      client_id: url.searchParams.get("client_id") || "",
      redirect_uri: url.searchParams.get("redirect_uri") || "",
      response_type: url.searchParams.get("response_type") || "",
      state: url.searchParams.get("state") || "",
      scope: url.searchParams.get("scope") || "mcp:tools",
      code_challenge: url.searchParams.get("code_challenge") || "",
      code_challenge_method: url.searchParams.get("code_challenge_method") || "S256",
    };

    if (params.response_type !== "code") {
      return oauthError("unsupported_response_type", "response_type must be 'code'");
    }
    if (!isAllowedClientId(params.client_id, env)) {
      return oauthError("invalid_client", `Unknown client_id: ${params.client_id}`);
    }
    if (!params.redirect_uri) {
      return oauthError("invalid_request", "redirect_uri is required");
    }

    return renderAuthorizePage(params, Boolean(env.AUTH_PASSWORD));
  }

  if (request.method === "POST") {
    const form = await request.formData();
    const params: AuthorizeParams = {
      client_id: String(form.get("client_id") || ""),
      redirect_uri: String(form.get("redirect_uri") || ""),
      response_type: String(form.get("response_type") || ""),
      state: String(form.get("state") || ""),
      scope: String(form.get("scope") || "mcp:tools"),
      code_challenge: String(form.get("code_challenge") || ""),
      code_challenge_method: String(form.get("code_challenge_method") || "S256"),
    };
    const action = String(form.get("action") || "approve");

    if (!isAllowedClientId(params.client_id, env) || !params.redirect_uri) {
      return oauthError("invalid_request", "Invalid client_id or redirect_uri");
    }

    const redirectUrl = new URL(params.redirect_uri);

    if (action === "deny") {
      redirectUrl.searchParams.set("error", "access_denied");
      if (params.state) redirectUrl.searchParams.set("state", params.state);
      return Response.redirect(redirectUrl.toString(), 302);
    }

    if (env.AUTH_PASSWORD) {
      const password = String(form.get("password") || "");
      if (!timingSafeEqual(password, env.AUTH_PASSWORD)) {
        return renderAuthorizePage(params, true, "密码错误，请重试");
      }
    }

    const code = await signJwt(
      {
        type: "code",
        client_id: params.client_id,
        redirect_uri: params.redirect_uri,
        scope: params.scope,
        code_challenge: params.code_challenge,
        code_challenge_method: params.code_challenge_method,
      },
      getOAuthSecret(env),
      300 // 5 minutes
    );

    redirectUrl.searchParams.set("code", code);
    if (params.state) redirectUrl.searchParams.set("state", params.state);
    return Response.redirect(redirectUrl.toString(), 302);
  }

  return new Response("Method Not Allowed", { status: 405 });
}

interface TokenRequestParams {
  grant_type?: string;
  code?: string;
  redirect_uri?: string;
  client_id?: string;
  client_secret?: string;
  code_verifier?: string;
  refresh_token?: string;
}

async function parseTokenRequest(request: Request): Promise<TokenRequestParams> {
  const contentType = request.headers.get("Content-Type") || "";
  const params: TokenRequestParams = {};

  if (contentType.includes("application/json")) {
    const json = (await request.json()) as Record<string, unknown>;
    for (const [k, v] of Object.entries(json)) {
      if (typeof v === "string") (params as Record<string, string>)[k] = v;
    }
  } else {
    const text = await request.text();
    const search = new URLSearchParams(text);
    for (const [k, v] of search.entries()) {
      (params as Record<string, string>)[k] = v;
    }
  }

  // Support HTTP Basic client authentication (client_secret_basic)
  const auth = request.headers.get("Authorization");
  if (auth && auth.startsWith("Basic ")) {
    try {
      const decoded = atob(auth.slice(6).trim());
      const idx = decoded.indexOf(":");
      if (idx !== -1) {
        params.client_id = params.client_id || decodeURIComponent(decoded.slice(0, idx));
        params.client_secret = params.client_secret || decodeURIComponent(decoded.slice(idx + 1));
      }
    } catch {
      // Ignore malformed Basic header
    }
  }

  return params;
}

/**
 * OAuth 2.0 / 2.1 Token Endpoint: POST /oauth/token
 */
export async function handleToken(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405, headers: CORS_HEADERS });
  }

  let params: TokenRequestParams;
  try {
    params = await parseTokenRequest(request);
  } catch {
    return oauthError("invalid_request", "Malformed token request");
  }

  const secret = getOAuthSecret(env);

  // Validate client_secret if OAUTH_CLIENT_SECRET is configured (and not a public DCR client)
  if (env.OAUTH_CLIENT_SECRET && params.client_id && !params.client_id.startsWith("dcr_")) {
    if (!params.client_secret || !timingSafeEqual(params.client_secret, env.OAUTH_CLIENT_SECRET)) {
      return oauthError("invalid_client", "Invalid client_secret", 401);
    }
  }

  if (params.grant_type === "authorization_code") {
    if (!params.code) {
      return oauthError("invalid_request", "Missing code");
    }

    const payload = await verifyJwt<{
      type: string;
      client_id: string;
      redirect_uri: string;
      scope: string;
      code_challenge?: string;
      code_challenge_method?: string;
    }>(params.code, secret);

    if (!payload || payload.type !== "code") {
      return oauthError("invalid_grant", "Invalid or expired authorization code");
    }

    if (params.client_id && params.client_id !== payload.client_id) {
      return oauthError("invalid_grant", "client_id mismatch");
    }

    if (params.redirect_uri && params.redirect_uri !== payload.redirect_uri) {
      return oauthError("invalid_grant", "redirect_uri mismatch");
    }

    if (payload.code_challenge) {
      const ok = await verifyPkce(
        params.code_verifier || "",
        payload.code_challenge,
        payload.code_challenge_method || "S256"
      );
      if (!ok) {
        return oauthError("invalid_grant", "PKCE code_verifier verification failed");
      }
    }

    return issueTokens(payload.client_id, payload.scope || "mcp:tools", secret);
  }

  if (params.grant_type === "refresh_token") {
    if (!params.refresh_token) {
      return oauthError("invalid_request", "Missing refresh_token");
    }

    const payload = await verifyJwt<{
      type: string;
      client_id: string;
      scope: string;
    }>(params.refresh_token, secret);

    if (!payload || payload.type !== "refresh") {
      return oauthError("invalid_grant", "Invalid or expired refresh_token");
    }

    if (params.client_id && params.client_id !== payload.client_id) {
      return oauthError("invalid_grant", "client_id mismatch");
    }

    return issueTokens(payload.client_id, payload.scope || "mcp:tools", secret);
  }

  return oauthError("unsupported_grant_type", `Unsupported grant_type: ${params.grant_type || ""}`);
}

async function issueTokens(clientId: string, scope: string, secret: string): Promise<Response> {
  const accessToken = await signJwt(
    { type: "access", sub: "mcp-user", client_id: clientId, scope },
    secret,
    3600 // 1 hour
  );
  const refreshToken = await signJwt(
    { type: "refresh", sub: "mcp-user", client_id: clientId, scope },
    secret,
    30 * 24 * 3600 // 30 days
  );

  return jsonResponse(
    {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: 3600,
      refresh_token: refreshToken,
      scope,
    },
    200,
    { "Cache-Control": "no-store", Pragma: "no-cache" }
  );
}
