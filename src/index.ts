import { handleMcp } from "./mcp";
import {
  CORS_HEADERS,
  getConfiguredClientId,
  handleAuthServerMetadata,
  handleAuthorize,
  handleProtectedResourceMetadata,
  handleRegister,
  handleToken,
} from "./oauth";
import type { Env } from "./types";

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    // 1. OAuth 2.0 / 2.1 Discovery Metadata (RFC 9728 & RFC 8414)
    if (
      path === "/.well-known/oauth-protected-resource" ||
      path === "/.well-known/oauth-protected-resource/mcp"
    ) {
      return handleProtectedResourceMetadata(request);
    }

    if (path === "/.well-known/oauth-authorization-server") {
      return handleAuthServerMetadata(request);
    }

    // 2. OAuth Endpoints (适配 Grok 连接器手动填写 & 自动发现)
    if (path === "/oauth/register" && request.method === "POST") {
      return handleRegister(request, env);
    }

    if (path === "/oauth/authorize") {
      return handleAuthorize(request, env);
    }

    if (path === "/oauth/token") {
      return handleToken(request, env);
    }

    // 3. MCP Streamable HTTP Endpoint
    if (path === "/mcp") {
      return handleMcp(request, env);
    }

    // 4. Root info endpoint (方便查看连接器配置参数)
    if (path === "/") {
      const origin = url.origin;
      return new Response(
        JSON.stringify(
          {
            name: "workermcp",
            status: "ok",
            grok_connector_config: {
              mcp_server_url: `${origin}/mcp`,
              client_id: getConfiguredClientId(env),
              authorization_endpoint: `${origin}/oauth/authorize`,
              token_endpoint: `${origin}/oauth/token`,
              registration_endpoint: `${origin}/oauth/register`,
            },
          },
          null,
          2
        ),
        {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS },
        }
      );
    }

    return new Response("Not Found", { status: 404, headers: CORS_HEADERS });
  },
};
