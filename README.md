# workermcp

基于 Cloudflare Workers 的简易 MCP（Model Context Protocol）服务端，内置无状态 OAuth 2.0 / 2.1（支持 PKCE、`refresh_token`、动态客户端注册及 `.well-known` 自动发现），可直接适配 **Grok 自定义连接器**。

## 特性

- **零外部存储依赖**：使用 Web Crypto API (`HMAC-SHA256`) 签发和验证授权码与 JWT 访问令牌，无需配置 KV 或 D1 即可部署。
- **Grok 连接器适配**：
  - 支持在 Grok 连接器界面手动填写 **客户端 ID (Client ID)**、**授权端点 (Authorization Endpoint)**、**令牌端点 (Token Endpoint)**。
  - 同时提供 `/.well-known/oauth-protected-resource`、`/.well-known/oauth-authorization-server` 与 `/oauth/register`（RFC 7591），兼容自动发现流程。
  - 支持 `PKCE (S256)`、`refresh_token` 刷新、以及 `401 WWW-Authenticate` 标准握手。
- **Streamable HTTP MCP**：通过 `/mcp` 提供标准 JSON-RPC 2.0 MCP 接口，内置 `echo`、`get_current_time`、`calculate` 三个示例工具。

## 快速开始

### 1. 安装依赖

```bash
npm install
```

### 2. 本地开发测试

```bash
copy .dev.vars.example .dev.vars
npm run dev
```

### 3. 部署到 Cloudflare Workers

```bash
# 设置用于签名令牌的密钥（生产环境强烈建议设置）
npx wrangler secret put OAUTH_SECRET

# （可选）设置授权页面登录密码，防止陌生人点击授权
npx wrangler secret put AUTH_PASSWORD

# （可选）如果需要在令牌端点校验客户端密钥，可设置此项
npx wrangler secret put OAUTH_CLIENT_SECRET

# 部署
npm run deploy
```

## Grok 连接器配置参数

部署完成后，假设你的 Worker 域名为 `https://workermcp.<your-subdomain>.workers.dev`，在 Grok 自定义连接器（`grok.com/connectors` -> New Connector -> Custom）中填写：

| 配置项 | 填写值 |
| --- | --- |
| **MCP Server URL** | `https://workermcp.<your-subdomain>.workers.dev/mcp` |
| **Client ID (客户端 ID)** | `grok-mcp-client`（可在 `wrangler.toml` 的 `OAUTH_CLIENT_ID` 修改） |
| **Client Secret (客户端密钥)** | 留空（若设置了 `OAUTH_CLIENT_SECRET` 则填写对应值） |
| **Authorization Endpoint (授权端点)** | `https://workermcp.<your-subdomain>.workers.dev/oauth/authorize` |
| **Token Endpoint (令牌端点)** | `https://workermcp.<your-subdomain>.workers.dev/oauth/token` |

> 部署后直接访问 Worker 根路径 `https://workermcp.<your-subdomain>.workers.dev/` 也可以查看上述配置摘要。

## 自定义工具

编辑 `src/mcp.ts` 中的 `TOOLS` 数组即可添加自己的 MCP 工具。
