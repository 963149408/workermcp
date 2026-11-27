import { verifyJwt } from "./crypto";
import { CORS_HEADERS, getOAuthSecret } from "./oauth";
import type { Env, JsonRpcRequest, JsonRpcResponse } from "./types";

const SUPPORTED_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];

interface McpTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  execute: (args: Record<string, unknown>) => Promise<string> | string;
}

const TOOLS: McpTool[] = [
  {
    name: "echo",
    description: "回显输入的文本消息，用于测试 MCP 连通性。",
    inputSchema: {
      type: "object",
      properties: {
        message: { type: "string", description: "要回显的消息内容" },
      },
      required: ["message"],
    },
    execute: (args) => {
      const msg = typeof args.message === "string" ? args.message : "";
      return `Echo: ${msg}`;
    },
  },
  {
    name: "get_current_time",
    description: "获取当前服务器时间（UTC 与北京时间 ISO 格式）。",
    inputSchema: {
      type: "object",
      properties: {
        timezone: {
          type: "string",
          description: "可选 IANA 时区名称，例如 Asia/Shanghai 或 America/New_York",
        },
      },
    },
    execute: (args) => {
      const now = new Date();
      const tz = typeof args.timezone === "string" && args.timezone ? args.timezone : "Asia/Shanghai";
      try {
        const formatted = new Intl.DateTimeFormat("zh-CN", {
          timeZone: tz,
          dateStyle: "full",
          timeStyle: "long",
        }).format(now);
        return `当前时间 (${tz}): ${formatted}\nUTC: ${now.toISOString()}`;
      } catch {
        return `无效时区 "${tz}"，UTC 时间: ${now.toISOString()}`;
      }
    },
  },
  {
    name: "calculate",
    description: "执行基础四则运算（加、减、乘、除）。",
    inputSchema: {
      type: "object",
      properties: {
        op: {
          type: "string",
          enum: ["add", "sub", "mul", "div"],
          description: "运算类型: add | sub | mul | div",
        },
        a: { type: "number", description: "第一个操作数" },
        b: { type: "number", description: "第二个操作数" },
      },
      required: ["op", "a", "b"],
    },
    execute: (args) => {
      const a = Number(args.a);
      const b = Number(args.b);
      if (Number.isNaN(a) || Number.isNaN(b)) {
        throw new Error("参数 a 和 b 必须是有效数字");
      }
      switch (args.op) {
        case "add":
          return String(a + b);
        case "sub":
          return String(a - b);
        case "mul":
          return String(a * b);
        case "div":
          if (b === 0) throw new Error("除数不能为 0");
          return String(a / b);
        default:
          throw new Error(`不支持的运算类型: ${String(args.op)}`);
      }
    },
  },
];

function unauthorizedResponse(request: Request, reason = "invalid_token"): Response {
  const origin = new URL(request.url).origin;
  return new Response(
    JSON.stringify({
      error: "unauthorized",
      message: "Valid Bearer access token required",
    }),
    {
      status: 401,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource", error="${reason}"`,
        ...CORS_HEADERS,
      },
    }
  );
}

async function handleRpcMessage(msg: JsonRpcRequest): Promise<JsonRpcResponse | null> {
  // Notifications have no id
  if (msg.id === undefined) {
    return null;
  }

  const id = msg.id ?? null;

  switch (msg.method) {
    case "initialize": {
      const requestedVersion =
        typeof msg.params?.protocolVersion === "string" ? msg.params.protocolVersion : "";
      const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requestedVersion)
        ? requestedVersion
        : SUPPORTED_PROTOCOL_VERSIONS[0];

      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: {
            name: "workermcp",
            version: "1.0.0",
          },
        },
      };
    }

    case "ping": {
      return { jsonrpc: "2.0", id, result: {} };
    }

    case "tools/list": {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          tools: TOOLS.map(({ name, description, inputSchema }) => ({
            name,
            description,
            inputSchema,
          })),
        },
      };
    }

    case "tools/call": {
      const name = typeof msg.params?.name === "string" ? msg.params.name : "";
      const args =
        msg.params?.arguments && typeof msg.params.arguments === "object"
          ? (msg.params.arguments as Record<string, unknown>)
          : {};

      const tool = TOOLS.find((t) => t.name === name);
      if (!tool) {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: `Unknown tool: ${name}` },
        };
      }

      try {
        const text = await tool.execute(args);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text }],
          },
        };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: err instanceof Error ? err.message : String(err),
              },
            ],
            isError: true,
          },
        };
      }
    }

    default: {
      return {
        jsonrpc: "2.0",
        id,
        error: {
          code: -32601,
          message: `Method not found: ${msg.method}`,
        },
      };
    }
  }
}

export async function handleMcp(request: Request, env: Env): Promise<Response> {
  // 1. Verify Bearer token
  const authHeader = request.headers.get("Authorization") || "";
  if (!authHeader.startsWith("Bearer ")) {
    return unauthorizedResponse(request, "missing_token");
  }
  const token = authHeader.slice(7).trim();
  const payload = await verifyJwt<{ type: string; sub: string }>(token, getOAuthSecret(env));
  if (!payload || payload.type !== "access") {
    return unauthorizedResponse(request, "invalid_token");
  }

  // 2. Handle Streamable HTTP methods
  if (request.method === "GET") {
    return new Response("Method Not Allowed: Server-initiated SSE stream is not used", {
      status: 405,
      headers: CORS_HEADERS,
    });
  }

  if (request.method === "DELETE") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405, headers: CORS_HEADERS });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error: Invalid JSON" },
      }),
      {
        status: 400,
        headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS },
      }
    );
  }

  const sessionId = request.headers.get("Mcp-Session-Id") || crypto.randomUUID();
  const extraHeaders: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "Mcp-Session-Id": sessionId,
    ...CORS_HEADERS,
  };

  if (Array.isArray(body)) {
    const results = (await Promise.all(body.map((item) => handleRpcMessage(item as JsonRpcRequest)))).filter(
      (r): r is JsonRpcResponse => r !== null
    );
    if (results.length === 0) {
      return new Response(null, { status: 202, headers: extraHeaders });
    }
    return new Response(JSON.stringify(results), { status: 200, headers: extraHeaders });
  }

  const response = await handleRpcMessage(body as JsonRpcRequest);
  if (response === null) {
    return new Response(null, { status: 202, headers: extraHeaders });
  }

  return new Response(JSON.stringify(response), { status: 200, headers: extraHeaders });
}
