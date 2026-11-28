import fs from 'node:fs';
import path from 'node:path';
import {
  CLIENT_BUNDLE_PREFIXES,
  auditEnvEcosystem,
  buildSanitizedEnvArtifacts,
  compareEnvParsers,
  detectClientBundleLeaks,
  scanSourcePathsForEnvRefs,
} from './engine.mjs';

export const SERVER_VERSION = '1.0.0';

export const SERVER_INSTRUCTIONS =
  'Use envguard-mcp to compare .env parsing across Node dotenv v16, docker run --env-file, and POSIX sh/Docker Compose, detect NEXT_PUBLIC_/VITE_ client-bundle secret leaks, audit 4-way configuration drift, and generate zero-secret .env.example templates without ever exposing raw secret values.';

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export const TOOLS = [
  {
    name: 'compare_env_runtime_parsers',
    description:
      'Compares exact parsed byte lengths and FNV-1a hashes across Node dotenv v16, docker run --env-file, and POSIX sh / docker compose, catching inline # truncation, literal quotes, $ bcrypt corruption, and CRLF \\r bugs while strictly redacting raw secret values.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        envText: {
          type: 'string',
          description: 'Raw .env content string to compare across all three runtime parsers.',
        },
        envFilePath: {
          type: 'string',
          description: 'Optional local path to a .env file on disk (values are read locally and strictly redacted in output).',
        },
      },
    },
  },
  {
    name: 'detect_client_bundle_secret_leaks',
    description:
      'Audits .env files and frontend source configs for private keys, Supabase service_role JWTs, API secrets, or database URIs accidentally prefixed with NEXT_PUBLIC_, VITE_, NUXT_PUBLIC_, REACT_APP_, EXPO_PUBLIC_, or PUBLIC_, redacting all secret values.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        envText: {
          type: 'string',
          description: 'Optional raw .env text to inspect for client-bundle secret exposure.',
        },
        envFilePath: {
          type: 'string',
          description: 'Optional local path to a .env or .env.production file on disk.',
        },
        codeText: {
          type: 'string',
          description: 'Optional source code snippet containing process.env or import.meta.env references.',
        },
        codePaths: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional local source files or directories to scan for public environment variable references.',
        },
      },
    },
  },
  {
    name: 'audit_env_compose_code_drift',
    description:
      'Computes deterministic 4-way configuration cross-drift across .env, .env.example, docker-compose.yml, and polyglot source code references (process.env, import.meta.env, os.environ), returning redacted findings and a 0-100 deployment safety score.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        workspaceDir: {
          type: 'string',
          description: 'Optional project root directory to auto-discover .env, .env.example, docker-compose.yml, and source files.',
        },
        envText: {
          type: 'string',
          description: 'Optional raw .env content string.',
        },
        envFilePath: {
          type: 'string',
          description: 'Optional explicit path to .env file.',
        },
        envExampleText: {
          type: 'string',
          description: 'Optional raw .env.example content string.',
        },
        envExamplePath: {
          type: 'string',
          description: 'Optional explicit path to .env.example file.',
        },
        composeText: {
          type: 'string',
          description: 'Optional raw docker-compose.yml / compose.yaml content string.',
        },
        composeFilePath: {
          type: 'string',
          description: 'Optional explicit path to docker-compose.yml / compose.yaml.',
        },
        codeText: {
          type: 'string',
          description: 'Optional source code text to extract environment variable references from.',
        },
        codePaths: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional array of source files or directories to scan for environment variable references.',
        },
        targetEnv: {
          type: 'string',
          enum: ['production', 'staging', 'development'],
          description: 'Target deployment environment profile (defaults to production).',
        },
      },
    },
  },
  {
    name: 'generate_sanitized_env_example',
    description:
      'Generates a zero-secret .env.example template (automatically renaming leaked NEXT_PUBLIC_/VITE_ server secrets) and an escaped fail-fast docker-compose.yml snippet from local config structure without leaking any secret values.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        workspaceDir: {
          type: 'string',
          description: 'Optional project directory to read .env, .env.example, docker-compose.yml, and source references.',
        },
        envText: {
          type: 'string',
          description: 'Optional raw .env text whose keys and types will be converted into safe placeholders.',
        },
        envFilePath: {
          type: 'string',
          description: 'Optional local path to .env file.',
        },
        envExampleText: {
          type: 'string',
          description: 'Optional existing .env.example text.',
        },
        composeText: {
          type: 'string',
          description: 'Optional docker-compose.yml text.',
        },
        codeText: {
          type: 'string',
          description: 'Optional source code text.',
        },
      },
    },
  },
];

export const PROMPTS = [
  {
    name: 'predeploy-env-compose-audit',
    description:
      'Run a full 4-way production readiness audit across .env, .env.example, docker-compose.yml, and source code without exposing raw secrets.',
    arguments: [
      {
        name: 'workspaceDir',
        description: 'Path to the application repository root.',
        required: true,
      },
    ],
  },
  {
    name: 'triage-client-bundle-secret-exposure',
    description:
      'Inspect frontend .env files and source code for NEXT_PUBLIC_, VITE_, NUXT_PUBLIC_, REACT_APP_, or EXPO_PUBLIC_ secret leaks.',
    arguments: [
      {
        name: 'workspaceDir',
        description: 'Path to the frontend or full-stack project directory.',
        required: true,
      },
    ],
  },
];

export const RESOURCES = [
  {
    uri: 'envguard://matrix/runtime-parser-differences',
    name: '3-Runtime .env Parser Divergence Matrix',
    description: 'Exact behavioral comparison across Node dotenv v16, docker run --env-file, and POSIX sh / Docker Compose.',
    mimeType: 'text/markdown',
  },
  {
    uri: 'envguard://rules/client-bundle-prefixes',
    name: 'Client-Bundle Public Env Prefix Security Rules',
    description: 'Catalog of framework prefixes that inline environment variables directly into public browser/mobile JavaScript bundles.',
    mimeType: 'application/json',
  },
];

const RESOURCE_CONTENTS = {
  'envguard://matrix/runtime-parser-differences': [
    '# 3-Runtime `.env` Parser Divergence Matrix',
    '',
    '| Syntax Pattern | Node `dotenv` v16 | `docker run --env-file` | POSIX `sh` / `docker compose` |',
    '| :--- | :--- | :--- | :--- |',
    '| Unquoted `DB_PASS=p@ss#word` | Truncates at `#` (`p@ss`) | Keeps full `p@ss#word` | Keeps `p@ss#word` unless `#` follows space |',
    '| Quoted `KEY="secret"` | Strips quotes (`secret`) | Keeps literal quotes (`"secret"`) | Strips quotes (`secret`) |',
    '| Bcrypt `$2b$12$...` | Literal `$2b$12$...` | Literal `$2b$12$...` | Expands `$2b` / `$12` to empty string unless single-quoted or `$$` |',
    '| Windows `CRLF` (`\\r\\n`) | Normalizes to `\\n` | Appends literal trailing `\\r` (`0x0D`) | Breaks POSIX `sh` on Linux (`\\r` in value) |',
    '| `export API_URL=...` | Strips `export ` | Rejects / treats `export API_URL` as invalid key | Exports variable into shell |',
  ].join('\n'),
  'envguard://rules/client-bundle-prefixes': JSON.stringify(
    {
      prefixes: CLIENT_BUNDLE_PREFIXES,
      guidance:
        'Never place service_role JWTs, sk_live_/sk-proj- API keys, PEM private keys, or database connection strings under public client prefixes.',
    },
    null,
    2
  ),
};

function readOptionalFile(filePath) {
  if (!filePath || typeof filePath !== 'string' || !filePath.trim()) return null;
  const abs = path.resolve(filePath.trim());
  if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
    throw new Error(`FILE_NOT_FOUND: ${abs}`);
  }
  return { abs, text: fs.readFileSync(abs, 'utf8') };
}

function resolveEcosystemInputs(args = {}) {
  const ws = typeof args.workspaceDir === 'string' && args.workspaceDir.trim() ? path.resolve(args.workspaceDir.trim()) : null;

  let envText = typeof args.envText === 'string' ? args.envText : '';
  let envSourceLabel = '.env';
  if (!envText && args.envFilePath) {
    const f = readOptionalFile(ws ? path.resolve(ws, args.envFilePath) : args.envFilePath);
    envText = f.text;
    envSourceLabel = path.basename(f.abs);
  } else if (!envText && ws && fs.existsSync(path.join(ws, '.env')) && fs.statSync(path.join(ws, '.env')).isFile()) {
    envText = fs.readFileSync(path.join(ws, '.env'), 'utf8');
  }

  let envExampleText = typeof args.envExampleText === 'string' ? args.envExampleText : '';
  if (!envExampleText && args.envExamplePath) {
    const f = readOptionalFile(ws ? path.resolve(ws, args.envExamplePath) : args.envExamplePath);
    envExampleText = f.text;
  } else if (!envExampleText && ws && fs.existsSync(path.join(ws, '.env.example')) && fs.statSync(path.join(ws, '.env.example')).isFile()) {
    envExampleText = fs.readFileSync(path.join(ws, '.env.example'), 'utf8');
  }

  let composeText = typeof args.composeText === 'string' ? args.composeText : '';
  let composeSourceLabel = 'docker-compose.yml';
  if (!composeText && args.composeFilePath) {
    const f = readOptionalFile(ws ? path.resolve(ws, args.composeFilePath) : args.composeFilePath);
    composeText = f.text;
    composeSourceLabel = path.basename(f.abs);
  } else if (!composeText && ws) {
    for (const candidate of ['docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml']) {
      const p = path.join(ws, candidate);
      if (fs.existsSync(p) && fs.statSync(p).isFile()) {
        composeText = fs.readFileSync(p, 'utf8');
        composeSourceLabel = candidate;
        break;
      }
    }
  }

  const codeText = typeof args.codeText === 'string' ? args.codeText : '';
  let preExtractedCodeRefs = null;
  if (Array.isArray(args.codePaths) && args.codePaths.length > 0) {
    const baseDir = ws || process.cwd();
    preExtractedCodeRefs = scanSourcePathsForEnvRefs(args.codePaths, baseDir).refs;
  } else if (!codeText && ws) {
    preExtractedCodeRefs = scanSourcePathsForEnvRefs(['.'], ws).refs;
  }

  return {
    envText,
    envSourceLabel,
    envExampleText,
    composeText,
    composeSourceLabel,
    codeText,
    preExtractedCodeRefs,
    targetEnv: args.targetEnv || 'production',
  };
}

export async function executeTool(toolName, args = {}) {
  if (toolName === 'compare_env_runtime_parsers') {
    let envText = typeof args.envText === 'string' ? args.envText : null;
    if (envText === null && args.envFilePath) {
      envText = readOptionalFile(args.envFilePath).text;
    }
    if (envText === null) {
      throw new Error('compare_env_runtime_parsers requires either "envText" or "envFilePath".');
    }
    return compareEnvParsers(envText, { forceMask: true });
  }

  if (toolName === 'detect_client_bundle_secret_leaks') {
    let envText = typeof args.envText === 'string' ? args.envText : '';
    let envSourceLabel = '.env';
    if (!envText && args.envFilePath) {
      const f = readOptionalFile(args.envFilePath);
      envText = f.text;
      envSourceLabel = path.basename(f.abs);
    }
    const codeText = typeof args.codeText === 'string' ? args.codeText : '';
    let preExtractedCodeRefs = undefined;
    if (Array.isArray(args.codePaths) && args.codePaths.length > 0) {
      preExtractedCodeRefs = scanSourcePathsForEnvRefs(args.codePaths, process.cwd()).refs;
    }
    if (!envText && !codeText && !preExtractedCodeRefs) {
      throw new Error('detect_client_bundle_secret_leaks requires at least one of "envText", "envFilePath", "codeText", or "codePaths".');
    }
    const leaks = detectClientBundleLeaks(envText, codeText, { envSourceLabel, preExtractedCodeRefs });
    return {
      leakCount: leaks.length,
      criticalCount: leaks.filter((l) => l.severity === 'CRITICAL').length,
      leaks,
    };
  }

  if (toolName === 'audit_env_compose_code_drift') {
    const resolved = resolveEcosystemInputs(args);
    if (
      !resolved.envText &&
      !resolved.envExampleText &&
      !resolved.composeText &&
      !resolved.codeText &&
      (!resolved.preExtractedCodeRefs || resolved.preExtractedCodeRefs.length === 0)
    ) {
      throw new Error(
        'audit_env_compose_code_drift requires at least one config input ("workspaceDir", "envText", "envFilePath", "envExampleText", "composeText", or "codeText").'
      );
    }
    return auditEnvEcosystem(resolved);
  }

  if (toolName === 'generate_sanitized_env_example') {
    const resolved = resolveEcosystemInputs(args);
    if (
      !resolved.envText &&
      !resolved.envExampleText &&
      !resolved.composeText &&
      !resolved.codeText &&
      (!resolved.preExtractedCodeRefs || resolved.preExtractedCodeRefs.length === 0)
    ) {
      throw new Error(
        'generate_sanitized_env_example requires at least one config source ("workspaceDir", "envText", "envFilePath", "envExampleText", "composeText", or "codeText").'
      );
    }
    return buildSanitizedEnvArtifacts(resolved);
  }

  throw new Error(`Unknown tool: ${toolName}`);
}

export function createJsonRpcHandler() {
  return async function handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || !msg.method) return null;
    const { id, method, params } = msg;

    if (id === undefined || id === null) return null;

    try {
      if (method === 'initialize') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: params?.protocolVersion || '2024-11-05',
            capabilities: { tools: {}, prompts: {}, resources: {} },
            serverInfo: { name: 'envguard-mcp', version: SERVER_VERSION },
            instructions: SERVER_INSTRUCTIONS,
          },
        };
      }
      if (method === 'ping' || method === 'logging/setLevel') {
        return { jsonrpc: '2.0', id, result: {} };
      }
      if (method === 'tools/list') {
        return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
      }
      if (method === 'prompts/list') {
        return { jsonrpc: '2.0', id, result: { prompts: PROMPTS } };
      }
      if (method === 'prompts/get') {
        const promptName = params?.name;
        const found = PROMPTS.find((p) => p.name === promptName);
        if (!found) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Unknown prompt: ${promptName}` },
          };
        }
        const ws = params?.arguments?.workspaceDir || '.';
        const userText =
          promptName === 'predeploy-env-compose-audit'
            ? `Run audit_env_compose_code_drift and generate_sanitized_env_example on workspaceDir="${ws}". Summarize any 3-runtime .env parser divergences, client-bundle secret leaks, and missing production variables without printing any raw secrets.`
            : `Run detect_client_bundle_secret_leaks across "${ws}" to verify no server keys, DB URLs, or service_role JWTs are exposed under NEXT_PUBLIC_, VITE_, NUXT_PUBLIC_, REACT_APP_, or EXPO_PUBLIC_.`;
        return {
          jsonrpc: '2.0',
          id,
          result: {
            description: found.description,
            messages: [{ role: 'user', content: { type: 'text', text: userText } }],
          },
        };
      }
      if (method === 'resources/list') {
        return { jsonrpc: '2.0', id, result: { resources: RESOURCES } };
      }
      if (method === 'resources/read') {
        const uri = params?.uri;
        const meta = RESOURCES.find((r) => r.uri === uri);
        if (!meta || !(uri in RESOURCE_CONTENTS)) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Unknown resource URI: ${uri}` },
          };
        }
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [{ uri: meta.uri, mimeType: meta.mimeType, text: RESOURCE_CONTENTS[uri] }],
          },
        };
      }
      if (method === 'resources/templates/list') {
        return { jsonrpc: '2.0', id, result: { resourceTemplates: [] } };
      }
      if (method === 'tools/call') {
        const toolName = params?.name;
        const toolArgs = params?.arguments || {};
        const output = await executeTool(toolName, toolArgs);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
          },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32000, message: err?.message || String(err) },
      };
    }
  };
}

export function startStdioServer(stdin = process.stdin, stdout = process.stdout) {
  const handle = createJsonRpcHandler();
  let buffer = Buffer.alloc(0);
  let processing = false;

  async function processBuffer() {
    if (processing) return;
    processing = true;
    try {
      while (buffer.length > 0) {
        let trimIdx = 0;
        while (
          trimIdx < buffer.length &&
          (buffer[trimIdx] === 13 || buffer[trimIdx] === 10 || buffer[trimIdx] === 32 || buffer[trimIdx] === 9)
        ) {
          trimIdx += 1;
        }
        if (trimIdx > 0) {
          buffer = buffer.subarray(trimIdx);
          if (buffer.length === 0) return;
        }

        const headStr = buffer.subarray(0, Math.min(buffer.length, 64)).toString('utf8');
        if (/^Content-Length:/i.test(headStr)) {
          const sepIdx = buffer.indexOf('\r\n\r\n');
          if (sepIdx === -1) return;
          const headerText = buffer.subarray(0, sepIdx).toString('utf8');
          const m = headerText.match(/Content-Length:\s*(\d+)/i);
          if (!m) {
            buffer = Buffer.alloc(0);
            return;
          }
          const len = Number(m[1]);
          const bodyStart = sepIdx + 4;
          if (buffer.length < bodyStart + len) return;
          const bodyBuf = buffer.subarray(bodyStart, bodyStart + len);
          buffer = buffer.subarray(bodyStart + len);
          const msg = JSON.parse(bodyBuf.toString('utf8'));
          const reply = await handle(msg);
          if (reply) {
            const payload = Buffer.from(JSON.stringify(reply), 'utf8');
            stdout.write(`Content-Length: ${payload.length}\r\n\r\n`);
            stdout.write(payload);
          }
        } else {
          const nlIdx = buffer.indexOf('\n');
          if (nlIdx === -1) return;
          const line = buffer.subarray(0, nlIdx).toString('utf8').trim();
          buffer = buffer.subarray(nlIdx + 1);
          if (!line) continue;
          const msg = JSON.parse(line);
          const reply = await handle(msg);
          if (reply) stdout.write(`${JSON.stringify(reply)}\n`);
        }
      }
    } finally {
      processing = false;
    }
  }

  stdin.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
    processBuffer().catch((err) => {
      process.stderr.write(`envguard-mcp error: ${err?.stack || err}\n`);
    });
  });
}
