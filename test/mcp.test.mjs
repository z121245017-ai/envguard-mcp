import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { TOOLS, executeTool } from '../src/mcpServer.mjs';
import { runGitHubAction } from '../bin/github-action.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, '..', 'bin', 'envguard-mcp.mjs');

const SAMPLE_SERVICE_ROLE_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
  'eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.' +
  'EXAMPLE_SIGNATURE_DO_NOT_USE_99887766';

const SAMPLE_ANON_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
  'eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6ImFub24iLCJleHAiOjE5ODM4MTI5OTZ9.' +
  'EXAMPLE_ANON_SIGNATURE_11223344';

function sendStdioRequests(requests, framing = 'ndjson') {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [BIN_PATH], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let outBuf = Buffer.alloc(0);
    const replies = new Map();
    const expectedIds = requests.filter((r) => r.id !== undefined).map((r) => r.id);

    const timer = setTimeout(() => {
      child.kill('SIGTERM');
      reject(new Error('Stdio roundtrip timed out'));
    }, 4000);

    child.stdout.on('data', (chunk) => {
      outBuf = Buffer.concat([outBuf, chunk]);
      while (outBuf.length > 0) {
        if (framing === 'content-length') {
          const sep = outBuf.indexOf('\r\n\r\n');
          if (sep === -1) break;
          const header = outBuf.subarray(0, sep).toString('utf8');
          const m = header.match(/Content-Length:\s*(\d+)/i);
          if (!m) break;
          const byteLen = Number(m[1]);
          if (outBuf.length < sep + 4 + byteLen) break;
          const raw = outBuf.subarray(sep + 4, sep + 4 + byteLen).toString('utf8');
          outBuf = outBuf.subarray(sep + 4 + byteLen);
          const msg = JSON.parse(raw);
          if (msg.id !== undefined) replies.set(msg.id, msg);
        } else {
          const nl = outBuf.indexOf('\n');
          if (nl === -1) break;
          const line = outBuf.subarray(0, nl).toString('utf8').trim();
          outBuf = outBuf.subarray(nl + 1);
          if (!line) continue;
          const msg = JSON.parse(line);
          if (msg.id !== undefined) replies.set(msg.id, msg);
        }
      }
      if (expectedIds.every((id) => replies.has(id))) {
        clearTimeout(timer);
        child.stdin.end();
        child.kill('SIGTERM');
        resolve(replies);
      }
    });

    for (const req of requests) {
      const json = JSON.stringify(req);
      if (framing === 'content-length') {
        const b = Buffer.from(json, 'utf8');
        child.stdin.write(`Content-Length: ${b.length}\r\n\r\n`);
        child.stdin.write(b);
      } else {
        child.stdin.write(`${json}\n`);
      }
    }
  });
}

test('1. Exposes 4 read-only MCP tools with >=40 char descriptions & strict schemas', () => {
  assert.equal(TOOLS.length, 4);
  const names = TOOLS.map((t) => t.name);
  assert.deepEqual(names, [
    'compare_env_runtime_parsers',
    'detect_client_bundle_secret_leaks',
    'audit_env_compose_code_drift',
    'generate_sanitized_env_example',
  ]);
  for (const t of TOOLS) {
    assert.ok(t.description.length >= 40, `${t.name} description must be >= 40 chars`);
    assert.equal(t.inputSchema.additionalProperties, false);
    assert.deepEqual(t.annotations, {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    });
  }
});

test('2. compare_env_runtime_parsers catches # truncation, literal quotes, $ bcrypt corruption, export & CRLF without leaking secrets', async () => {
  const rawSecretHash = 'SuperSecretHashValue#Tail9988';
  const rawEnv = [
    `DB_PASS=${rawSecretHash}`,
    'REDIS_PASS="MyQuotedSecretValue77"',
    'BCRYPT_HASH="$2b$12$EXAMPLE9K8J7H6G5F4D3S2A1Q0W9E8R"',
    'export API_ISSUER=https://auth.example.com',
  ].join('\r\n');

  const res = await executeTool('compare_env_runtime_parsers', { envText: rawEnv });
  assert.equal(res.hasCrlf, true);
  assert.equal(res.totalKeys, 4);
  assert.equal(res.divergentCount, 4);

  const dbRow = res.rows.find((r) => r.key === 'DB_PASS');
  assert.ok(dbRow.reasons.includes('INLINE_HASH_TRUNCATED_BY_DOTENV'));
  assert.ok(dbRow.reasons.includes('CRLF_TRAILING_CR_IN_DOCKER'));
  assert.notEqual(dbRow.dotenv.fnv1aHash, dbRow.dockerEnvFile.fnv1aHash);

  const redisRow = res.rows.find((r) => r.key === 'REDIS_PASS');
  assert.ok(redisRow.reasons.includes('QUOTES_LITERAL_IN_DOCKER_ENV_FILE'));

  const bcryptRow = res.rows.find((r) => r.key === 'BCRYPT_HASH');
  assert.ok(bcryptRow.reasons.includes('DOLLAR_VAR_OR_BCRYPT_CORRUPTED_IN_SHELL_COMPOSE'));

  const exportRow = res.rows.find((r) => r.key === 'API_ISSUER');
  assert.ok(exportRow.reasons.includes('EXPORT_PREFIX_BREAKS_DOCKER_ENV_FILE'));

  const serialized = JSON.stringify(res);
  assert.equal(serialized.includes('SuperSecretHashValue'), false, 'Must NEVER leak raw secret plaintext');
  assert.equal(serialized.includes('MyQuotedSecretValue77'), false, 'Must NEVER leak quoted secret plaintext');
});

test('3. detect_client_bundle_secret_leaks flags Supabase service_role JWT, VITE_ API keys, DB URIs, and PEM keys while allowing anon JWT', async () => {
  const pemHeader = '-----BEGIN ' + 'RSA PRIVATE KEY-----';
  const envText = [
    `NEXT_PUBLIC_SUPABASE_ANON_KEY=${SAMPLE_ANON_JWT}`,
    `NEXT_PUBLIC_SUPABASE_KEY=${SAMPLE_SERVICE_ROLE_JWT}`,
    'VITE_OPENAI_API_KEY=sk-proj-EXAMPLE_99887766554433221100aabbccddeeff',
    'NUXT_PUBLIC_DATABASE_URL=postgresql://admin:SecretPass@db.example.com:5432/prod',
    `EXPO_PUBLIC_SIGNING_KEY="${pemHeader}..."`,
  ].join('\n');

  const res = await executeTool('detect_client_bundle_secret_leaks', {
    envText,
    codeText: 'const token = process.env.REACT_APP_ADMIN_SECRET;',
  });

  assert.equal(res.leakCount, 5);
  assert.equal(res.criticalCount, 5);
  const leakedKeys = res.leaks.map((l) => l.key);
  assert.equal(leakedKeys.includes('NEXT_PUBLIC_SUPABASE_ANON_KEY'), false);
  assert.ok(leakedKeys.includes('NEXT_PUBLIC_SUPABASE_KEY'));
  assert.ok(leakedKeys.includes('VITE_OPENAI_API_KEY'));
  assert.ok(leakedKeys.includes('NUXT_PUBLIC_DATABASE_URL'));
  assert.ok(leakedKeys.includes('EXPO_PUBLIC_SIGNING_KEY'));
  assert.ok(leakedKeys.includes('REACT_APP_ADMIN_SECRET'));

  const serialized = JSON.stringify(res);
  assert.equal(serialized.includes('SecretPass'), false);
  assert.equal(serialized.includes(SAMPLE_SERVICE_ROLE_JWT), false);
});

test('4. audit_env_compose_code_drift computes 4-way drift across .env, .env.example, docker-compose.yml & code', async () => {
  const res = await executeTool('audit_env_compose_code_drift', {
    envText: 'NODE_ENV=production\nDATABASE_URL=postgresql://u:SecretDb99@postgres:5432/app\nUNREFERENCED_VAR=123\n',
    envExampleText: 'NODE_ENV=production\nDATABASE_URL=postgresql://u:pass@postgres:5432/app\nSTRIPE_SECRET_KEY=<secret>\n',
    composeText: [
      'services:',
      '  api:',
      '    ports:',
      '      - "8080:8080"',
      '    environment:',
      '      DATABASE_URL: ${DATABASE_URL}',
      '      REDIS_URL: ${REDIS_URL}',
      '  worker:',
      '    ports:',
      '      - "8080:9000"',
    ].join('\n'),
    codeText: 'const db = process.env.DATABASE_URL;\nconst webhook = process.env.WEBHOOK_SIGNING_SECRET;\n',
    targetEnv: 'production',
  });

  assert.equal(res.verdict, 'BLOCKED'); // port collision on 8080 is CRITICAL
  assert.ok(res.safetyScore < 80);

  const missingVars = res.findings.filter((f) => f.id === 'DRIFT_MISSING_IN_ENV').map((f) => f.key);
  assert.ok(missingVars.includes('STRIPE_SECRET_KEY'));
  assert.ok(missingVars.includes('REDIS_URL'));
  assert.ok(missingVars.includes('WEBHOOK_SIGNING_SECRET'));

  const undocVars = res.findings.filter((f) => f.id === 'DRIFT_UNDOCUMENTED_IN_EXAMPLE').map((f) => f.key);
  assert.ok(undocVars.includes('REDIS_URL'));
  assert.ok(undocVars.includes('WEBHOOK_SIGNING_SECRET'));

  assert.equal(JSON.stringify(res).includes('SecretDb99'), false);
});

test('5. audit_env_compose_code_drift achieves 100/100 READY on compliant zero-drift baseline', async () => {
  const res = await executeTool('audit_env_compose_code_drift', {
    envText: 'NODE_ENV=production\nDATABASE_URL=postgresql://u:StrongProdSecret99@postgres:5432/app\n',
    envExampleText: 'NODE_ENV=production\nDATABASE_URL=postgresql://u:<pass>@postgres:5432/app\n',
    composeText: [
      'services:',
      '  app:',
      '    environment:',
      '      NODE_ENV: production',
      '      DATABASE_URL: ${DATABASE_URL:?err}',
    ].join('\n'),
    codeText: 'export const db = process.env.DATABASE_URL;\n',
    targetEnv: 'production',
  });

  assert.equal(res.verdict, 'READY');
  assert.equal(res.safetyScore, 100);
  assert.equal(res.totalFindings, 0);
});

test('6. generate_sanitized_env_example renames leaked client prefixes & produces zero-secret output', async () => {
  const res = await executeTool('generate_sanitized_env_example', {
    envText: [
      'NEXT_PUBLIC_SITE_URL=https://console.acme.example',
      'NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_live_EXAMPLE_SECRET_112233445566778899',
      'DATABASE_URL=postgresql://app:UltraSecret9876@postgres:5432/prod',
    ].join('\n'),
  });

  assert.equal(res.clientLeakCount, 1);
  assert.deepEqual(res.renamedClientLeakKeys, [
    { from: 'NEXT_PUBLIC_STRIPE_SECRET_KEY', to: 'STRIPE_SECRET_KEY' },
  ]);
  assert.ok(res.sanitizedEnvExample.includes('NEXT_PUBLIC_SITE_URL=https://app.example.com'));
  assert.ok(res.sanitizedEnvExample.includes('STRIPE_SECRET_KEY=sk_live_PLACEHOLDER_REPLACE_ME'));
  assert.equal(res.sanitizedEnvExample.includes('UltraSecret9876'), false);
  assert.equal(res.sanitizedEnvExample.includes('112233445566778899'), false);
  assert.ok(res.escapedComposeSnippet.includes('STRIPE_SECRET_KEY:?Missing server secret STRIPE_SECRET_KEY'));
});

test('7. Workspace auto-discovery works across .env, .env.example, docker-compose.yml, and src/', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envguard-ws-'));
  try {
    fs.writeFileSync(path.join(tmpDir, '.env'), 'API_SECRET_TOKEN=SecretTokenValue991122\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, '.env.example'), 'API_SECRET_TOKEN=<secret>\n', 'utf8');
    fs.mkdirSync(path.join(tmpDir, 'src'));
    fs.writeFileSync(
      path.join(tmpDir, 'src', 'server.ts'),
      'const a = process.env.API_SECRET_TOKEN;\nconst b = process.env.UNDOCUMENTED_QUEUE_URL;\n',
      'utf8'
    );

    const res = await executeTool('audit_env_compose_code_drift', { workspaceDir: tmpDir });
    const missing = res.findings.filter((f) => f.key === 'UNDOCUMENTED_QUEUE_URL');
    assert.ok(missing.length >= 2); // missing in .env + undocumented in .env.example
    assert.equal(JSON.stringify(res).includes('SecretTokenValue991122'), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('8. Live stdio server supports NDJSON framing for initialize, tools/list, prompts/get, resources/read & tools/call', async () => {
  const replies = await sendStdioRequests(
    [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
      { jsonrpc: '2.0', method: 'notifications/initialized', params: {} },
      { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
      { jsonrpc: '2.0', id: 3, method: 'prompts/list', params: {} },
      {
        jsonrpc: '2.0',
        id: 4,
        method: 'prompts/get',
        params: { name: 'predeploy-env-compose-audit', arguments: { workspaceDir: './app' } },
      },
      { jsonrpc: '2.0', id: 5, method: 'resources/list', params: {} },
      {
        jsonrpc: '2.0',
        id: 6,
        method: 'resources/read',
        params: { uri: 'envguard://matrix/runtime-parser-differences' },
      },
      {
        jsonrpc: '2.0',
        id: 7,
        method: 'tools/call',
        params: { name: 'compare_env_runtime_parsers', arguments: { envText: 'FOO="bar"' } },
      },
    ],
    'ndjson'
  );

  assert.equal(replies.get(1).result.serverInfo.name, 'envguard-mcp');
  assert.ok(replies.get(1).result.instructions.length >= 40);
  assert.equal(replies.get(2).result.tools.length, 4);
  assert.equal(replies.get(3).result.prompts.length, 2);
  assert.ok(replies.get(4).result.messages[0].content.text.includes('audit_env_compose_code_drift'));
  assert.equal(replies.get(5).result.resources.length, 2);
  assert.ok(replies.get(6).result.contents[0].text.includes('docker run --env-file'));
  const callPayload = JSON.parse(replies.get(7).result.content[0].text);
  assert.equal(callPayload.divergentCount, 1);
});

test('9. Live stdio server supports LSP Content-Length framing', async () => {
  const replies = await sendStdioRequests(
    [
      { jsonrpc: '2.0', id: 101, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
      { jsonrpc: '2.0', id: 102, method: 'tools/list', params: {} },
    ],
    'content-length'
  );

  assert.equal(replies.get(101).result.serverInfo.version, '1.0.0');
  assert.equal(replies.get(102).result.tools.length, 4);
});

test('10. Unknown method and invalid tool arguments return structured JSON-RPC errors', async () => {
  const replies = await sendStdioRequests(
    [
      { jsonrpc: '2.0', id: 201, method: 'nonexistent/method', params: {} },
      { jsonrpc: '2.0', id: 202, method: 'tools/call', params: { name: 'compare_env_runtime_parsers', arguments: {} } },
    ],
    'ndjson'
  );

  assert.equal(replies.get(201).error.code, -32601);
  assert.equal(replies.get(202).error.code, -32000);
});

test('11. GitHub Action blocks PRs with NEXT_PUBLIC_ secret leaks & .env.example drift with ::error annotations and 0 leaked secrets', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envguard-action-block-'));
  const outFile = path.join(tmpDir, 'gh_output.txt');
  const sumFile = path.join(tmpDir, 'gh_summary.md');
  try {
    fs.writeFileSync(
      path.join(tmpDir, '.env.example'),
      `NEXT_PUBLIC_SITE_URL=https://app.example.com\nNEXT_PUBLIC_SUPABASE_KEY=${SAMPLE_SERVICE_ROLE_JWT}\n`,
      'utf8'
    );
    fs.mkdirSync(path.join(tmpDir, 'src'));
    fs.writeFileSync(
      path.join(tmpDir, 'src', 'index.ts'),
      'export const url = process.env.NEXT_PUBLIC_SITE_URL;\nexport const resend = process.env.RESEND_API_KEY;\n',
      'utf8'
    );

    let capturedOut = '';
    const exitCode = runGitHubAction({
      argv: ['--workspace', tmpDir, '--ignore', 'node_modules,.git,gh_output.txt,gh_summary.md'],
      env: { GITHUB_OUTPUT: outFile, GITHUB_STEP_SUMMARY: sumFile },
      stdout: {
        write(chunk) {
          capturedOut += String(chunk);
        },
      },
    });

    assert.equal(exitCode, 1);
    assert.ok(capturedOut.includes('::error file=.env.example'));
    assert.ok(capturedOut.includes('Client-Bundle Secret Leak (NEXT_PUBLIC_SUPABASE_KEY)'));
    assert.ok(capturedOut.includes('Missing in .env.example (RESEND_API_KEY)'));
    assert.equal(capturedOut.includes(SAMPLE_SERVICE_ROLE_JWT), false);

    const ghOutput = fs.readFileSync(outFile, 'utf8');
    assert.ok(ghOutput.includes('verdict=BLOCKED'));
    assert.ok(ghOutput.includes('client-leaks-found=1'));
    assert.ok(ghOutput.includes('example-drift-found=1'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('12. GitHub Action passes cleanly (exit 0) when .env.example and source code are aligned and leak-free', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envguard-action-pass-'));
  try {
    fs.writeFileSync(
      path.join(tmpDir, '.env.example'),
      'NEXT_PUBLIC_SITE_URL=https://app.example.com\nDATABASE_URL=postgresql://u:<pass>@postgres:5432/app\n',
      'utf8'
    );
    fs.mkdirSync(path.join(tmpDir, 'src'));
    fs.writeFileSync(
      path.join(tmpDir, 'src', 'db.ts'),
      'export const site = process.env.NEXT_PUBLIC_SITE_URL;\nexport const db = process.env.DATABASE_URL;\n',
      'utf8'
    );

    let capturedOut = '';
    const exitCode = runGitHubAction({
      argv: ['--workspace', tmpDir],
      env: {},
      stdout: {
        write(chunk) {
          capturedOut += String(chunk);
        },
      },
    });

    assert.equal(exitCode, 0);
    assert.ok(capturedOut.includes('verdict=PASSED'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('13. Polyglot code extractor detects Python os.environ/os.getenv, Go os.Getenv, Rust std::env::var, Vite & Deno', async () => {
  const codeText = [
    'const a = import.meta.env.VITE_PUBLIC_APP_NAME;',
    'const b = Deno.env.get("DENO_KV_TOKEN");',
    'db_url = os.environ["PY_DATABASE_URL"]',
    'cache_url = os.getenv("PY_REDIS_URL")',
    'goKey := os.Getenv("GO_SIGNING_SECRET")',
    'let rust_key = std::env::var("RUST_MASTER_KEY");',
  ].join('\n');

  const res = await executeTool('generate_sanitized_env_example', { codeText });
  assert.equal(res.variableCount, 6);
  for (const expected of [
    'VITE_PUBLIC_APP_NAME',
    'DENO_KV_TOKEN',
    'PY_DATABASE_URL',
    'PY_REDIS_URL',
    'GO_SIGNING_SECRET',
    'RUST_MASTER_KEY',
  ]) {
    assert.ok(res.sanitizedEnvExample.includes(`${expected}=`), `Missing ${expected}`);
  }
});
