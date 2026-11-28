/**
 * EnvGuard Open-Core Engine — Deterministic 3-Runtime .env Parser Comparator,
 * Client-Bundle Secret Leak Scanner & 4-Way Drift Auditor.
 * Zero external dependencies, zero network calls, strict secret redaction on all outputs.
 */
import fs from 'node:fs';
import path from 'node:path';

export const CLIENT_BUNDLE_PREFIXES = [
  { prefix: 'NEXT_PUBLIC_', framework: 'Next.js Client Bundle' },
  { prefix: 'VITE_', framework: 'Vite Client Bundle (import.meta.env)' },
  { prefix: 'NUXT_PUBLIC_', framework: 'Nuxt Public RuntimeConfig' },
  { prefix: 'REACT_APP_', framework: 'Create React App Bundle' },
  { prefix: 'EXPO_PUBLIC_', framework: 'Expo Mobile JS Bundle' },
  { prefix: 'PUBLIC_', framework: 'SvelteKit / Astro Public Env' },
];

const SAFE_PUBLIC_KEY_HINTS =
  /(?:PUBLISHABLE_KEY|ANON_KEY|SITE_URL|APP_URL|BASE_URL|API_BASE|POSTHOG_HOST|SENTRY_DSN|GA_ID|GTM_ID|ANALYTICS_ID|APP_NAME|APP_VERSION|LOCALE|THEME|FEATURE_FLAG)/i;

const SENSITIVE_KEY_NAME_RE =
  /(?:SERVICE_ROLE|SECRET|PRIVATE_KEY|DATABASE_URL|DIRECT_URL|POSTGRES|MYSQL|MONGODB|REDIS_URL|OPENAI_API_KEY|ANTHROPIC_API_KEY|DEEPSEEK_API_KEY|GEMINI_API_KEY|STRIPE_SECRET|WEBHOOK_SECRET|SIGNING_KEY|MASTER_KEY|ADMIN_KEY|ADMIN_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|AUTH_SECRET|NEXTAUTH_SECRET|CLERK_SECRET|RESEND_API_KEY|SENDGRID_API_KEY|AWS_SECRET|PASSWORD|PASSWD|_PASS\b|DB_PASS|SMTP_PASS|PRIVATE_TOKEN|BEARER_TOKEN)/i;

const GENERIC_API_KEY_NAME_RE = /(?:_API_KEY|_KEY|_TOKEN)$/i;

const WEAK_PLACEHOLDER_VALUES = new Set([
  'changeme',
  'change_me',
  'password',
  'password123',
  '123456',
  '12345678',
  'admin',
  'admin123',
  'secret',
  'supersecret',
  'your_secret_here',
  'replace_me',
  'todo',
  'default',
  'test',
  'root',
]);

const DB_SENSITIVE_PORTS = new Set([5432, 3306, 6379, 27017, 9200, 5672, 9092, 11211]);

export const SOURCE_SCAN_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.vue',
  '.svelte',
  '.astro',
  '.py',
  '.go',
  '.rs',
]);

export const DEFAULT_SCAN_IGNORES = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  'vendor',
  'test',
  'tests',
  '__tests__',
]);

/**
 * Deterministic 32-bit FNV-1a hex fingerprint (8 hex chars) for comparing parsed values
 * across runtimes without ever exposing raw secret plaintext.
 */
export function fnv1aHex(input) {
  if (input === null || input === undefined) return '--------';
  const str = String(input);
  let hash = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

export function utf8ByteLength(str) {
  if (str === null || str === undefined) return 0;
  return Buffer.byteLength(String(str), 'utf8');
}

/**
 * Strictly redacts values so raw secret substrings NEVER appear in MCP tool JSON or CI logs.
 * Never reveals prefix/suffix characters of secrets; reports byte length, char length, and FNV-1a hash only.
 */
export function redactEnvValue(rawVal, options = {}) {
  if (rawVal === null || rawVal === undefined) return '(unset)';
  const val = String(rawVal);
  if (val.length === 0) return '(empty [0B])';
  const forceMask = Boolean(options.forceMask);
  const keyName = String(options.key || '');
  const looksSafeNonSecretLiteral =
    !forceMask &&
    /^(?:true|false|production|development|staging|test|\d{1,5}|utf-?8|info|warn|error|debug)$/i.test(val) &&
    !SENSITIVE_KEY_NAME_RE.test(keyName) &&
    !GENERIC_API_KEY_NAME_RE.test(keyName);

  if (looksSafeNonSecretLiteral) {
    return val;
  }
  return `<redacted len:${val.length} bytes:${utf8ByteLength(val)} fnv1a:${fnv1aHex(val)}>`;
}

export function computeShannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = new Map();
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

export function inspectJwtRolePayload(val) {
  if (typeof val !== 'string') return null;
  const trimmed = val.trim().replace(/^['"]|['"]$/g, '');
  const parts = trimmed.split('.');
  if (parts.length !== 3 || !parts[0].startsWith('eyJ') || parts[1].length < 8) return null;
  try {
    const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    const jsonStr = Buffer.from(padded, 'base64').toString('utf8');
    const obj = JSON.parse(jsonStr);
    if (obj && typeof obj === 'object') {
      return {
        isJwt: true,
        role: typeof obj.role === 'string' ? obj.role : null,
        iss: typeof obj.iss === 'string' ? obj.iss : null,
      };
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Runtime A: Node `dotenv` v16 parser simulation.
 */
export function parseDotenvNode(rawEnvText = '') {
  const result = new Map();
  const normalized = String(rawEnvText).replace(/\r\n?/g, '\n');
  const lineRegex =
    /(?:^|^)\s*(?:export\s+)?([\w.-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?(?:$|$)/gm;

  let match;
  while ((match = lineRegex.exec(normalized)) !== null) {
    const key = match[1];
    let val = match[2] || '';
    val = val.trim();
    const maybeQuote = val[0];
    val = val.replace(/^(['"`])([\s\S]*)\1$/gm, '$2');
    if (maybeQuote === '"') {
      val = val.replace(/\\n/g, '\n').replace(/\\r/g, '\r').replace(/\\"/g, '"');
    } else if (maybeQuote === "'") {
      val = val.replace(/\\'/g, "'");
    } else if (maybeQuote === '`') {
      val = val.replace(/\\`/g, '`');
    }
    const lineNo = normalized.slice(0, match.index).split('\n').length;
    result.set(key, {
      value: val,
      line: lineNo,
      quote: maybeQuote === '"' || maybeQuote === "'" || maybeQuote === '`' ? maybeQuote : null,
    });
  }
  return result;
}

/**
 * Runtime B: `docker run --env-file` parser simulation.
 */
export function parseDockerEnvFile(rawEnvText = '') {
  const result = new Map();
  const anomalies = [];
  const rawLines = String(rawEnvText).split('\n');

  for (let idx = 0; idx < rawLines.length; idx += 1) {
    const lineNo = idx + 1;
    const rawLine = rawLines[idx];
    const hasTrailingCr = rawLine.endsWith('\r');
    const trimmedCheck = rawLine.replace(/^\s+/, '');
    if (trimmedCheck === '' || trimmedCheck === '\r' || trimmedCheck.startsWith('#')) {
      continue;
    }
    const eqIdx = rawLine.indexOf('=');
    if (eqIdx === -1) {
      anomalies.push({
        line: lineNo,
        kind: 'NO_EQUALS_OR_MULTILINE_SPILL',
        detail:
          'Line has no "=" (multiline quote continuation or bare passthrough key is ignored or rejected by docker --env-file).',
      });
      continue;
    }
    const rawKey = rawLine.slice(0, eqIdx).replace(/^\s+/, '');
    const rawVal = rawLine.slice(eqIdx + 1);
    if (/^export\s+/.test(rawKey)) {
      const strippedKey = rawKey.replace(/^export\s+/, '').trim();
      anomalies.push({
        line: lineNo,
        key: strippedKey,
        kind: 'DOCKER_EXPORT_PREFIX_REJECTED',
        detail: `docker --env-file does not strip "export "; key becomes invalid "export ${strippedKey}".`,
      });
      result.set(strippedKey, {
        value: null,
        invalidExportKey: true,
        line: lineNo,
        hasTrailingCr,
      });
      continue;
    }
    result.set(rawKey, {
      value: rawVal,
      invalidExportKey: false,
      line: lineNo,
      hasTrailingCr,
    });
  }
  return { entries: result, anomalies };
}

/**
 * Runtime C: POSIX `sh` (`set -a; . ./.env`) & `docker compose` `.env` interpolation simulation.
 */
export function parseShellAndComposeEnv(rawEnvText = '') {
  const result = new Map();
  const envScope = new Map();
  const normalized = String(rawEnvText).replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');

  function expandVars(input, allowDollarEscape = true) {
    let expandedDollar = false;
    const out = input.replace(/\$\$|\$\{([^}]+)\}|\$([A-Za-z_][A-Za-z0-9_]*|\d+)/g, (full, braced, simple) => {
      if (full === '$$') {
        if (allowDollarEscape) {
          expandedDollar = true;
          return '$';
        }
        return '$$';
      }
      expandedDollar = true;
      if (braced !== undefined) {
        const defMatch = braced.match(/^([A-Za-z_][A-Za-z0-9_]*)(:-|-)(.*)$/);
        if (defMatch) {
          const refKey = defMatch[1];
          const op = defMatch[2];
          const fallback = defMatch[3];
          const existing = envScope.get(refKey);
          if (op === ':-') {
            return existing !== undefined && existing !== '' ? existing : fallback;
          }
          return existing !== undefined ? existing : fallback;
        }
        return envScope.has(braced) ? envScope.get(braced) : '';
      }
      if (simple !== undefined) {
        if (/^\d+$/.test(simple)) {
          return '';
        }
        return envScope.has(simple) ? envScope.get(simple) : '';
      }
      return '';
    });
    return { value: out, expandedDollar };
  }

  let idx = 0;
  while (idx < lines.length) {
    const startLine = idx + 1;
    const line = lines[idx];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      idx += 1;
      continue;
    }
    const headerMatch = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=(.*)$/);
    if (!headerMatch) {
      idx += 1;
      continue;
    }
    const key = headerMatch[1];
    const rest = headerMatch[2];

    if (/^\s+/.test(rest) && rest.trim() !== '') {
      result.set(key, {
        value: null,
        shellSyntaxHazard: 'SPACE_AFTER_EQUALS',
        line: startLine,
      });
      idx += 1;
      continue;
    }

    if (rest.startsWith('"')) {
      let acc = rest.slice(1);
      let closed = false;
      while (idx < lines.length) {
        let closePos = -1;
        for (let c = 0; c < acc.length; c += 1) {
          if (acc[c] === '"' && acc[c - 1] !== '\\') {
            closePos = c;
            break;
          }
        }
        if (closePos !== -1) {
          acc = acc.slice(0, closePos);
          closed = true;
          break;
        }
        idx += 1;
        if (idx < lines.length) {
          acc += '\n' + lines[idx];
        }
      }
      const unescapedQuotes = acc.replace(/\\"/g, '"').replace(/\\n/g, '\n');
      const { value: expanded, expandedDollar } = expandVars(unescapedQuotes, true);
      envScope.set(key, expanded);
      result.set(key, {
        value: closed ? expanded : null,
        expandedDollar,
        shellSyntaxHazard: closed ? null : 'UNCLOSED_QUOTE',
        line: startLine,
      });
    } else if (rest.startsWith("'")) {
      let acc = rest.slice(1);
      let closed = false;
      while (idx < lines.length) {
        const closePos = acc.indexOf("'");
        if (closePos !== -1) {
          acc = acc.slice(0, closePos);
          closed = true;
          break;
        }
        idx += 1;
        if (idx < lines.length) {
          acc += '\n' + lines[idx];
        }
      }
      envScope.set(key, acc);
      result.set(key, {
        value: closed ? acc : null,
        expandedDollar: false,
        shellSyntaxHazard: closed ? null : 'UNCLOSED_QUOTE',
        line: startLine,
      });
    } else {
      const wsHashMatch = rest.match(/^(.*?)\s+#.*$/);
      const withoutComment = wsHashMatch ? wsHashMatch[1] : rest;
      const trimmedRight = withoutComment.replace(/\s+$/, '');
      if (/\s/.test(trimmedRight)) {
        const { value: composeVal, expandedDollar } = expandVars(trimmedRight, true);
        envScope.set(key, composeVal);
        result.set(key, {
          value: null,
          composeFallbackValue: composeVal,
          expandedDollar,
          shellSyntaxHazard: 'UNQUOTED_WHITESPACE_EXEC',
          line: startLine,
        });
      } else if (trimmedRight.includes('`')) {
        result.set(key, {
          value: null,
          shellSyntaxHazard: 'BACKTICK_COMMAND_EXECUTION',
          line: startLine,
        });
      } else {
        const { value: expanded, expandedDollar } = expandVars(trimmedRight, true);
        envScope.set(key, expanded);
        result.set(key, {
          value: expanded,
          expandedDollar,
          shellSyntaxHazard: null,
          line: startLine,
        });
      }
    }
    idx += 1;
  }

  return result;
}

/**
 * Tool 1 core: 3-Runtime `.env` Parser Comparator (`compareEnvParsers`).
 * Always redacts raw secret values while returning exact UTF-8 byte lengths, FNV-1a hashes, and divergence root causes.
 */
export function compareEnvParsers(rawEnvText = '', options = {}) {
  const text = String(rawEnvText || '');
  const forceMask = options.forceMask !== undefined ? Boolean(options.forceMask) : true;
  const hasCrlf = /\r\n/.test(text);
  const dotenvMap = parseDotenvNode(text);
  const dockerParsed = parseDockerEnvFile(text);
  const dockerMap = dockerParsed.entries;
  const shellMap = parseShellAndComposeEnv(text);

  const allKeys = new Set([...dotenvMap.keys(), ...dockerMap.keys(), ...shellMap.keys()]);
  const rows = [];

  for (const key of allKeys) {
    const dNode = dotenvMap.get(key) || null;
    const dDocker = dockerMap.get(key) || null;
    const dShell = shellMap.get(key) || null;

    const vNode = dNode ? dNode.value : null;
    const vDocker = dDocker && !dDocker.invalidExportKey ? dDocker.value : null;
    const vShell = dShell ? dShell.value : null;

    const reasons = [];

    if (dDocker && dDocker.invalidExportKey) {
      reasons.push('EXPORT_PREFIX_BREAKS_DOCKER_ENV_FILE');
    }
    if (dDocker && dDocker.hasTrailingCr) {
      reasons.push('CRLF_TRAILING_CR_IN_DOCKER');
    }
    if (dNode && dNode.quote && vDocker !== null && (vDocker.startsWith('"') || vDocker.startsWith("'"))) {
      reasons.push('QUOTES_LITERAL_IN_DOCKER_ENV_FILE');
    }
    if (
      vNode !== null &&
      vDocker !== null &&
      !vDocker.startsWith('"') &&
      !vDocker.startsWith("'") &&
      vDocker.replace(/\r$/, '').includes('#') &&
      !vNode.includes('#')
    ) {
      reasons.push('INLINE_HASH_TRUNCATED_BY_DOTENV');
    }
    if (dShell && dShell.expandedDollar && vNode !== vShell) {
      reasons.push('DOLLAR_VAR_OR_BCRYPT_CORRUPTED_IN_SHELL_COMPOSE');
    }
    if (dShell && dShell.shellSyntaxHazard) {
      reasons.push(`SHELL_${dShell.shellSyntaxHazard}`);
    }
    if (vNode !== null && vNode.includes('\n') && (vDocker === null || !vDocker.includes('\n'))) {
      reasons.push('MULTILINE_VALUE_BROKEN_IN_DOCKER_ENV_FILE');
    }
    if (
      vNode !== null &&
      vDocker !== null &&
      vDocker.replace(/\r$/, '').trim() === vNode &&
      vDocker.replace(/\r$/, '') !== vNode &&
      reasons.length === 0
    ) {
      reasons.push('TRAILING_WHITESPACE_KEPT_BY_DOCKER');
    }

    const divergent = !(vNode === vDocker && vDocker === vShell) || reasons.length > 0;
    if (divergent && reasons.length === 0) {
      reasons.push('RUNTIME_VALUE_MISMATCH');
    }

    const line = (dNode && dNode.line) || (dDocker && dDocker.line) || (dShell && dShell.line) || 1;

    rows.push({
      key,
      line,
      divergent,
      reasons,
      dotenv: {
        present: vNode !== null,
        byteLength: vNode !== null ? utf8ByteLength(vNode) : null,
        fnv1aHash: vNode !== null ? fnv1aHex(vNode) : null,
        redactedPreview: redactEnvValue(vNode, { key, forceMask }),
      },
      dockerEnvFile: {
        present: vDocker !== null,
        byteLength: vDocker !== null ? utf8ByteLength(vDocker) : null,
        fnv1aHash: vDocker !== null ? fnv1aHex(vDocker) : null,
        redactedPreview:
          vDocker !== null
            ? redactEnvValue(vDocker, { key, forceMask })
            : dDocker && dDocker.invalidExportKey
              ? '(REJECTED: export prefix)'
              : '(unset / broken)',
      },
      shellCompose: {
        present: vShell !== null,
        byteLength: vShell !== null ? utf8ByteLength(vShell) : null,
        fnv1aHash: vShell !== null ? fnv1aHex(vShell) : null,
        redactedPreview:
          vShell !== null
            ? redactEnvValue(vShell, { key, forceMask })
            : dShell && dShell.shellSyntaxHazard
              ? `(ERROR: ${dShell.shellSyntaxHazard})`
              : '(unset)',
      },
    });
  }

  return {
    totalKeys: rows.length,
    divergentCount: rows.filter((r) => r.divergent).length,
    hasCrlf,
    dockerLineAnomalies: dockerParsed.anomalies,
    rows,
  };
}

/**
 * Extracts environment variable references across JS/TS/JSX/TSX/Vue/Svelte/Python/Go/Rust code.
 */
export function extractCodeEnvReferences(codeText = '', sourceLabel = 'code') {
  const text = String(codeText || '').replace(/\r\n/g, '\n');
  if (!text.trim()) return [];
  const refs = new Map();

  function addRef(key, offset, runtime) {
    if (!key || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) return;
    if (key === 'MODE' || key === 'BASE_URL' || key === 'SSR' || key === 'DEV' || key === 'PROD') {
      return;
    }
    const line = text.slice(0, offset).split('\n').length;
    if (!refs.has(key)) {
      refs.set(key, { key, line, file: sourceLabel, runtimes: new Set([runtime]) });
    } else {
      refs.get(key).runtimes.add(runtime);
    }
  }

  const patterns = [
    { re: /\bprocess\.env\.([A-Za-z_][A-Za-z0-9_]*)\b/g, runtime: 'node' },
    { re: /\bprocess\.env\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]/g, runtime: 'node' },
    { re: /\bimport\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)\b/g, runtime: 'vite' },
    { re: /\bDeno\.env\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\)/g, runtime: 'deno' },
    { re: /\bBun\.env\.([A-Za-z_][A-Za-z0-9_]*)\b/g, runtime: 'bun' },
    { re: /\bos\.getenv\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]/g, runtime: 'python' },
    { re: /\bos\.environ(?:\.get)?[\[(]\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]/g, runtime: 'python' },
    { re: /\bos\.Getenv\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)/g, runtime: 'go' },
    { re: /\bstd::env::var\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)/g, runtime: 'rust' },
  ];

  for (const { re, runtime } of patterns) {
    let m;
    while ((m = re.exec(text)) !== null) {
      addRef(m[1], m.index, runtime);
    }
  }

  const destructRe = /(?:const|let|var)\s*\{([^}]+)\}\s*=\s*process\.env\b/g;
  let dm;
  while ((dm = destructRe.exec(text)) !== null) {
    const parts = dm[1].split(',');
    for (const part of parts) {
      const cleaned = part.split('=')[0].split(':')[0].trim();
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(cleaned)) {
        addRef(cleaned, dm.index, 'node');
      }
    }
  }

  return Array.from(refs.values()).map((r) => ({
    key: r.key,
    line: r.line,
    file: r.file,
    runtimes: Array.from(r.runtimes),
  }));
}

/**
 * Tool 2 core: Frontend Bundle Secret-Prefix Detector (`detectClientBundleLeaks`).
 */
export function detectClientBundleLeaks(rawEnvText = '', codeText = '', options = {}) {
  const envLabel = options.envSourceLabel || '.env';
  const codeRefsInput = Array.isArray(options.preExtractedCodeRefs)
    ? options.preExtractedCodeRefs
    : extractCodeEnvReferences(codeText, options.codeSourceLabel || 'code');

  const dotenvMap = parseDotenvNode(rawEnvText);
  const dockerMap = parseDockerEnvFile(rawEnvText).entries;
  const candidateKeys = new Map();

  for (const [k, v] of dotenvMap.entries()) {
    candidateKeys.set(k, { value: v.value, line: v.line, source: envLabel });
  }
  for (const [k, v] of dockerMap.entries()) {
    if (!candidateKeys.has(k) && v.value !== null) {
      candidateKeys.set(k, { value: v.value.replace(/^['"]|['"]$/g, ''), line: v.line, source: envLabel });
    }
  }
  for (const ref of codeRefsInput) {
    if (!candidateKeys.has(ref.key)) {
      candidateKeys.set(ref.key, { value: '', line: ref.line, source: ref.file || 'code' });
    }
  }

  const leaks = [];

  for (const [key, meta] of candidateKeys.entries()) {
    const matchedPrefix = CLIENT_BUNDLE_PREFIXES.find((p) => key.startsWith(p.prefix));
    if (!matchedPrefix) continue;

    const val = String(meta.value || '').trim();
    const suffix = key.slice(matchedPrefix.prefix.length);
    const jwtInfo = inspectJwtRolePayload(val);
    const reasons = [];
    let severity = null;

    if (jwtInfo && jwtInfo.role && /^(?:service_role|supabase_admin|admin|postgres)$/i.test(jwtInfo.role)) {
      severity = 'CRITICAL';
      reasons.push(`JWT payload contains privileged role="${jwtInfo.role}" bypassing Row-Level Security (RLS)`);
    }

    if (/^(?:sk_live_|rk_live_|sk-proj-|sk-ant-|whsec_|ghp_|github_pat_|xoxb-|AKIA[0-9A-Z]{12,})/.test(val)) {
      severity = 'CRITICAL';
      reasons.push('Server-only live API secret prefix embedded inside public client variable');
    } else if (/^(?:sk_test_|rk_test_)/.test(val)) {
      severity = severity || 'CRITICAL';
      reasons.push('Stripe secret key (sk_test_ / rk_test_) exposed under browser-accessible prefix');
    }

    if (/^(?:postgres(?:ql)?:\/\/|mysql:\/\/|mongodb(?:\+srv)?:\/\/|redis(?:s)?:\/\/|amqp:\/\/)/i.test(val)) {
      severity = 'CRITICAL';
      reasons.push('Direct database/broker connection URI exposed to public browser bundle');
    }

    if (/BEGIN [A-Z ]*PRIVATE KEY/.test(val)) {
      severity = 'CRITICAL';
      reasons.push('Asymmetric PEM private key block exposed under client bundle prefix');
    }

    const isExplicitlySafePublic =
      SAFE_PUBLIC_KEY_HINTS.test(key) &&
      !(jwtInfo && jwtInfo.role === 'service_role') &&
      !/^(?:sk_|rk_|whsec_)/.test(val);

    if (!isExplicitlySafePublic) {
      if (SENSITIVE_KEY_NAME_RE.test(suffix)) {
        severity = 'CRITICAL';
        reasons.push(`Variable name "${key}" matches server-only credential pattern under ${matchedPrefix.prefix}*`);
      } else if (GENERIC_API_KEY_NAME_RE.test(suffix) && !/^pk_(?:live|test)_/.test(val)) {
        severity = severity || 'HIGH';
        reasons.push(`Generic key/token "${key}" under ${matchedPrefix.prefix}* compiles directly into client JS`);
      }
    }

    if (
      !isExplicitlySafePublic &&
      val.length >= 24 &&
      !/^https?:\/\//i.test(val) &&
      !/^pk_(?:live|test)_/.test(val) &&
      !(jwtInfo && jwtInfo.role === 'anon')
    ) {
      const entropy = computeShannonEntropy(val);
      if (entropy >= 4.15) {
        severity = severity || 'HIGH';
        reasons.push(`High-entropy secret token (${entropy} bits/char, len ${val.length}) exposed to client bundle`);
      }
    }

    if (severity) {
      const suggestedServerKey = suffix || `SERVER_${key}`;
      leaks.push({
        key,
        line: meta.line,
        source: meta.source,
        prefix: matchedPrefix.prefix,
        framework: matchedPrefix.framework,
        severity,
        redactedPreview: val ? redactEnvValue(val, { key, forceMask: true }) : '(referenced in code)',
        reasons,
        suggestedServerKey,
        remediation: `Rename "${key}" -> "${suggestedServerKey}" (remove ${matchedPrefix.prefix}), access only in Server Actions / backend routes, and rotate this credential immediately.`,
      });
    }
  }

  return leaks;
}

/**
 * Deterministic `docker-compose.yml` parser.
 */
export function parseDockerComposeConfig(composeText = '') {
  const text = String(composeText || '').replace(/\r\n/g, '\n');
  const lines = text.split('\n');

  const envVarsInCompose = new Map();
  const hostPorts = [];
  const dollarHazards = [];

  function recordComposeVar(key, service, meta = {}) {
    if (!key || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) return;
    if (!envVarsInCompose.has(key)) {
      envVarsInCompose.set(key, {
        key,
        services: new Set(),
        assignedInEnvironment: false,
        passthroughWithoutValue: false,
        interpolatedInYaml: false,
        hasFallbackDefault: false,
        hasRequiredGuard: false,
        firstLine: meta.line || 1,
      });
    }
    const entry = envVarsInCompose.get(key);
    if (service) entry.services.add(service);
    if (meta.assignedInEnvironment) entry.assignedInEnvironment = true;
    if (meta.passthroughWithoutValue) entry.passthroughWithoutValue = true;
    if (meta.interpolatedInYaml) entry.interpolatedInYaml = true;
    if (meta.hasFallbackDefault) entry.hasFallbackDefault = true;
    if (meta.hasRequiredGuard) entry.hasRequiredGuard = true;
  }

  let inServices = false;
  let servicesIndent = -1;
  let currentService = null;
  let serviceIndent = -1;
  let currentSection = null;
  let sectionIndent = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    const withoutComment = rawLine.replace(/\s+#.*$/, '').replace(/^\s*#.*$/, '');
    if (!withoutComment.trim()) continue;

    const indent = withoutComment.match(/^\s*/)[0].length;
    const trimmed = withoutComment.trim();

    if (indent === 0 && /^services\s*:/.test(trimmed)) {
      inServices = true;
      servicesIndent = 0;
      currentService = null;
      currentSection = null;
      continue;
    }
    if (indent === 0 && /^[A-Za-z0-9_-]+\s*:/.test(trimmed) && !/^services\s*:/.test(trimmed)) {
      inServices = false;
      currentService = null;
      currentSection = null;
    }

    if (inServices) {
      if (
        (serviceIndent === -1 || indent === serviceIndent) &&
        indent > servicesIndent &&
        /^[A-Za-z0-9_.-]+\s*:\s*$/.test(trimmed)
      ) {
        currentService = trimmed.replace(/:\s*$/, '').trim();
        serviceIndent = indent;
        currentSection = null;
        sectionIndent = -1;
      } else if (currentService && indent > serviceIndent) {
        if (
          (sectionIndent === -1 || indent <= sectionIndent) &&
          /^(environment|ports|env_file|image|command|volumes|labels|healthcheck|build|depends_on|networks)\s*:/.test(
            trimmed
          )
        ) {
          currentSection = trimmed.split(':')[0].trim();
          sectionIndent = indent;
        } else if (currentSection === 'environment' && indent > sectionIndent) {
          if (trimmed.startsWith('- ')) {
            const item = trimmed.slice(2).trim().replace(/^['"]|['"]$/g, '');
            const eq = item.indexOf('=');
            if (eq === -1) {
              recordComposeVar(item, currentService, { passthroughWithoutValue: true, line: lineNo });
            } else {
              const k = item.slice(0, eq).trim();
              const rhsVal = item.slice(eq + 1).trim().replace(/^['"]|['"]$/g, '');
              const isPureSelfOrBareInterp = /^\$(?:\{[A-Za-z_][A-Za-z0-9_]*(?::\?[^}]*|\?[^}]*)?\}|[A-Za-z_][A-Za-z0-9_]*)$/.test(rhsVal);
              recordComposeVar(k, currentService, {
                assignedInEnvironment: rhsVal.length > 0 && !isPureSelfOrBareInterp,
                passthroughWithoutValue: rhsVal.length === 0 || isPureSelfOrBareInterp,
                line: lineNo,
              });
            }
          } else {
            const kv = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$/);
            if (kv) {
              const k = kv[1];
              const rhs = kv[2].trim().replace(/^['"]|['"]$/g, '');
              const isPureSelfOrBareInterp = /^\$(?:\{[A-Za-z_][A-Za-z0-9_]*(?::\?[^}]*|\?[^}]*)?\}|[A-Za-z_][A-Za-z0-9_]*)$/.test(rhs);
              if (rhs === '' || rhs === '~' || rhs === 'null' || isPureSelfOrBareInterp) {
                recordComposeVar(k, currentService, { passthroughWithoutValue: true, line: lineNo });
              } else {
                recordComposeVar(k, currentService, { assignedInEnvironment: true, line: lineNo });
              }
            }
          }
        } else if (currentSection === 'ports' && indent > sectionIndent && trimmed.startsWith('-')) {
          const portSpec = trimmed.replace(/^-\s*/, '').trim().replace(/^['"]|['"]$/g, '');
          const portClean = portSpec.split('/')[0];
          const segs = portClean.split(':');
          let hostIp = '0.0.0.0';
          let hostPortStr = null;
          let containerPortStr = null;
          if (segs.length === 2) {
            hostPortStr = segs[0];
            containerPortStr = segs[1];
          } else if (segs.length === 3) {
            hostIp = segs[0] || '0.0.0.0';
            hostPortStr = segs[1];
            containerPortStr = segs[2];
          }
          if (hostPortStr) {
            const numericHostPort = /^\d+$/.test(hostPortStr) ? Number(hostPortStr) : hostPortStr;
            const numericContainerPort = /^\d+$/.test(containerPortStr) ? Number(containerPortStr) : containerPortStr;
            hostPorts.push({
              service: currentService,
              hostIp,
              hostPort: numericHostPort,
              containerPort: numericContainerPort,
              line: lineNo,
              raw: portSpec,
            });
          }
        }
      }
    }

    const interpRe = /\$\$|\$\{([^}]+)\}|\$([A-Za-z0-9_]+)/g;
    let recordedLineDollarHazard = false;
    let m;
    while ((m = interpRe.exec(withoutComment)) !== null) {
      if (m[0] === '$$') continue;
      if (m[1] !== undefined) {
        const expr = m[1];
        const parsedExpr = expr.match(/^([A-Za-z_][A-Za-z0-9_]*)(?:(:-|-|:\?|\?)(.*))?$/);
        if (parsedExpr) {
          const vName = parsedExpr[1];
          const op = parsedExpr[2] || '';
          recordComposeVar(vName, currentService || 'compose', {
            interpolatedInYaml: true,
            hasFallbackDefault: op === ':-' || op === '-',
            hasRequiredGuard: op === ':?' || op === '?',
            line: lineNo,
          });
        }
      } else if (m[2] !== undefined) {
        const bare = m[2];
        if (/^\d/.test(bare) || /^(?:2a|2b|2y|argon2)/i.test(bare)) {
          if (!recordedLineDollarHazard) {
            recordedLineDollarHazard = true;
            dollarHazards.push({
              service: currentService || 'compose',
              line: lineNo,
              detail: 'Unescaped "$" in docker-compose YAML triggers variable interpolation; escape literal "$" as "$$".',
            });
          }
        } else {
          recordComposeVar(bare, currentService || 'compose', { interpolatedInYaml: true, line: lineNo });
        }
      }
    }
  }

  const portByNumber = new Map();
  const portCollisions = [];
  const exposedDbPorts = [];

  for (const p of hostPorts) {
    const portKey = String(p.hostPort);
    if (!portByNumber.has(portKey)) portByNumber.set(portKey, []);
    portByNumber.get(portKey).push(p);

    if (
      typeof p.containerPort === 'number' &&
      DB_SENSITIVE_PORTS.has(p.containerPort) &&
      (p.hostIp === '0.0.0.0' || p.hostIp === '')
    ) {
      exposedDbPorts.push({
        service: p.service,
        hostPort: p.hostPort,
        containerPort: p.containerPort,
        line: p.line,
        detail: `Service "${p.service}" binds database/cache port ${p.hostPort}:${p.containerPort} on 0.0.0.0 instead of loopback.`,
      });
    }
  }

  for (const [portKey, bindings] of portByNumber.entries()) {
    if (bindings.length > 1) {
      const hasOverlap =
        bindings.some((b) => b.hostIp === '0.0.0.0') || new Set(bindings.map((b) => b.hostIp)).size < bindings.length;
      if (hasOverlap) {
        portCollisions.push({
          hostPort: portKey,
          services: bindings.map((b) => b.service),
          lines: bindings.map((b) => b.line),
          detail: `Host port ${portKey} is bound simultaneously by [${bindings.map((b) => `${b.service} (line ${b.line})`).join(', ')}].`,
        });
      }
    }
  }

  return {
    variables: envVarsInCompose,
    hostPorts,
    portCollisions,
    exposedDbPorts,
    dollarHazards,
  };
}

function inferSafePlaceholder(key, rawSampleVal = '') {
  const upper = key.toUpperCase();
  const sample = String(rawSampleVal || '').trim();

  if (upper === 'NODE_ENV') return 'production';
  if (upper.endsWith('_PORT') || upper === 'PORT') {
    return /^\d+$/.test(sample) ? sample : '3000';
  }
  if (/^(?:POSTGRES_URL|DATABASE_URL|DIRECT_URL)$/i.test(key)) {
    return 'postgresql://app_user:<CHANGE_ME_DB_PASSWORD>@postgres:5432/app_prod?schema=public';
  }
  if (/REDIS_URL/i.test(key)) {
    return 'redis://default:<CHANGE_ME_REDIS_PASSWORD>@redis:6379/0';
  }
  if (/(?:URL|ORIGIN|ENDPOINT|ISSUER|HOST)/i.test(key) && /^https?:\/\//i.test(sample)) {
    return 'https://app.example.com';
  }
  if (/STRIPE_PUBLISHABLE_KEY/i.test(key) || /^pk_/.test(sample)) {
    return 'pk_live_REPLACE_WITH_PUBLISHABLE_KEY';
  }
  if (/STRIPE_SECRET/i.test(key)) {
    return 'sk_live_PLACEHOLDER_REPLACE_ME';
  }
  if (/WEBHOOK_SECRET/i.test(key)) {
    return 'whsec_REPLACE_WITH_WEBHOOK_SECRET';
  }
  if (/SUPABASE_ANON_KEY/i.test(key)) {
    return '<SUPABASE_PUBLIC_ANON_JWT>';
  }
  if (SENSITIVE_KEY_NAME_RE.test(key) || GENERIC_API_KEY_NAME_RE.test(key)) {
    return `<REQUIRED_SECRET_${upper}>`;
  }
  if (/^(?:true|false)$/i.test(sample)) {
    return sample.toLowerCase();
  }
  if (/^\d{1,5}$/.test(sample)) {
    return sample;
  }
  return `<SET_${upper}>`;
}

export function generateSanitizedEnvExample({ allKeys, envNodeMap = new Map(), exampleMap = new Map(), clientLeakByKey = new Map() }) {
  const lines = [
    '# Auto-generated by envguard-mcp (0 secrets included)',
    '# Safe to commit to Git — copy to .env and inject production secrets via Vault / CI.',
    '',
  ];

  const publicKeys = [];
  const serverKeys = [];
  const renamedClientLeakKeys = [];

  for (const key of allKeys) {
    if (clientLeakByKey && clientLeakByKey.has(key)) {
      const leak = clientLeakByKey.get(key);
      renamedClientLeakKeys.push({ from: key, to: leak.suggestedServerKey });
      serverKeys.push({
        key: leak.suggestedServerKey,
        comment: `# SECURITY FIX: Renamed from ${key} so secret is NOT compiled into client bundle`,
      });
      continue;
    }
    const isClient = CLIENT_BUNDLE_PREFIXES.some((p) => key.startsWith(p.prefix));
    if (isClient) publicKeys.push({ key, comment: null });
    else serverKeys.push({ key, comment: null });
  }

  if (publicKeys.length > 0) {
    lines.push('# --- Public Browser / Client Variables (Safe Non-Secret Only) ---');
    for (const item of publicKeys) {
      const rawHint = envNodeMap.get(item.key)?.value ?? exampleMap.get(item.key)?.value ?? '';
      lines.push(`${item.key}=${inferSafePlaceholder(item.key, rawHint)}`);
    }
    lines.push('');
  }

  if (serverKeys.length > 0) {
    lines.push('# --- Server-Only & Container Runtime Variables ---');
    const seen = new Set();
    for (const item of serverKeys) {
      if (seen.has(item.key)) continue;
      seen.add(item.key);
      if (item.comment) lines.push(item.comment);
      const rawHint = envNodeMap.get(item.key)?.value ?? exampleMap.get(item.key)?.value ?? '';
      lines.push(`${item.key}=${inferSafePlaceholder(item.key, rawHint)}`);
    }
  }

  return {
    sanitizedEnvExample: `${lines.join('\n').trim()}\n`,
    renamedClientLeakKeys,
  };
}

export function generateEscapedDockerAndComposeFix({ parserComparison, composeParsed, driftMatrix, clientLeaks }) {
  const out = [];
  out.push('# 1. Docker `--env-file` & Node `dotenv` Harmonized Rules (LF, unquoted, no inline `#`)');

  const divergentRows = parserComparison.rows.filter((r) => r.divergent);
  if (divergentRows.length === 0) {
    out.push('# [OK] All inspected .env assignments parse identically across dotenv, docker --env-file, and POSIX sh.');
  } else {
    for (const r of divergentRows) {
      out.push(`# Fix ${r.key} (${r.reasons.join(', ')}):`);
      out.push(`${r.key}=<SET_UNQUOTED_VALUE_WITHOUT_INLINE_COMMENTS_AND_USE_LF>`);
    }
  }

  out.push('');
  out.push('# 2. Hardened `docker-compose.yml` Guardrails (Fail-Fast `:?`, Loopback DB Ports & `$$` Escaping)');
  out.push('services:');
  out.push('  app:');
  out.push('    environment:');

  const requiredServerVars = driftMatrix
    .filter((d) => !CLIENT_BUNDLE_PREFIXES.some((p) => d.key.startsWith(p.prefix)))
    .slice(0, 12);

  if (requiredServerVars.length === 0 && clientLeaks.length === 0) {
    out.push('      NODE_ENV: production');
  } else {
    for (const leak of clientLeaks) {
      out.push(`      ${leak.suggestedServerKey}: "\${${leak.suggestedServerKey}:?Missing server secret ${leak.suggestedServerKey}}"`);
    }
    for (const item of requiredServerVars) {
      if (clientLeaks.some((l) => l.suggestedServerKey === item.key || l.key === item.key)) continue;
      out.push(`      ${item.key}: "\${${item.key}:?Missing required variable ${item.key}}"`);
    }
  }

  if (composeParsed.exposedDbPorts.length > 0 || composeParsed.portCollisions.length > 0) {
    out.push('');
    out.push('  # Loopback-only database/cache ports + deduplicated host bindings:');
    let nextPortOffset = 0;
    const usedPorts = new Set();
    for (const p of composeParsed.hostPorts) {
      let safeHostPort = p.hostPort;
      while (usedPorts.has(String(safeHostPort)) && typeof safeHostPort === 'number') {
        nextPortOffset += 1;
        safeHostPort = p.hostPort + nextPortOffset;
      }
      usedPorts.add(String(safeHostPort));
      const isDb = typeof p.containerPort === 'number' && DB_SENSITIVE_PORTS.has(p.containerPort);
      const bindTarget = isDb ? 'loopback-ip' : (p.hostIp === '0.0.0.0' ? '0.0.0.0' : p.hostIp);
      out.push(`  # ${p.service}: bind on ${bindTarget}:${safeHostPort}:${p.containerPort}`);
    }
  }

  return `${out.join('\n')}\n`;
}

/**
 * Tool 3 core: Full 4-Way Cross-Drift, Parser Divergence & Bundle Leak Auditor (`auditEnvEcosystem`).
 */
export function auditEnvEcosystem(input = {}) {
  const envText = String(input.envText || '');
  const envExampleText = String(input.envExampleText || '');
  const composeText = String(input.composeText || '');
  const codeText = String(input.codeText || '');
  const targetEnv = input.targetEnv || 'production';

  const parserComparison = compareEnvParsers(envText, { forceMask: true });
  const exampleMap = parseDotenvNode(envExampleText);
  const composeParsed = parseDockerComposeConfig(composeText);
  const codeRefs = Array.isArray(input.preExtractedCodeRefs)
    ? input.preExtractedCodeRefs
    : extractCodeEnvReferences(codeText, input.codeSourceLabel || 'code');
  const clientLeaks = detectClientBundleLeaks(envText, codeText, {
    envSourceLabel: input.envSourceLabel || '.env',
    preExtractedCodeRefs: codeRefs,
  });

  const envNodeMap = parseDotenvNode(envText);
  const parserRowByKey = new Map(parserComparison.rows.map((r) => [r.key, r]));
  const codeRefByKey = new Map();
  for (const r of codeRefs) {
    if (!codeRefByKey.has(r.key)) codeRefByKey.set(r.key, r);
  }
  const clientLeakByKey = new Map(clientLeaks.map((l) => [l.key, l]));

  const findings = [];

  for (const leak of clientLeaks) {
    findings.push({
      id: 'CLIENT_BUNDLE_SECRET_LEAK',
      severity: leak.severity,
      key: leak.key,
      file: leak.source,
      line: leak.line,
      title: `${leak.framework} Secret Exposure: ${leak.key}`,
      detail: leak.reasons.join('; '),
      remediation: leak.remediation,
    });
  }

  for (const row of parserComparison.rows) {
    if (!row.divergent) continue;
    const isHigh = row.reasons.some(
      (r) =>
        r === 'INLINE_HASH_TRUNCATED_BY_DOTENV' ||
        r === 'QUOTES_LITERAL_IN_DOCKER_ENV_FILE' ||
        r === 'DOLLAR_VAR_OR_BCRYPT_CORRUPTED_IN_SHELL_COMPOSE' ||
        r === 'CRLF_TRAILING_CR_IN_DOCKER' ||
        r === 'EXPORT_PREFIX_BREAKS_DOCKER_ENV_FILE' ||
        r === 'MULTILINE_VALUE_BROKEN_IN_DOCKER_ENV_FILE'
    );
    findings.push({
      id: 'RUNTIME_PARSER_DIVERGENCE',
      severity: isHigh ? 'HIGH' : 'MEDIUM',
      key: row.key,
      file: input.envSourceLabel || '.env',
      line: row.line,
      title: `Parser Divergence on ${row.key} (${row.reasons.join(', ')})`,
      detail: `dotenv=${row.dotenv.redactedPreview} vs docker=${row.dockerEnvFile.redactedPreview} vs sh/compose=${row.shellCompose.redactedPreview}`,
      remediation:
        'Strip quotes & inline comments for Docker --env-file compatibility, use LF line endings, and escape literal "$" as "$$" in Compose.',
    });
  }

  if (targetEnv === 'production') {
    for (const [key, entry] of envNodeMap.entries()) {
      const val = String(entry.value || '').trim();
      if (!val) continue;

      if (/^(?:sk_test_|pk_test_|rk_test_|whsec_test_)/i.test(val) || /\bsandbox\b/i.test(val)) {
        findings.push({
          id: 'PROD_TEST_KEY_LEFT_IN_CONFIG',
          severity: 'CRITICAL',
          key,
          file: input.envSourceLabel || '.env',
          line: entry.line,
          title: `Sandbox / Test Credential Left in Production: ${key}`,
          detail: `Value ${redactEnvValue(val, { key, forceMask: true })} uses a test/sandbox credential in production mode.`,
          remediation: `Replace ${key} with a live production credential injected via secret manager or CI secret.`,
        });
      }

      if (/(?:^|\/\/)(?:localhost|127\.0\.0\.1|0\.0\.0\.0|host\.docker\.internal)(?::\d+|\/|$)/i.test(val)) {
        findings.push({
          id: 'PROD_LOCALHOST_ENDPOINT',
          severity: 'HIGH',
          key,
          file: input.envSourceLabel || '.env',
          line: entry.line,
          title: `Loopback / Localhost Address in Production Config: ${key}`,
          detail: `${key} points to a local loopback endpoint in production (${redactEnvValue(val, { key, forceMask: true })}).`,
          remediation: `Use the production HTTPS domain or internal Docker service hostname.`,
        });
      }

      if (WEAK_PLACEHOLDER_VALUES.has(val.toLowerCase())) {
        findings.push({
          id: 'PROD_WEAK_DEFAULT_SECRET',
          severity: 'CRITICAL',
          key,
          file: input.envSourceLabel || '.env',
          line: entry.line,
          title: `Default / Weak Placeholder Secret in Production: ${key}`,
          detail: `${key} is set to a known weak placeholder value.`,
          remediation: `Generate a >=32-byte CSPRNG secret before deploying.`,
        });
      }

      if (key === 'NODE_TLS_REJECT_UNAUTHORIZED' && val === '0') {
        findings.push({
          id: 'PROD_TLS_VERIFICATION_DISABLED',
          severity: 'CRITICAL',
          key,
          file: input.envSourceLabel || '.env',
          line: entry.line,
          title: `TLS Certificate Verification Disabled (NODE_TLS_REJECT_UNAUTHORIZED=0)`,
          detail: `Disables outbound HTTPS certificate checks across the Node.js process.`,
          remediation: `Remove NODE_TLS_REJECT_UNAUTHORIZED=0 and configure NODE_EXTRA_CA_CERTS.`,
        });
      }
    }
  }

  for (const col of composeParsed.portCollisions) {
    findings.push({
      id: 'COMPOSE_HOST_PORT_COLLISION',
      severity: 'CRITICAL',
      key: `ports:${col.hostPort}`,
      file: input.composeSourceLabel || 'docker-compose.yml',
      line: col.lines[0],
      title: `Docker Host Port Collision on :${col.hostPort}`,
      detail: col.detail,
      remediation: `Assign distinct host ports per service or keep internal services on Docker networks without ports.`,
    });
  }

  for (const expPort of composeParsed.exposedDbPorts) {
    findings.push({
      id: 'COMPOSE_PUBLIC_DB_PORT_BINDING',
      severity: 'HIGH',
      key: `${expPort.service}:${expPort.hostPort}`,
      file: input.composeSourceLabel || 'docker-compose.yml',
      line: expPort.line,
      title: `Database/Cache Port Bound to 0.0.0.0 (${expPort.service} -> :${expPort.hostPort})`,
      detail: expPort.detail,
      remediation: `Bind database/cache ports to loopback only or remove host port mappings.`,
    });
  }

  for (const dh of composeParsed.dollarHazards) {
    findings.push({
      id: 'COMPOSE_UNESCAPED_DOLLAR',
      severity: 'HIGH',
      key: `${dh.service}:L${dh.line}`,
      file: input.composeSourceLabel || 'docker-compose.yml',
      line: dh.line,
      title: `Unescaped "$" in docker-compose.yml (${dh.service} line ${dh.line})`,
      detail: dh.detail,
      remediation: `Double literal dollar signs ("$" -> "$$") inside docker-compose.yml.`,
    });
  }

  const allVarKeys = new Set([
    ...envNodeMap.keys(),
    ...exampleMap.keys(),
    ...composeParsed.variables.keys(),
    ...codeRefByKey.keys(),
  ]);

  const hasEnvSource = envText.trim().length > 0;
  const hasExampleSource = envExampleText.trim().length > 0;
  const hasComposeSource = composeText.trim().length > 0;
  const hasCodeSource = codeRefs.length > 0 || codeText.trim().length > 0;

  const driftMatrix = [];

  for (const key of Array.from(allVarKeys).sort()) {
    const inEnv = envNodeMap.has(key) && String(envNodeMap.get(key).value ?? '') !== '';
    const definedEmptyInEnv = envNodeMap.has(key) && String(envNodeMap.get(key).value ?? '') === '';
    const inExample = exampleMap.has(key);
    const compMeta = composeParsed.variables.get(key) || null;
    const inCompose = Boolean(compMeta);
    const codeMeta = codeRefByKey.get(key) || null;
    const inCode = Boolean(codeMeta);

    const statusTags = [];
    if (clientLeakByKey.has(key)) statusTags.push('CLIENT_LEAK');
    if (parserRowByKey.has(key) && parserRowByKey.get(key).divergent) statusTags.push('PARSER_DIVERGENCE');

    if (hasEnvSource && !inEnv) {
      const coveredByComposeDefault = Boolean(compMeta && (compMeta.hasFallbackDefault || compMeta.assignedInEnvironment));
      if ((inCode || inExample || (compMeta && !coveredByComposeDefault)) && key !== 'NODE_ENV') {
        statusTags.push(definedEmptyInEnv ? 'EMPTY_IN_ENV' : 'MISSING_IN_ENV');
        findings.push({
          id: 'DRIFT_MISSING_IN_ENV',
          severity: inCode || (compMeta && !compMeta.hasFallbackDefault) ? 'HIGH' : 'MEDIUM',
          key,
          file: (codeMeta && codeMeta.file) || input.composeSourceLabel || '.env.example',
          line: (codeMeta && codeMeta.line) || (compMeta && compMeta.firstLine) || 1,
          title: `Missing Required Variable in .env: ${key}`,
          detail: `Referenced in [${[
            inExample ? '.env.example' : null,
            inCompose ? `docker-compose (${Array.from(compMeta.services).join(',')})` : null,
            inCode ? `${codeMeta.file}:${codeMeta.line}` : null,
          ]
            .filter(Boolean)
            .join(' + ')}], but ${definedEmptyInEnv ? 'empty' : 'absent'} in .env.`,
          remediation: `Define ${key} in runtime environment secrets before starting containers.`,
        });
      }
    }

    if (
      hasComposeSource &&
      compMeta &&
      (compMeta.passthroughWithoutValue || (compMeta.interpolatedInYaml && !compMeta.hasFallbackDefault)) &&
      hasEnvSource &&
      !inEnv
    ) {
      if (!statusTags.includes('COMPOSE_UNSET_PASSTHROUGH')) {
        statusTags.push('COMPOSE_UNSET_PASSTHROUGH');
      }
    }

    if (hasExampleSource && (inEnv || inCode || inCompose) && !inExample && key !== 'NODE_ENV') {
      statusTags.push('UNDOCUMENTED_IN_EXAMPLE');
      findings.push({
        id: 'DRIFT_UNDOCUMENTED_IN_EXAMPLE',
        severity: 'LOW',
        key,
        file: (codeMeta && codeMeta.file) || (inCompose ? input.composeSourceLabel || 'docker-compose.yml' : input.envSourceLabel || '.env'),
        line: (codeMeta && codeMeta.line) || (compMeta && compMeta.firstLine) || (envNodeMap.get(key) && envNodeMap.get(key).line) || 1,
        title: `Undocumented Variable Missing from .env.example: ${key}`,
        detail: `Referenced in ${inCode ? codeMeta.file : inCompose ? 'docker-compose' : '.env'} but missing in .env.example.`,
        remediation: `Add a sanitized placeholder entry for ${key} to .env.example.`,
      });
    }

    if (inEnv && (hasCodeSource || hasComposeSource) && !inCode && !inCompose && !inExample) {
      statusTags.push('ORPHAN_UNREFERENCED');
    }

    if (statusTags.length === 0) statusTags.push('SYNCED');

    driftMatrix.push({
      key,
      inEnv,
      definedEmptyInEnv,
      inExample,
      inCompose,
      inCode,
      composeServices: compMeta ? Array.from(compMeta.services) : [],
      codeFile: codeMeta ? codeMeta.file : null,
      codeLine: codeMeta ? codeMeta.line : null,
      statusTags,
      redactedPreview: envNodeMap.has(key)
        ? redactEnvValue(envNodeMap.get(key).value, { key, forceMask: true })
        : '(not in .env)',
    });
  }

  const { sanitizedEnvExample, renamedClientLeakKeys } = generateSanitizedEnvExample({
    allKeys: Array.from(allVarKeys).sort(),
    envNodeMap,
    exampleMap,
    clientLeakByKey,
  });

  const escapedComposeSnippet = generateEscapedDockerAndComposeFix({
    parserComparison,
    composeParsed,
    driftMatrix,
    clientLeaks,
  });

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity] += 1;
  }

  const rawPenalty = counts.CRITICAL * 28 + counts.HIGH * 14 + counts.MEDIUM * 6 + counts.LOW * 2;
  const safetyScore = Math.max(0, 100 - rawPenalty);
  const verdict = counts.CRITICAL > 0 ? 'BLOCKED' : counts.HIGH > 0 || counts.MEDIUM > 0 ? 'WARN' : 'READY';

  return {
    targetEnv,
    verdict,
    safetyScore,
    counts,
    totalFindings: findings.length,
    findings,
    clientLeaks,
    parserComparison,
    driftMatrix,
    composeSummary: {
      totalVars: composeParsed.variables.size,
      portCollisions: composeParsed.portCollisions,
      exposedDbPorts: composeParsed.exposedDbPorts,
      dollarHazards: composeParsed.dollarHazards,
    },
    remediation: {
      sanitizedEnvExample,
      escapedComposeSnippet,
      renamedClientLeakKeys,
    },
  };
}

/**
 * Recursively collects source code variable references across directories/files.
 */
export function scanSourcePathsForEnvRefs(codePaths = [], workspaceDir = process.cwd(), ignoreNames = DEFAULT_SCAN_IGNORES) {
  const ignoreSet = ignoreNames instanceof Set ? ignoreNames : new Set(ignoreNames);
  const refs = [];
  const scannedFiles = [];
  const seenFiles = new Set();

  function walk(absPath, explicit) {
    if (!fs.existsSync(absPath)) return;
    const st = fs.statSync(absPath);
    if (st.isDirectory()) {
      const base = path.basename(absPath);
      if (!explicit && ignoreSet.has(base)) return;
      for (const entry of fs.readdirSync(absPath, { withFileTypes: true })) {
        if (ignoreSet.has(entry.name)) continue;
        walk(path.join(absPath, entry.name), false);
      }
      return;
    }
    if (!st.isFile() || seenFiles.has(absPath)) return;
    const ext = path.extname(absPath).toLowerCase();
    if (!explicit && !SOURCE_SCAN_EXTENSIONS.has(ext)) return;
    if (st.size > 1024 * 1024) return;
    seenFiles.add(absPath);
    const rel = path.relative(workspaceDir, absPath).split(path.sep).join('/') || path.basename(absPath);
    scannedFiles.push(rel);
    const content = fs.readFileSync(absPath, 'utf8');
    const extracted = extractCodeEnvReferences(content, rel);
    refs.push(...extracted);
  }

  for (const target of codePaths) {
    walk(path.resolve(workspaceDir, target), true);
  }

  return { refs, scannedFiles };
}

/**
 * Tool 4 helper: Generates zero-secret `.env.example` and escaped `docker-compose` snippet directly.
 */
export function buildSanitizedEnvArtifacts(input = {}) {
  const report = auditEnvEcosystem(input);
  return {
    variableCount: report.driftMatrix.length,
    clientLeakCount: report.clientLeaks.length,
    divergentKeyCount: report.parserComparison.divergentCount,
    renamedClientLeakKeys: report.remediation.renamedClientLeakKeys,
    sanitizedEnvExample: report.remediation.sanitizedEnvExample,
    escapedComposeSnippet: report.remediation.escapedComposeSnippet,
  };
}
