#!/usr/bin/env node
/**
 * envguard-mcp — GitHub Action & Pull-Request CI Runner (`node20`)
 * Catches:
 * 1) NEXT_PUBLIC_ / VITE_ / NUXT_PUBLIC_ / REACT_APP_ / EXPO_PUBLIC_ client-bundle secret leaks
 * 2) 3-runtime .env parser divergences (# truncation, literal quotes, $ bcrypt corruption, CRLF \r)
 * 3) Undocumented source / Docker Compose environment variables missing from .env.example
 * Raw secret values are NEVER printed in ::error annotations, step summaries, or outputs.
 */
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { auditEnvEcosystem, detectClientBundleLeaks, scanSourcePathsForEnvRefs } from '../src/engine.mjs';

function parseBool(val, defaultVal = true) {
  if (val === undefined || val === null || String(val).trim() === '') return defaultVal;
  const s = String(val).trim().toLowerCase();
  if (s === 'true' || s === '1' || s === 'yes') return true;
  if (s === 'false' || s === '0' || s === 'no') return false;
  return defaultVal;
}

function escapeCommandData(str) {
  return String(str ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeCommandProp(str) {
  return escapeCommandData(str).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function formatGitHubError({ file, line = 1, title, message }) {
  const props = [`file=${escapeCommandProp(file || '.env.example')}`, `line=${Math.max(1, Number(line) || 1)}`];
  if (title) props.push(`title=${escapeCommandProp(title)}`);
  return `::error ${props.join(',')}::${escapeCommandData(message)}`;
}

function readActionInput(env, hyphenName, fallback = '') {
  const upperHyphen = `INPUT_${hyphenName.toUpperCase()}`;
  const upperUnderscore = `INPUT_${hyphenName.toUpperCase().replace(/-/g, '_')}`;
  if (env[upperHyphen] !== undefined && env[upperHyphen] !== '') return env[upperHyphen];
  if (env[upperUnderscore] !== undefined && env[upperUnderscore] !== '') return env[upperUnderscore];
  return fallback;
}

function writeGitHubOutput(outputFile, kvMap) {
  if (!outputFile) return;
  const lines = [];
  for (const [k, v] of Object.entries(kvMap)) {
    const str = String(v ?? '');
    if (str.includes('\n')) {
      const delim = 'EOF_ENVGUARD_MCP';
      lines.push(`${k}<<${delim}`, str, delim);
    } else {
      lines.push(`${k}=${str}`);
    }
  }
  fs.appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

function writeStepSummary(summaryFile, summary) {
  if (!summaryFile) return;
  const md = [
    `## EnvGuard Secret Leak & .env Drift Gate (${summary.verdict})`,
    '',
    '| Metric | Value |',
    '| :--- | ---: |',
    `| Safety Score | ${summary.safetyScore}/100 |`,
    `| Client-Bundle Secret Leaks | ${summary.clientLeaksFound} |`,
    `| Undocumented Vars Missing from \`.env.example\` | ${summary.exampleDriftFound} |`,
    `| 3-Runtime \`.env\` Parser Divergences | ${summary.parserDivergencesFound} |`,
    '',
  ];

  if (summary.clientLeaks.length > 0) {
    md.push('### Client-Bundle Secret Exposure Findings');
    md.push('');
    md.push('| File | Line | Variable | Framework | Remediation |');
    md.push('| :--- | ---: | :--- | :--- | :--- |');
    for (const l of summary.clientLeaks) {
      md.push(`| \`${l.source}\` | ${l.line} | \`${l.key}\` | ${l.framework} | Rename to \`${l.suggestedServerKey}\` |`);
    }
    md.push('');
  }

  if (summary.exampleDrift.length > 0) {
    md.push('### Undocumented Environment Variables (Missing in `.env.example`)');
    md.push('');
    md.push('| File | Line | Variable |');
    md.push('| :--- | ---: | :--- |');
    for (const d of summary.exampleDrift) {
      md.push(`| \`${d.file}\` | ${d.line} | \`${d.key}\` |`);
    }
    md.push('');
  }

  fs.appendFileSync(summaryFile, `${md.join('\n')}\n`, 'utf8');
}

function findEnvTemplateFiles(workspaceDir) {
  const found = [];
  if (!fs.existsSync(workspaceDir)) return found;
  for (const entry of fs.readdirSync(workspaceDir, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    if (/^\.env(?:\.[A-Za-z0-9_.-]+)?$/.test(entry.name)) {
      found.push(entry.name);
    }
  }
  return found.sort();
}

export function runGitHubAction({
  argv = process.argv.slice(2),
  env = process.env,
  stdout = process.stdout,
} = {}) {
  let workspaceDir = env.GITHUB_WORKSPACE ? path.resolve(env.GITHUB_WORKSPACE) : process.cwd();
  const inputWs = readActionInput(env, 'workspace', '');
  if (inputWs && inputWs !== '.') {
    workspaceDir = path.resolve(workspaceDir, inputWs);
  }

  let envFileRel = readActionInput(env, 'env-file', '');
  let envExampleRel = readActionInput(env, 'env-example', '.env.example');
  let composeFileRel = readActionInput(env, 'compose-file', '');
  let rawCodePaths = readActionInput(env, 'code-paths', '.');
  let failOnClientLeaks = parseBool(readActionInput(env, 'fail-on-client-leaks', 'true'), true);
  let failOnExampleDrift = parseBool(readActionInput(env, 'fail-on-example-drift', 'true'), true);
  let failOnParserDivergence = parseBool(readActionInput(env, 'fail-on-parser-divergence', 'true'), true);
  let rawIgnore = readActionInput(
    env,
    'ignore',
    'node_modules,.git,dist,build,coverage,.next,.nuxt,vendor,test,tests'
  );
  let jsonOnly = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      stdout.write(
        'Usage: envguard-action [--workspace <dir>] [--env-file <path>] [--env-example <path>] [--compose-file <path>] [--code-paths <p1,p2>] [--no-fail-on-example-drift] [--json]\n'
      );
      return 0;
    }
    if (arg === '--workspace' && argv[i + 1]) workspaceDir = path.resolve(argv[++i]);
    else if (arg === '--env-file' && argv[i + 1]) envFileRel = argv[++i];
    else if (arg === '--env-example' && argv[i + 1]) envExampleRel = argv[++i];
    else if (arg === '--compose-file' && argv[i + 1]) composeFileRel = argv[++i];
    else if (arg === '--code-paths' && argv[i + 1]) rawCodePaths = argv[++i];
    else if (arg === '--ignore' && argv[i + 1]) rawIgnore = argv[++i];
    else if (arg === '--no-fail-on-client-leaks') failOnClientLeaks = false;
    else if (arg === '--no-fail-on-example-drift') failOnExampleDrift = false;
    else if (arg === '--no-fail-on-parser-divergence') failOnParserDivergence = false;
    else if (arg === '--json') jsonOnly = true;
  }

  const ignoreSet = new Set(
    String(rawIgnore)
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );
  const codePathList = String(rawCodePaths)
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const { refs: codeRefs, scannedFiles } = scanSourcePathsForEnvRefs(
    codePathList.length > 0 ? codePathList : ['.'],
    workspaceDir,
    ignoreSet
  );

  let envText = '';
  let envSourceLabel = envFileRel || '.env';
  if (envFileRel) {
    const p = path.resolve(workspaceDir, envFileRel);
    if (fs.existsSync(p) && fs.statSync(p).isFile()) {
      envText = fs.readFileSync(p, 'utf8');
      envSourceLabel = path.relative(workspaceDir, p).split(path.sep).join('/');
    }
  } else if (fs.existsSync(path.join(workspaceDir, '.env')) && fs.statSync(path.join(workspaceDir, '.env')).isFile()) {
    envText = fs.readFileSync(path.join(workspaceDir, '.env'), 'utf8');
    envSourceLabel = '.env';
  }

  let envExampleText = '';
  const envExampleAbs = path.resolve(workspaceDir, envExampleRel);
  const hasExampleFile = fs.existsSync(envExampleAbs) && fs.statSync(envExampleAbs).isFile();
  if (hasExampleFile) {
    envExampleText = fs.readFileSync(envExampleAbs, 'utf8');
  }

  let composeText = '';
  let composeSourceLabel = 'docker-compose.yml';
  if (composeFileRel) {
    const p = path.resolve(workspaceDir, composeFileRel);
    if (fs.existsSync(p) && fs.statSync(p).isFile()) {
      composeText = fs.readFileSync(p, 'utf8');
      composeSourceLabel = path.relative(workspaceDir, p).split(path.sep).join('/');
    }
  } else {
    for (const candidate of ['docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml']) {
      const p = path.join(workspaceDir, candidate);
      if (fs.existsSync(p) && fs.statSync(p).isFile()) {
        composeText = fs.readFileSync(p, 'utf8');
        composeSourceLabel = candidate;
        break;
      }
    }
  }

  const audit = auditEnvEcosystem({
    envText,
    envSourceLabel,
    envExampleText,
    composeText,
    composeSourceLabel,
    preExtractedCodeRefs: codeRefs,
    targetEnv: 'production',
  });

  // Also scan any tracked .env.* files (such as .env.example, .env.production, .env.staging) for accidental NEXT_PUBLIC_/VITE_ leaks
  const allClientLeaks = [...audit.clientLeaks];
  const seenLeakKeySource = new Set(allClientLeaks.map((l) => `${l.source}:${l.key}`));

  for (const envName of findEnvTemplateFiles(workspaceDir)) {
    if (envName === envSourceLabel) continue;
    const content = fs.readFileSync(path.join(workspaceDir, envName), 'utf8');
    const extraLeaks = detectClientBundleLeaks(content, '', {
      envSourceLabel: envName,
      preExtractedCodeRefs: [],
    });
    for (const leak of extraLeaks) {
      const id = `${leak.source}:${leak.key}`;
      if (!seenLeakKeySource.has(id)) {
        seenLeakKeySource.add(id);
        allClientLeaks.push(leak);
      }
    }
  }

  const exampleDrift = audit.findings.filter((f) => f.id === 'DRIFT_UNDOCUMENTED_IN_EXAMPLE');
  const parserDivergences = audit.findings.filter((f) => f.id === 'RUNTIME_PARSER_DIVERGENCE');

  const annotations = [];

  for (const leak of allClientLeaks) {
    annotations.push(
      formatGitHubError({
        file: leak.source,
        line: leak.line,
        title: `Client-Bundle Secret Leak (${leak.key})`,
        message: `${leak.framework} exposes "${leak.key}" in public client JS (${leak.reasons.join('; ')}). ${leak.remediation}`,
      })
    );
  }

  for (const div of parserDivergences) {
    annotations.push(
      formatGitHubError({
        file: div.file || envSourceLabel,
        line: div.line,
        title: `3-Runtime .env Parser Divergence (${div.key})`,
        message: `${div.title}. ${div.remediation}`,
      })
    );
  }

  for (const drift of exampleDrift) {
    annotations.push(
      formatGitHubError({
        file: drift.file || envExampleRel,
        line: drift.line,
        title: `Missing in .env.example (${drift.key})`,
        message: `${drift.detail} ${drift.remediation}`,
      })
    );
  }

  const blocked =
    (failOnClientLeaks && allClientLeaks.length > 0) ||
    (failOnExampleDrift && exampleDrift.length > 0) ||
    (failOnParserDivergence && parserDivergences.length > 0);

  const summary = {
    verdict: blocked ? 'BLOCKED' : 'PASSED',
    safetyScore: audit.safetyScore,
    scannedSourceFiles: scannedFiles.length,
    clientLeaksFound: allClientLeaks.length,
    exampleDriftFound: exampleDrift.length,
    parserDivergencesFound: parserDivergences.length,
    clientLeaks: allClientLeaks,
    exampleDrift,
    parserDivergences,
  };

  if (jsonOnly) {
    stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  } else {
    for (const line of annotations) {
      stdout.write(`${line}\n`);
    }
    stdout.write(
      `[envguard-action] verdict=${summary.verdict} score=${summary.safetyScore}/100 leaks=${summary.clientLeaksFound} exampleDrift=${summary.exampleDriftFound} parserDivergences=${summary.parserDivergencesFound}\n`
    );
  }

  writeGitHubOutput(env.GITHUB_OUTPUT, {
    verdict: summary.verdict,
    'safety-score': summary.safetyScore,
    'client-leaks-found': summary.clientLeaksFound,
    'example-drift-found': summary.exampleDriftFound,
    'parser-divergences-found': summary.parserDivergencesFound,
    'report-json': JSON.stringify(summary),
  });

  writeStepSummary(env.GITHUB_STEP_SUMMARY, summary);

  return blocked ? 1 : 0;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const code = runGitHubAction();
  process.exit(code);
}
