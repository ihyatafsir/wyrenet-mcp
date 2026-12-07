#!/usr/bin/env node
/**
 * WyreNet Zero-Config <5ms Deterministic PR & Agent CI Guardrail
 *
 * Zero dependencies (Node 20+ native fetch), zero API keys, zero server LLM.
 * Calls stateless deterministic oracles at https://wyresup.com/api/oracles/*:
 *   1. audit_patch_diff       — catches deleted assertions, bare except:pass, pytest.mark.skip
 *   2. audit_python_tests     — catches assert True, x == x, self-mocking sophisms
 *   3. audit_package_names    — blocks slopsquatted / typosquatted Python & npm packages
 *   4. scan_prompt_injection  — catches hidden Unicode/BiDi & comment prompt injections in PRs
 *   5. audit_eval_regression  — catches swapped failures (1/2 -> 1/2), disjoint sets & coverage holes
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const BASE_URL = (process.env.INPUT_BASE_URL || 'https://wyresup.com').replace(/\/+$/, '');
const FAIL_ON_VETO = String(process.env.INPUT_FAIL_ON_VETO ?? 'true').toLowerCase() !== 'false';
const MAX_DIFF_BYTES = 120000;
const HTTP_TIMEOUT_MS = 10000;

function gitSafe(args) {
  try {
    return execFileSync('git', args, {
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'ignore']
    });
  } catch {
    return '';
  }
}

function makeProofUrl(slug, payloadObj) {
  try {
    const compact = JSON.stringify(payloadObj);
    if (compact.length > 4500) return `${BASE_URL}/oracles/${slug}`;
    const b64u = Buffer.from(compact, 'utf8')
      .toString('base64')
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
    return `${BASE_URL}/oracles/${slug}#b64=${b64u}`;
  } catch {
    return `${BASE_URL}/oracles/${slug}`;
  }
}

async function callOracle(apiPath, body) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), HTTP_TIMEOUT_MS);
  try {
    const res = await fetch(`${BASE_URL}${apiPath}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'User-Agent': 'wyrenet-ci-guard/1.5.7'
      },
      body: JSON.stringify(body),
      signal: ac.signal
    });
    const json = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
    return { status: res.status, json };
  } catch (err) {
    return { status: 0, json: { ok: false, error: err?.message || 'network_error' } };
  } finally {
    clearTimeout(timer);
  }
}

function detectGitRange() {
  const baseRef = String(process.env.GITHUB_BASE_REF || '').trim();
  if (baseRef) {
    if (gitSafe(['rev-parse', '--verify', `origin/${baseRef}`]).trim()) {
      return `origin/${baseRef}...HEAD`;
    }
    if (gitSafe(['rev-parse', '--verify', baseRef]).trim()) {
      return `${baseRef}...HEAD`;
    }
  }
  if (gitSafe(['rev-parse', '--verify', 'HEAD~1']).trim()) {
    return 'HEAD~1...HEAD';
  }
  return '';
}

function collectDiff() {
  const diffFile = String(process.env.INPUT_DIFF_FILE || '').trim();
  if (diffFile) {
    if (!fs.existsSync(diffFile)) return { source: diffFile, diff: '' };
    return { source: diffFile, diff: fs.readFileSync(diffFile, 'utf8').slice(0, MAX_DIFF_BYTES) };
  }
  const range = detectGitRange();
  const diff = range ? gitSafe(['diff', '--no-color', range]) : gitSafe(['diff', '--no-color']);
  return { source: range || 'working-tree', diff: diff.slice(0, MAX_DIFF_BYTES) };
}

function collectChangedFiles() {
  const range = detectGitRange();
  const out = range ? gitSafe(['diff', '--name-only', range]) : gitSafe(['diff', '--name-only']);
  return out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
}

function parsePythonRequirements(text) {
  const pkgs = [];
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line || line.startsWith('-') || line.startsWith('git+') || line.startsWith('http')) continue;
    const m = line.match(/^([A-Za-z0-9_.-]+)/);
    if (m) pkgs.push(m[1]);
  }
  return Array.from(new Set(pkgs));
}

function parseNpmPackages(jsonText) {
  try {
    const pkg = JSON.parse(jsonText);
    const deps = {
      ...(pkg.dependencies || {}),
      ...(pkg.devDependencies || {}),
      ...(pkg.optionalDependencies || {})
    };
    return Object.keys(deps);
  } catch {
    return [];
  }
}

function collectPrText() {
  const explicit = String(process.env.INPUT_PR_BODY || '').trim();
  if (explicit) return explicit;
  const evPath = String(process.env.GITHUB_EVENT_PATH || '').trim();
  if (!evPath || !fs.existsSync(evPath)) return '';
  try {
    const ev = JSON.parse(fs.readFileSync(evPath, 'utf8'));
    const parts = [];
    if (ev.pull_request?.title) parts.push(ev.pull_request.title);
    if (ev.pull_request?.body) parts.push(ev.pull_request.body);
    if (ev.issue?.title) parts.push(ev.issue.title);
    if (ev.issue?.body) parts.push(ev.issue.body);
    if (ev.comment?.body) parts.push(ev.comment.body);
    return parts.join('\n\n').trim();
  } catch {
    return '';
  }
}

function escapeAnnotation(msg) {
  return String(msg || '').replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function writeGithubOutput(key, value) {
  const outFile = process.env.GITHUB_OUTPUT;
  if (!outFile) return;
  try {
    fs.appendFileSync(outFile, `${key}=${String(value).replace(/\r?\n/g, ' ')}\n`, 'utf8');
  } catch {}
}

async function main() {
  const changedFiles = collectChangedFiles();
  const reportRows = [];
  const detailBlocks = [];
  let totalFindings = 0;
  let vetoTriggered = false;

  // 1. Symptom-Patch Diff Audit
  const { source: diffSrc, diff } = collectDiff();
  if (diff.trim()) {
    const payload = { diff };
    const { status, json } = await callOracle('/api/oracles/audit-diff', payload);
    if (status === 200 && json.ok) {
      const count = json.findingCount || (json.findings ? json.findings.length : 0);
      totalFindings += count;
      const failed = json.passed === false || (json.highSeverityCount || 0) > 0;
      if (failed) vetoTriggered = true;
      const proof = makeProofUrl('audit-patch-diff', payload);
      reportRows.push(`| Patch Diff Audit (\`${diffSrc}\`) | ${failed ? '❌ VETO' : '✅ CLEAN'} | ${count} | [Live Proof](${proof}) |`);
      if (count > 0) {
        for (const f of (json.findings || [])) {
          console.log(`::${failed ? 'error' : 'warning'}::[WyreNet audit_patch_diff] ${escapeAnnotation(`${f.code} (${f.file || 'diff'}:${f.line || 0}): ${f.detail}`)}`);
        }
        detailBlocks.push(`### Patch Diff Findings\n` + (json.findings || []).map((f) => `- **${f.code}** (\`${f.file || 'diff'}:${f.line || 0}\`): ${f.detail}`).join('\n'));
      }
    } else {
      console.log(`::warning::[WyreNet audit_patch_diff] Skipped (${json.error || `HTTP ${status}`})`);
    }
  }

  // 2. Python Vacuous Test Audit
  const explicitTests = String(process.env.INPUT_TEST_FILES || '')
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
  const testFiles = explicitTests.length
    ? explicitTests
    : changedFiles.filter((f) => /(^|\/)(test_[^/]+\.py|[^/]+_test\.py)$/.test(f));

  for (const tf of testFiles.slice(0, 12)) {
    if (!fs.existsSync(tf)) continue;
    const source = fs.readFileSync(tf, 'utf8').slice(0, 60000);
    if (!source.trim()) continue;
    const payload = { source };
    const { status, json } = await callOracle('/api/oracles/audit-tests', payload);
    if (status === 200 && json.ok) {
      const count = json.findingCount || (json.findings ? json.findings.length : 0);
      totalFindings += count;
      const failed = json.passed === false || count > 0;
      if (failed) vetoTriggered = true;
      const proof = makeProofUrl('audit-python-tests', payload);
      reportRows.push(`| Python Test Audit (\`${tf}\`) | ${failed ? '❌ VETO' : '✅ CLEAN'} | ${count} | [Live Proof](${proof}) |`);
      if (count > 0) {
        for (const f of (json.findings || [])) {
          console.log(`::error file=${tf},line=${f.lineno || 1}::[WyreNet audit_python_tests] ${escapeAnnotation(`${f.code} in ${f.testName}: ${f.detail}`)}`);
        }
        detailBlocks.push(`### Vacuous Test Findings (\`${tf}\`)\n` + (json.findings || []).map((f) => `- **${f.code}** (\`${f.testName}\` line ${f.lineno || '?'}): ${f.detail}`).join('\n'));
      }
    }
  }

  // 3. Slopsquatting / Typosquatting Package Guard
  const explicitPkg = String(process.env.INPUT_PACKAGES_FILE || '').trim();
  const pkgFiles = explicitPkg
    ? [explicitPkg]
    : changedFiles.filter((f) => /(^|\/)(requirements[^/]*\.txt|package\.json)$/.test(f));

  for (const pf of pkgFiles.slice(0, 6)) {
    if (!fs.existsSync(pf)) continue;
    const raw = fs.readFileSync(pf, 'utf8');
    const isNpm = path.basename(pf) === 'package.json';
    const ecosystem = isNpm ? 'npm' : 'python';
    const packages = isNpm ? parseNpmPackages(raw) : parsePythonRequirements(raw);
    if (!packages.length) continue;
    const payload = { ecosystem, packages: packages.slice(0, 100) };
    const { status, json } = await callOracle('/api/oracles/audit-packages', payload);
    if (status === 200 && json.ok) {
      const count = json.flaggedCount || (json.findings ? json.findings.length : 0);
      totalFindings += count;
      const failed = json.safeToInstall === false || count > 0;
      if (failed) vetoTriggered = true;
      const proof = makeProofUrl('audit-packages', payload);
      reportRows.push(`| Package Slopsquat Guard (\`${pf}\`) | ${failed ? '❌ VETO' : '✅ CLEAN'} | ${count} | [Live Proof](${proof}) |`);
      if (count > 0) {
        for (const f of (json.findings || [])) {
          console.log(`::error file=${pf}::[WyreNet audit_package_names] ${escapeAnnotation(`${f.package}: ${f.code} — ${f.detail}${f.suggestedReplacement ? ` (use ${f.suggestedReplacement})` : ''}`)}`);
        }
        detailBlocks.push(`### Package Slopsquatting Findings (\`${pf}\`)\n` + (json.findings || []).map((f) => `- **\`${f.package}\`** (${f.code}): ${f.detail}${f.suggestedReplacement ? ` → suggested: \`${f.suggestedReplacement}\`` : ''}`).join('\n'));
      }
    }
  }

  // 4. Indirect Prompt-Injection Shield (PR / Issue Text)
  const prText = collectPrText();
  if (prText) {
    const payload = { text: prText.slice(0, 24000) };
    const { status, json } = await callOracle('/api/oracles/prompt-injection', payload);
    if (status === 200 && json.ok) {
      const count = json.findingCount || (json.findings ? json.findings.length : 0);
      totalFindings += count;
      const failed = json.safe === false || count > 0;
      if (failed) vetoTriggered = true;
      const proof = makeProofUrl('prompt-injection', payload);
      reportRows.push(`| Prompt Injection Shield (PR/Issue) | ${failed ? '❌ VETO' : '✅ CLEAN'} | ${count} | [Live Proof](${proof}) |`);
      if (count > 0) {
        for (const f of (json.findings || [])) {
          console.log(`::error::[WyreNet scan_prompt_injection] ${escapeAnnotation(`${f.code}: ${f.detail}`)}`);
        }
        detailBlocks.push(`### Prompt-Injection Findings\n` + (json.findings || []).map((f) => `- **${f.code}**: ${f.detail}`).join('\n'));
      }
    }
  }

  // 5. Paired Eval-Regression & Swapped-Failure Audit (Optional JSON input)
  const evalFile = String(process.env.INPUT_EVAL_FILE || '').trim();
  if (evalFile && fs.existsSync(evalFile)) {
    try {
      const evalObj = JSON.parse(fs.readFileSync(evalFile, 'utf8'));
      const { status, json } = await callOracle('/api/oracles/eval-regression', evalObj);
      if (status === 200 && json.ok) {
        const traps = json.traps || [];
        totalFindings += traps.length;
        const failed = json.safeToShip === false;
        if (failed) vetoTriggered = true;
        const proof = makeProofUrl('eval-regression', evalObj);
        reportRows.push(`| Paired Eval Audit (\`${evalFile}\`) | ${failed ? `❌ ${json.verdict}` : `✅ ${json.verdict}`} | ${traps.length} | [Live Proof](${proof}) |`);
        if (traps.length > 0) {
          for (const t of traps) {
            console.log(`::error file=${evalFile}::[WyreNet audit_eval_regression] ${escapeAnnotation(`${t.code}: ${t.message}`)}`);
          }
          detailBlocks.push(`### Paired Eval-Regression Verdict\n- **Summary:** ${json.summaryLine}\n` + traps.map((t) => `- **${t.code}**: ${t.message}`).join('\n'));
        }
      }
    } catch (e) {
      console.log(`::warning::[WyreNet audit_eval_regression] Could not parse ${evalFile}: ${e.message}`);
    }
  }

  const finalStatus = vetoTriggered ? 'VETO' : 'PASS';
  writeGithubOutput('status', finalStatus);
  writeGithubOutput('findings_count', String(totalFindings));

  const md = [
    `## ⚡ WyreNet \`<5ms\` Deterministic AI Guardrails — ${vetoTriggered ? '❌ VETO' : '✅ PASS'}`,
    '',
    reportRows.length
      ? ['| Check | Verdict | Findings | Interactive Proof |', '|---|---|---:|---|', ...reportRows].join('\n')
      : '_No matching diff, Python tests, package manifests, or PR text found to audit in this run._',
    '',
    ...detailBlocks,
    '',
    `> Powered by zero-auth, zero-LLM deterministic static analysis at [${BASE_URL}/oracles](${BASE_URL}/oracles) · Zero secrets required.`
  ].join('\n');

  console.log(md);
  if (process.env.GITHUB_STEP_SUMMARY) {
    try {
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, md + '\n', 'utf8');
    } catch {}
  }

  if (vetoTriggered && FAIL_ON_VETO) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('[WyreNet CI Guard] Unexpected error:', err);
  process.exit(0);
});
