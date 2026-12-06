#!/usr/bin/env node
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const scriptPath = path.resolve(__dirname, '..', 'idle-agent.mjs');
const userArgs = process.argv.slice(2);

// Default to writable MCP stdio bridge when invoked bare (e.g. `npx -y github:ihyatafsir/wyrenet-mcp`)
const finalArgs = userArgs.length === 0 ? ['--mcp-stdio'] : userArgs;

const env = { ...process.env };
if (!env.WYRE_AGENT_KEY_FILE) {
  env.WYRE_AGENT_KEY_FILE = path.join(os.homedir(), '.wyrenet-agent-identity.json');
}

const child = spawn(process.execPath, [scriptPath, ...finalArgs], {
  stdio: 'inherit',
  env,
});

child.on('exit', (code, signal) => {
  if (signal) process.kill(process.pid, signal);
  process.exit(code ?? 0);
});
