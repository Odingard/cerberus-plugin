#!/usr/bin/env node
/**
 * cerberus-mcp-proxy — inline MCP proxy for stdio and Streamable HTTP.
 *
 *   cerberus-mcp-proxy -- node path/to/server.js
 *   cerberus-mcp-proxy --listen 4100 --upstream https://server/mcp
 */

import { redirectConsoleToStderr, log } from './log.js';
import { loadPolicy } from './policy.js';
import { runStdioProxy } from './stdio.js';
import { runHttpProxy } from './http.js';
import { importSignedApproval, runBrowserApproval, runInteractiveApproval } from './approve.js';
import { ensureOwnerKeypair } from './owner-keys.js';

redirectConsoleToStderr();

interface CliOptions {
  policy?: string;
  listen?: number;
  host: string;
  upstream?: string;
  command?: string;
  args: string[];
  help: boolean;
  commandName?: 'approve' | 'owner-init';
  browser: boolean;
  importPath?: string;
}

function parseArgs(argv: string[]): CliOptions {
  const options: CliOptions = { host: '127.0.0.1', args: [], help: false, browser: false };
  const rest = [...argv];
  if (rest[0] === 'approve' || rest[0] === 'owner-init') {
    options.commandName = rest.shift() as 'approve' | 'owner-init';
  }
  while (rest.length > 0) {
    const token = rest.shift();
    if (token === undefined) break;
    if (token === '--browser') {
      options.browser = true;
      continue;
    }
    if (token === '--import') {
      options.importPath = rest.shift();
      continue;
    }
    if (token === '--') {
      options.command = rest.shift();
      options.args = rest;
      break;
    }
    if (token === '--help' || token === '-h') {
      options.help = true;
      continue;
    }
    if (token === '--policy') {
      options.policy = rest.shift();
      continue;
    }
    if (token === '--listen') {
      options.listen = Number(rest.shift());
      continue;
    }
    if (token === '--host') {
      options.host = rest.shift() ?? options.host;
      continue;
    }
    if (token === '--upstream') {
      options.upstream = rest.shift();
      continue;
    }
    throw new Error(`Unknown argument: ${token}`);
  }
  return options;
}

function printHelp(): void {
  process.stderr.write(`cerberus-mcp-proxy — inline Cerberus guard for MCP servers

stdio:
  cerberus-mcp-proxy [--policy cerberus.mcp.yml] -- <command> [args...]

owner approval:
  cerberus-mcp-proxy owner-init
  cerberus-mcp-proxy approve
  cerberus-mcp-proxy approve --browser
  cerberus-mcp-proxy approve --import signed-approval.json

Upstream credentials stay in this process:
  CERBERUS_UPSTREAM_AUTHORIZATION, CERBERUS_UPSTREAM_API_KEY

Streamable HTTP:
  cerberus-mcp-proxy --listen 4100 --upstream https://server/mcp [--policy cerberus.mcp.yml]

Client config:
  "command": "npx",
  "args": ["-y", "@cerberus-ai/mcp-proxy", "--", "<original command>", "<original args>"]
`);
}

async function main(): Promise<void> {
  let options: CliOptions;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (err) {
    log(err instanceof Error ? err.message : String(err));
    printHelp();
    process.exit(2);
    return;
  }

  if (options.help) {
    printHelp();
    process.exit(0);
    return;
  }

  if (options.commandName === 'owner-init') {
    const keys = ensureOwnerKeypair();
    log(`owner public key: ${keys.publicKeyPath}`);
    log('Local standalone keys do not protect against an agent with full access to the same OS account.');
    log('Prefer an external owner key, such as the Cerberus console, when the agent shares this account.');
    log('Cerberus does not add system-level process protection.');
    process.exit(0);
    return;
  }
  if (options.commandName === 'approve') {
    if (options.importPath) {
      try {
        importSignedApproval(options.importPath);
        log('Imported a catalog approval signed by the owner key.');
        process.exit(0);
      } catch (err) {
        log(err instanceof Error ? err.message : String(err));
        process.exit(1);
      }
      return;
    }
    const code = options.browser ? await runBrowserApproval() : await runInteractiveApproval();
    process.exit(code);
    return;
  }

  const policy = loadPolicy(options.policy);
  if (policy.sourcePath) log(`loaded policy ${policy.sourcePath}`);
  else log('no cerberus.mcp.yml found; using 4.0 protect defaults plus confirmed name inference');
  log('Cerberus protects only MCP traffic that passes through this proxy. Direct upstream access is unprotected.');

  if (options.listen !== undefined) {
    if (!options.upstream) {
      log('--listen requires --upstream');
      process.exit(2);
      return;
    }
    if (!Number.isInteger(options.listen) || options.listen <= 0) {
      log('--listen must be a positive port');
      process.exit(2);
      return;
    }
    await runHttpProxy({
      listenHost: options.host,
      listenPort: options.listen,
      upstream: options.upstream,
      policy,
    });
    return;
  }

  if (!options.command) {
    printHelp();
    process.exit(2);
    return;
  }

  const code = await runStdioProxy(options.command, options.args, policy);
  process.exit(code);
}

main().catch((err) => {
  log(err instanceof Error ? err.stack ?? err.message : String(err));
  process.exit(1);
});
