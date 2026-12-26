/** stderr logging. stdout is reserved for MCP protocol frames. */

export function redirectConsoleToStderr(): void {
  for (const method of ['log', 'info', 'warn', 'error', 'debug'] as const) {
    console[method] = (...args: unknown[]) => {
      process.stderr.write(args.map(String).join(' ') + '\n');
    };
  }
}

export function log(message: string): void {
  process.stderr.write(`[cerberus-mcp-proxy] ${message}\n`);
}
