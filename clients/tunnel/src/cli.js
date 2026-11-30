//! `hans-tunnel` — run a blind TLS tunnel in front of a local `hans serve`.
//!
//! Usage: node clients/tunnel/src/cli.js --port 8080 [--name api] [--profile hans]

import { openHansTunnel } from './tunnel.js';

const DEFAULTS = {
  port: () => Number(process.env.HANS_TUNNEL_PORT || 8080),
  name: () => process.env.HANS_TUNNEL_ROUTE || '@',
  profile: () => process.env.HANS_TUNNEL_PROFILE,
  host: () => process.env.HANS_TUNNEL_HOST || '127.0.0.1',
};

export function parseArgs(argv) {
  const args = {
    port: DEFAULTS.port(),
    name: DEFAULTS.name(),
    profile: DEFAULTS.profile(),
    host: DEFAULTS.host(),
  };
  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index];
    if (flag === '--help') return { help: true };
    if (!flag.startsWith('--') || index + 1 >= argv.length) {
      throw new Error(`unexpected argument: ${flag}`);
    }
    const value = argv[++index];
    switch (flag) {
      case '--port':
        args.port = Number(value);
        break;
      case '--name':
        args.name = value;
        break;
      case '--profile':
        args.profile = value;
        break;
      case '--host':
        args.host = value;
        break;
      default:
        throw new Error(`unknown flag: ${flag}`);
    }
  }
  return args;
}

export async function main(argv = process.argv.slice(2)) {
  const args = parseArgs(argv);
  if (args.help) {
    console.log('hans-tunnel --port <local port> [--name <route>] [--profile <name>] [--host <host>]');
    return;
  }

  const controller = new AbortController();
  const stop = (signal) => {
    console.log(`stopping tunnel (${signal})`);
    controller.abort(new Error(`hans-tunnel stopped by ${signal}`));
  };
  const onSigint = () => stop('SIGINT');
  const onSigterm = () => stop('SIGTERM');
  process.on('SIGINT', onSigint);
  process.on('SIGTERM', onSigterm);

  try {
    const tunnel = await openHansTunnel({
      port: args.port,
      name: args.name,
      host: args.host,
      profile: args.profile,
      signal: controller.signal,
    });
    // The URL is public by design; never print profile paths, keys or tokens.
    console.log(`Hans is reachable at ${tunnel.url}`);
    await tunnel.closed;
  } finally {
    process.off('SIGINT', onSigint);
    process.off('SIGTERM', onSigterm);
  }
}

if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href) {
  main().catch((error) => {
    console.error(`hans-tunnel: ${error.message}`);
    process.exitCode = 1;
  });
}
