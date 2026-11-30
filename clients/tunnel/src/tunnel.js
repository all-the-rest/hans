//! Thin adapter around `@opentunnel/client` for Hans.
//!
//! The SDK terminates TLS in this process; the relay only sees ciphertext.
//! The HTTP server itself keeps its own users and Basic Auth — a tunnel is
//! transport only, never an authentication bypass.

import { ROOT_ROUTE, create, isValidRouteName } from '@opentunnel/client';

export { ROOT_ROUTE };

/** Validate the port and build the route map the SDK expects. */
export function buildRoutes(port, name = ROOT_ROUTE, host = '127.0.0.1') {
  const number = Number(port);
  if (!Number.isInteger(number) || number < 1 || number > 65535) {
    throw new Error(`invalid Hans port: ${port}`);
  }
  if (!isValidRouteName(name)) {
    throw new Error(`invalid route name: ${name}`);
  }
  if (!/^[a-zA-Z0-9.:[\]-]+$/.test(host)) {
    throw new Error(`invalid tunnel target host: ${host}`);
  }
  return { [name]: `${host}:${number}` };
}

/** Pick the public URL of the route we published. */
export function publicUrl(urls, name = ROOT_ROUTE) {
  const url = urls?.[name];
  if (typeof url !== 'string' || !url.startsWith('https://')) {
    throw new Error(`no HTTPS tunnel URL for route ${name}`);
  }
  return url;
}

/**
 * Connect a tunnel to a local Hans server.
 *
 * `client` is injectable so tests never contact the relay. `signal` comes
 * from the CLI's SIGINT/SIGTERM handler; aborting it closes the connection.
 */
export async function openHansTunnel(
  { port, name = ROOT_ROUTE, host = '127.0.0.1', profile, signal, client = create() } = {},
) {
  const routes = buildRoutes(port, name, host);
  const options = { routes, onRouteConflict: 'retry' };
  if (profile !== undefined) options.profile = profile;
  if (signal !== undefined) options.signal = signal;
  const connection = await client.tunnel.connect(options);
  const url = publicUrl(connection.urls, name);
  return {
    url,
    status: () => connection.status(),
    close: () => connection.close(),
    closed: connection.closed,
    events: connection.events,
  };
}
