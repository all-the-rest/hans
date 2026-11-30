# hans-tunnel

Optional sidecar that exposes a local `hans serve` through
[OpenTunnel](https://github.com/anomalyco/opentunnel). The TLS connection
terminates in this process, so the relay sees only ciphertext and never the
private key or the HTTP traffic.

```sh
pnpm install --frozen-lockfile
pnpm start -- --port 8080                 # https://<random>.<hostname>
pnpm start -- --port 8080 --name api      # https://api.<hostname>
pnpm start -- --port 8080 --profile hans-ci
```

Environment equivalents: `HANS_TUNNEL_PORT`, `HANS_TUNNEL_ROUTE`,
`HANS_TUNNEL_PROFILE`, `HANS_TUNNEL_HOST`. `SIGINT`/`SIGTERM` abort the
connection and close the tunnel.

## Trust boundary

- This is **transport only**. Hans users, Basic Auth, per-user sandboxing and
  `web.corsOrigins` remain in force. A tunnel URL is a public address, not an
  authentication bypass.
- The SDK keeps the tunnel identity on disk (XDG storage by default). Treat
  that profile as a secret: anyone holding it can reattach the route.
- No token, key or profile path is printed or logged; only the public URL is.
- Because the URL is `https://`, browser cookies set over the tunnel stay
  `Secure`; plain `http://` origins are not published by this client
  (`publicUrl` rejects them).

## Tests

```sh
pnpm test   # node --test test/ — injects a fake SDK client, no relay contact
```

Live smoke with real relay credentials is ticket #14 and stays an open gate on
hosts without a tunnel profile; no credentials belong in this repository.
