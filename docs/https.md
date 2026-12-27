# Native HTTPS transport with Caddy or Nginx

Both qsh and qshd need version 2.3.0 or later. An HTTPS URL opens a bidirectional POST carrying the usual encrypted qsh session. The client tries HTTP/3 over UDP first, then HTTP/2 over TCP. Both use port 443 by default. The proxy can keep serving a website on that same address.

## Configure qshd

Put the following settings before any `[[match]]` blocks in `/etc/qsh/config.toml` (system service) or `~/.config/qsh/qshd.toml` (user service).

```toml
listen = "127.0.0.1:4422"
tcp = true
http_path = "/qshdpath"
```

Run `qshd -t` as the service user and restart the service. **Setting http_path replaces both direct listeners** with a local cleartext HTTP/2 (h2c) backend. If you depend on direct access, test a separate instance first. To restore direct access, remove the setting, restore the original listen address and restart.

The proxy and qshd must share the same loopback interface. Keep the backend private. Only a loopback address with TCP enabled is accepted. Set the same exact path on all three components. Use nonempty slash-separated segments of ASCII letters, digits, dots, underscores, tildes and hyphens. Avoid dot segments, trailing slashes, escapes, query strings and fragments.

**Review access rules before enabling this mode.** All users arrive from the proxy's loopback IP (`127.0.0.1` or `[::1]`). This affects `from=`, `source-address`, `[[match]]`, `max_startups_per_ip`, `per_source_penalties` and localhost exceptions. Remove any extra privileges for local clients, and note that failed logins from one client penalize the shared loopback IP unless you rate-limit at the proxy or adjust `per_source_penalty_exempt_list`. qshd ignores forwarded address headers (`X-Forwarded-For`, `Forwarded`). The path can appear in access logs and grants no access by itself.

## Protocol and limits

- **Modes**: `qshd` supports both modes on the same `http_path`:
  - `auto` (default on the client): tries `stream-one` first, and falls back to `packet-up` automatically if the proxy rejects streaming `POST`.
  - `stream-one`: one bidirectional `POST <path>` with `Content-Type: application/qsh`. Fastest; requires a proxy that streams full-duplex `POST` (Caddy `h2c://` or Nginx 1.29.4+ `proxy_http_version 2`).
  - `packet-up` (XHTTP-style, for Cloudflare and buffering proxies): one streaming `GET <path>/<32-hex-id>` for server-to-client data plus pipelined `POST <path>/<32-hex-id>/<seq>` chunks (up to 6 in flight over HTTP/2, `Content-Type: application/octet-stream`, `X-Padding`). For `packet-up`, route the prefix in your proxy (`handle /qshdpath*` in Caddy, `location ^~ /qshdpath` in Nginx).
- **Rejections**: Any other method, path, or content type returns `404`. Oversized `packet-up` chunks (> 64 KiB) return `413`. If `qshd`'s internal accept queue or `packet-up` session table (128 sessions) is full, it returns `503`.
- **Backend bounds**: `qshd` accepts up to 64 concurrent proxy TCP connections, up to 64 concurrent HTTP/2 streams per proxy connection, 16 KiB max headers, and closes idle proxy connections after 30 s with no active streams.
- **Client timeouts**: In `auto` mode, HTTP/3 shares the QUIC probe budget across DNS addresses before falling back to HTTP/2; each HTTP/2 or forced HTTP/3 attempt is bounded by the handshake timeout (10 s).

## Caddy

Add the following handler to your existing site. Keep any other handlers under their existing routes. [Caddy supports h2c upstreams](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#upstream-addresses). Preserve the path and keep streaming enabled in both directions.

```caddyfile
site.com {
	handle /qshdpath {
		reverse_proxy h2c://127.0.0.1:4422
	}
	handle {
		respond "Website" 200
	}
}
```

Validate with `caddy validate --config /etc/caddy/Caddyfile`. Enable TCP and UDP on port 443. Keep both `h2` and `h3` if overriding [Caddy's default protocols](https://caddyserver.com/docs/caddyfile/options#servers).

## Nginx

Use a build with HTTP/2 and, for UDP, the [HTTP/3 module](https://nginx.org/en/docs/http/ngx_http_v3_module.html). [proxy_http_version 2](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_http_version) requires Nginx 1.29.4 or newer. Frontend HTTP/2 support alone is insufficient.

```nginx
server {
    listen 443 ssl;
    listen 443 quic reuseport;
    http2 on;
    http3 on;
    server_name site.com;
    ssl_certificate /etc/nginx/site.crt;
    ssl_certificate_key /etc/nginx/site.key;

    location = /qshdpath {
        proxy_pass http://127.0.0.1:4422;
        proxy_http_version 2;
        proxy_request_buffering off;
        proxy_buffering off;
        client_max_body_size 0;
        client_body_timeout 1h;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
    }
}
```

Merge this location into the existing TLS site, adjust certificate paths and check with `nginx -t`. Declare `reuseport` once per listening address. For HTTP/2 only, omit the QUIC listener and `http3 on`. The body spans the session, including file transfers. The unlimited body size applies only to this exact location. Adjust idle timeouts and connection limits to your site.

## Connect

```sh
qsh -l alice https://site.com/qshdpath
qsh -v --transport quic https://alice@site.com/qshdpath hostname
qsh -v --transport tcp https://alice@site.com/qshdpath hostname
```

The last two commands force HTTP/3 and HTTP/2 respectively. Use `-v` to check the negotiated version. A browser GET does not start a terminal. For a nonstandard port use `https://site.com:8443/qshdpath`. To pair, use `qsh pair https://alice@site.com/qshdpath`.

For `qsh cp` or regular use, add an alias to `~/.config/qsh/config` and run `qsh cp report.txt site-qsh:report.txt`.

```sshconfig
Host site-qsh
    HostName site.com
    User alice
    Port 443
    HTTPSPath /qshdpath
    # Optional: XHTTP-style mode for Cloudflare / buffering proxies
    # HTTPSMode packet-up
    # HTTPSUserAgent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
```

The client checks the HTTPS certificate using TLS 1.3 and bundled WebPKI roots. For a private CA, set `HTTPSCAFile ~/.config/qsh/site-ca.pem` in that block to replace the default roots for this host (the file must be a regular file, not a symlink, and not group- or world-writable). Verify qshd's own host key separately. HTTPS cannot be combined with ProxyJump or ProxyCommand. The proxy sees HTTP metadata. Session data stays protected by inner qsh TLS. One ordered byte stream carries yamux channels, so direct QUIC datagram forwarding is unavailable in this mode.

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| HTTP `404` | Path mismatch across `qshd`, proxy (`handle` / `location =`), and client URL, or proxy stripped the path (use Caddy `handle`, not `handle_path`). |
| HTTP `502` | Proxy cannot reach `qshd` on loopback, or Nginx is missing `proxy_http_version 2` / Caddy is missing `h2c://`. |
| HTTP `503` | `qshd` backend accept queue is saturated; check server load and `max_connections`. |
| HTTP `413` | Proxy body limit hit during a long session or file copy; set `client_max_body_size 0` on the qsh location in Nginx. |
| HTTP/3 times out, HTTP/2 works | UDP/443 is blocked or an upstream CDN/proxy does not forward HTTP/3. |
| `HTTPSCAFile` permission error | Make the CA file a regular file owned by you (or root) with mode `0600` or `0644` (not group/world-writable). |

## Reproduce the integration checks

Run from the source tree on Unix with a local executable for each proxy being tested. The tests use temporary keys and local unprivileged ports. They exercise pairing, automatic fallback, concurrent sessions, copying, saved profiles and error handling. Tested with Caddy 2.11.9 and Nginx 1.30.9.

```sh
CADDY="$(command -v caddy)" cargo test --locked --test e2e -- --ignored --exact native_caddy_tunnel
NGINX="$(command -v nginx)" cargo test --locked --test e2e -- --ignored --exact native_nginx_tunnel
```
