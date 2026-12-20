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

**Review access rules before enabling this mode.** All users arrive from the proxy's loopback IP. This affects `from=`, `source-address`, `[[match]]`, per-IP limits, penalties and localhost exceptions. Remove any extra privileges for local clients. Enforce rules that depend on the original IP at the proxy. qshd ignores forwarded address headers. The path can appear in access logs and grants no access by itself.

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
```

The client checks the HTTPS certificate using TLS 1.3 and bundled WebPKI roots. For a private CA, set `HTTPSCAFile ~/.config/qsh/site-ca.pem` in that block to replace the default roots for this host. Verify qshd's own host key separately. HTTPS cannot be combined with ProxyJump or ProxyCommand. The proxy sees HTTP metadata. Session data stays protected by inner qsh TLS. One ordered byte stream carries yamux channels, so direct QUIC datagram forwarding is unavailable in this mode.

## Reproduce the integration checks

Run from the source tree on Unix with a local executable for each proxy being tested. The tests use temporary keys and local unprivileged ports. They exercise pairing, automatic fallback, concurrent sessions, copying, saved profiles and error handling. Tested with Caddy 2.11.9 and Nginx 1.30.9.

```sh
CADDY="$(command -v caddy)" cargo test --locked --test e2e -- --ignored --exact native_caddy_tunnel
NGINX="$(command -v nginx)" cargo test --locked --test e2e -- --ignored --exact native_nginx_tunnel
```
