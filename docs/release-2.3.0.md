# qsh 2.3.0

## Native HTTPS through Caddy and Nginx

Run `qsh -l alice https://site.com/qshdpath` after configuring your reverse proxy and qshd. Both ends now support a full-duplex HTTPS tunnel without an external bridge. The client tries HTTP/3 over UDP/443 and falls back to HTTP/2 over TCP/443. Use `--transport quic` or `--transport tcp` to force either one. Inside HTTPS, qsh still checks the server host key and authenticates the user.

- Set `HTTPSPath` in a client alias for interactive sessions, pairing, saved profiles and `qsh cp`. Use `HTTPSCAFile` for a private CA.
- Both proxies use a local h2c upstream. Nginx needs `proxy_http_version 2` (1.29.4 or later). Tested with Caddy 2.11.9 and Nginx 1.30.9 on Linux.
- **Opt-in server change.** Setting `http_path` replaces direct listeners on this instance. All sessions arrive from the proxy IP. Review IP rules, penalties and localhost exceptions before enabling it. Native QUIC datagrams are only available on direct connections.

[Setup in English](https://github.com/VLOD-ZDOV/quic-ssh/blob/v2.3.0/docs/https.md) · [Инструкция на русском](https://github.com/VLOD-ZDOV/quic-ssh/blob/v2.3.0/docs/caddy.ru.md)

## Client fixes

- Saved profiles preserve the selected user and port. Validation runs before a profile is replaced. Command arguments survive handoff to OpenSSH, including explicit `RemoteCommand none`.
- Improved `Match`, `Include`, host and path substitutions, SSH agent paths, environment selection, timeout parsing, option precedence and `-G` output. Configuration dumps avoid background sessions.
- Aligned forwarding failures with `ExitOnForwardFailure` and fixed explicit forwarding alongside `-W`. Corrected remote paths containing brackets or colons and recursive downloads of single files with protocol 13 or later.
- The client rejects `ControlMaster ask`, `autoask` and `-MM` because it cannot prompt for each shared connection yet.

## Trust and upgrade checks

- On Unix, qsh and qshd check open file descriptors for server configuration, trusted CA and revocation files, and personal host pins. Before upgrading, use regular files owned by root or the effective reader, remove group and other write access, and avoid a final symlink. Run `qshd -t` as the service user.
- Server startup and reload validate CA and revocation sources, including match overrides. The revocation cache checks file contents. Supported RSA CA certificate restrictions and host certificates without an expiry are handled consistently.
- Each QUIC connection now reports the key exchange negotiated in its own TLS handshake.
- Updated serde_json to 1.0.157. The locked dependency tree still uses curve25519-dalek 4.1.3. Repository builds on x86_64 select the serial backend per [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html). The audit script scopes the advisory exception to that version and verifies the backend with the compiler.

The [OpenSSH regression report](https://github.com/VLOD-ZDOV/quic-ssh/blob/v2.3.0/docs/audit-openssh-20261220.md) covers 92 targeted comparisons and seven additional client checks. Three malformed invocations in full mode are handled by the installed OpenSSH.

## Downloads

Choose the archive for Linux (musl), macOS, Windows or Android (Termux). Existing installations can run `qsh update`. The release includes the installers, SHA256SUMS and its signature.
