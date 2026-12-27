# qsh 2.5.0

## Security fixes

All users running `qsh` or `qshd` are recommended to upgrade to 2.5.0.

- **`/etc/nologin` bypass on unreadable file or dangling symlink (`qshd` v1.9.0 - v2.4.0):** `qshd` allowed logins if `/etc/nologin` existed but could not be opened (for example, strict permissions or a dangling symlink). `qshd` now checks file existence via `symlink_metadata` and refuses non-root logins whenever `/etc/nologin` is present.
- **2FA and key-restriction bypass via `Hello::Resume` (`qshd` v0.5.0 - v2.4.0):** `Hello::Resume` validated only the user ID on session ownership, and server-level `force_command`/`permit_tty` restrictions were merged after ownership validation. `qshd` now merges server restrictions first and requires an exact match on key restrictions before allowing a resume.
- **KRL revoked-certificate bypass and range overflow (`qshd` v0.8.0 - v2.4.0):** OpenSSH KRL section `0x21` (`CERT_SERIAL_RANGE`) read only the first `(lo, hi)` serial range and ignored all subsequent ranges in the section. Section `0x22` (`CERT_SERIAL_BITMAP`) could also overflow on `u64::MAX` boundaries or ignore trailing bytes. Both parsers now validate and enforce all entries strictly.
- **UDP forwarding running as root in system mode (`qshd` v2.2.0 - v2.4.0):** Unlike TCP and Unix socket forwarding, `DirectUdp` (`-L udp:`) and `RemoteUdpForward` (`-R udp:`) bound and connected sockets directly inside the privileged `qshd` process, bypassing per-UID firewall/LSM rules and `ip_unprivileged_port_start`. System-mode UDP forwarding now drops privileges through `internal-connect-udp-fd` and `internal-listen-udp-fd` helpers (and sets `IPV6_V6ONLY` on IPv6 binds).
- **`qsh punch` reflection attack (`qsh` v1.4.0 - v2.4.0):** Both sides derived the same symmetric MAC key with no direction binding, allowing an attacker to reflect a side's own packet back to hijack its peer address and ratchet its replay counter. The punch protocol is updated to `QSH3` with separate directional keys (`ServeToDial` and `DialToServe`).
- **Unbounded `-R` listeners and forwarded connections (`qshd` v0.4.0 - v2.4.0):** Remote port and Unix socket forwardings had no per-connection listener cap or per-listener concurrency cap, allowing file-descriptor exhaustion. `qshd` now enforces `MAX_REMOTE_LISTENERS` (64 per connection) and `MAX_FORWARD_CONNECTIONS` (1024 per listener), and cleans up listeners when the connection closes.
- **Missing validation on `HostKeyAlias` and `-o` values before `Match exec` (`qsh` v1.0.0 - v2.4.0):** `HostKeyAlias` was not checked by `valid_host`, `KnownHosts::add` accepted unsafe characters, and `-o HostName`/`User`/`HostKeyAlias` reached `Match exec` before host/user validation ran. All substituted tokens are now validated before invoking `/bin/sh`, leading `@` and `#` are rejected in host names, and `read_config_file` opens with `O_NONBLOCK`.
- **Temporary file permission race in `replace_file` (`qsh`/`qshd` v0.9.0 - v2.4.0):** Atomic file replacement wrote private files using default umask before applying `0600` permissions. Temporary files are now created with `create_new` (`O_EXCL`), random suffixes, and mode `0600` before writing.
- **SFTP NUL-byte smuggling and handle wrap (`qshd` v1.5.0 - v2.4.0):** `expand-path@openssh.com` and `home-directory` now reject NUL bytes, and handle allocation avoids overwriting active handles on counter wrap.
- **Compression feature-gate bypass in persistent and Windows PTY sessions (`qshd` v1.6.0 - v2.4.0):** `ClientMsg::Compress` enabled output compression even when `qshd` was built without the `compress` feature. Both paths now enforce `cfg!(feature = "compress")`.
- **Unpacker memory limit enforcement (`qsh` v1.6.0 - v2.4.0):** Multi-chunk `StdoutPacked` frames now share one remaining byte budget up to `MAX_UNPACKED` (4 MiB) instead of resetting per chunk.
- **Remote UDP forwarding DoS and cleanup (`qsh`/`qshd` v2.2.0 - v2.4.0):** Added `MAX_LOCAL_UDP_FLOWS`, duplicate `flow_id` checks, connection timeouts on `Opened::ForwardedUdp`, and drop cleanup guards.

## New features

- **`qshd ui`:** Full interactive server configuration editor with 5 tabs (`Network`, `Auth`, `Sessions`, `Per-User [[match]]` with presets, and live `Security Audit`), one-key `H` HTTPS/Cloudflare loopback preset with a ready-to-paste Caddyfile snippet, and atomic `.bak` saves.
- **`qsh ui` improvements:** One-key `i` remote `qshd` installation over SSH (works with `bash`, `zsh`, `fish`, and `csh`), `F` forget host key, `f` port-forwarding presets, `u` visual file upload picker, `S` command snippets library (`~/.config/qsh/snippets.toml`), `HTTPSMode`/`HTTPSPath` form fields, and live/resume session badges.
- **HTTPS `auto` mode and pipelined `packet-up`:** `HTTPSMode auto` tries `stream-one` first and falls back to `packet-up` automatically. `packet-up` now pipelines upload chunks (`window = 6`) for lower latency through Cloudflare and buffering proxies.
- **QUIC connection migration:** Active QUIC sessions attempt socket rebind (`endpoint.rebind()`) on network changes while preserving explicit `-b`/`-B` bind addresses.
- **Session recording and live info:** Record sessions to asciinema v2 `.cast` files (`--record file.cast`, strict `0600` permissions and `O_NOFOLLOW`), and press `~i` during a session to inspect transport, post-quantum key exchange, uptime, and traffic counters.
- **Installer and updater improvements:** `install.sh` offers optional `ufw`/`firewalld` rule setup and detects NAT/CGNAT to print router port-forwarding hints. `qsh update` warns and refuses to overwrite custom-feature or `hardened`/`pam` builds unless `--force` is passed.

## Downloads

Static Linux binaries (musl) for x86_64 and aarch64, macOS (Apple Silicon and Intel), Windows (qsh and qshd), and a native Android build for Termux (`qsh-aarch64-android`).

```sh
curl -fsSL https://github.com/VLOD-ZDOV/quic-ssh/releases/latest/download/install.sh | sh
```

Already installed: `qsh update`. The release includes installers, `SHA256SUMS`, and `SHA256SUMS.sig`.
