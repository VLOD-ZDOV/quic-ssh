# qsh 2.5.0

## Security fixes

All users running `qsh` or `qshd` are recommended to upgrade.

- **Maintenance lockout file (`/etc/nologin`) could be bypassed (`qshd` v1.9.0 - v2.4.0):** If `/etc/nologin` existed as an unreadable file or a broken symlink, `qshd` still let regular users log in. `qshd` now blocks non-root logins whenever `/etc/nologin` is present.
- **Session reconnect could weaken key restrictions or skip 2FA (`qshd` v0.5.0 - v2.4.0):** Reconnecting to a persistent session checked only the account ID and applied server-level limits too late. `qshd` now enforces server limits first and requires the reconnecting key to have the exact same restrictions as the key that started the session.
- **Revoked certificates could still be accepted (`qshd` v0.8.0 - v2.4.0):** When reading OpenSSH revocation lists (KRL), `qshd` could miss revoked certificate serial numbers after the first range or mishandle large serial ranges. Revocation lists are now checked completely.
- **UDP port forwarding ran as root in system mode (`qshd` v2.2.0 - v2.4.0):** Local and remote UDP forwards opened sockets as root instead of the logged-in user, bypassing per-user firewall rules and port limits. UDP forwarding now runs with the user's own permissions, matching TCP and Unix socket forwarding.
- **Hole punching (`qsh punch`) could be hijacked by reflected packets (`qsh` v1.4.0 - v2.4.0):** Both peers used the same authentication key in both directions, so an attacker could bounce a peer's own packet back to disrupt or redirect the connection. `qsh punch` now uses separate keys for each direction.
- **Remote port forwards had no limit on open listeners or connections (`qshd` v0.4.0 - v2.4.0):** A logged-in client could open unlimited `-R` listeners or flood a listener until the server ran out of file descriptors. `qshd` now caps listeners per connection (64) and active connections per listener (1024), and cleans them up on disconnect.
- **Unsafe host names could reach shell commands in SSH config (`qsh` v1.0.0 - v2.4.0):** Custom host aliases (`HostKeyAlias`) and `-o` command-line overrides were not fully checked before being passed to `Match exec` or saved to `known_hosts`. All host and user names are now validated before running commands or saving host keys.
- **Brief weak file permissions during config and state saves (`qsh`/`qshd` v0.9.0 - v2.4.0):** Private files replaced atomically were briefly created with default permissions before being locked down to owner-only (`0600`). Temporary files are now created owner-only from the start.
- **Built-in SFTP path and handle fixes (`qshd` v1.5.0 - v2.4.0):** Path expansion commands now reject NUL bytes, and long SFTP sessions can no longer overwrite active file handles if the handle counter wraps around.
- **Compression could be turned on even in builds without compression (`qshd` v1.6.0 - v2.4.0):** Persistent and Windows terminal sessions accepted compression requests even when `qshd` was built with compression disabled. This is now strictly blocked.
- **Compressed terminal output could exceed the memory cap (`qsh` v1.6.0 - v2.4.0):** A server sending multi-part compressed frames could make the client unpack more than the 4 MiB limit per message. All parts of a frame now share one 4 MiB cap.
- **UDP forwarding resource limits and cleanup (`qsh`/`qshd` v2.2.0 - v2.4.0):** Added limits on local UDP flows, duplicate flow checks, connection timeouts, and automatic cleanup when a forward closes.

## New features

- **`qshd ui`:** Interactive server configuration editor with 5 sections (Network, Auth, Sessions, Per-User rules with quick presets, and a live Security Audit), one-key `H` HTTPS/Cloudflare setup with a ready-to-paste Caddyfile snippet, and safe backups on save.
- **`qsh ui` improvements:** One-key `i` to install `qshd` on a remote server over SSH, `F` to forget a saved host key, `f` for port-forwarding presets, `u` for a visual file upload picker, `S` for saved command snippets, HTTPS tunnel settings in the connection form, and live/resumable session badges.
- **Automatic HTTPS tunnel mode and faster Cloudflare support:** `HTTPSMode auto` tries the fast streaming mode first and falls back to `packet-up` automatically when a proxy buffers uploads. `packet-up` now sends upload chunks in parallel for noticeably lower latency through Cloudflare.
- **Seamless network switching (QUIC migration):** Active QUIC connections now recover across Wi-Fi, mobile, and VPN IP changes without dropping open terminals or port forwards, while still honoring `-b`/`-B` bind settings.
- **Session recording and live connection info:** Record terminal sessions to standard asciinema `.cast` files (`--record file.cast`), and press `~i` during a session to see transport type, post-quantum encryption status, uptime, and traffic stats.
- **Installer and updater improvements:** `install.sh` can open firewall ports (`ufw`/`firewalld`) and warns about NAT/CGNAT with port-forwarding hints. `qsh update` refuses to overwrite custom, hardened, or PAM builds unless `--force` is passed.

## Downloads

Static Linux binaries (musl) for x86_64 and aarch64, macOS (Apple Silicon and Intel), Windows (`qsh` and `qshd`), and a native Android build for Termux (`qsh-aarch64-android`).

```sh
curl -fsSL https://github.com/VLOD-ZDOV/quic-ssh/releases/latest/download/install.sh | sh
```

Already installed: `qsh update`. The release includes installers, `SHA256SUMS`, and `SHA256SUMS.sig`.
