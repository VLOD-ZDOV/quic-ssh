# qsh 2.5.1

## Security fixes

All users running `qsh` or `qshd` are recommended to upgrade to 2.5.1.

### High

- **High memory usage before login over TCP and HTTPS tunnels (`qshd` v0.1.0 - v2.5.0; amplified in v1.0.5):** An unauthenticated client could open hundreds of streams before logging in and make `qshd` buffer up to 512 MiB per connection. `qshd` now closes TCP and HTTPS-backend connections immediately if a client opens too many streams before authenticating.
- **Login slots could be locked forever by a stalled QUIC client (`qshd` v0.2.0 - v2.5.0):** A QUIC client that refused to receive server responses while keeping the connection alive could hold a pre-login slot indefinitely without being penalized, blocking new logins. The entire login sequence now shares one `login_grace_time` timeout, after which the client is disconnected and penalized.
- **2FA, TOTP timeout, and chroot bypass when resuming a session (`qshd` v0.5.0 - v2.5.0; chroot since v1.0.0, TOTP timeout since v1.1.0, `-N` hold since v1.6.0):** A session or `-N` hold opened from a network without 2FA or chroot could be resumed from an external IP where 2FA or chroot is required. Reconnecting could also keep extending port forwarding after `totp_valid_for` expired. `qshd` now requires matching chroot rules on resume, asks for a fresh TOTP code if the session never passed 2FA or its TOTP window expired, and blocks new forwards on expired resumed connections.
- **Server UI "Tunnel-only" preset still allowed commands and file access (`qshd` v2.5.0):** The "Tunnel-only user" preset in `qshd ui` turned off interactive terminals but still allowed running commands (`qsh host cmd`), copying files (`qsh cp`), SFTP, and agent/X11/Unix socket forwarding. The preset now forces `/usr/sbin/nologin` and disables agent, X11, and Unix socket forwarding.
- **Shared connections and session restore could mix up different servers (`qsh` v0.8.0 - v2.5.0; session restore since v1.6.0, HTTPS paths since v2.3.0):** Two different servers sharing the same hostname, port, and username (for example, different HTTPS paths on one proxy, different jump hosts, `ProxyCommand`, or `HostKeyAlias`) could reuse the same ControlMaster socket or send a session resume token to the wrong server. Connection hashes are now 128-bit and include all routing/alias fields, and `qsh` verifies the host key before reusing a shared connection.
- **Reverse-proxied clients passed IP checks as localhost (`qshd` v2.3.0 - v2.5.0):** In `http_path` mode behind Caddy, Nginx, or Cloudflare, external clients appeared to come from `127.0.0.1` / `::1`, passing IP rules in `[[match]]`, `allow_users`, `authorized_keys` (`from=`), certificates (`source-address`), and PAM. `qshd` now treats proxied client IPs as unknown, rejects IP-based allow rules in `http_path` mode, does not pass `127.0.0.1` to PAM, and refuses configs that mix `http_path` with IP rules.
- **Easy lockout of all users behind a reverse proxy (`qshd` v2.3.0 - v2.5.0):** Because all proxied users arrive from loopback, just 8 (or 4 in hardened builds) slow login attempts hit the per-IP startup limit and blocked everyone. Binding `127.0.0.2` could also trigger a self-ban. In `http_path` mode, the per-IP limit now matches the total startup limit, all of `127.0.0.0/8` and `::1` are exempt from bans, and overloaded servers return HTTP 503 right away instead of 200 OK followed by a drop.
- **One unauthenticated HTTPS `packet-up` client could disconnect all others (`qshd` v2.4.0 - v2.5.0):** Upload chunk slots were shared globally with no per-session cap, so one attacker could exhaust all 128 slots and break active sessions with HTTP 503 errors. Each session is now limited to 12 in-flight upload chunks with a short queue timeout.
- **Stalled TCP connections could leak sockets past the connection limit (`qshd` v0.1.0 - v2.5.0):** After a login finished or failed, a background shutdown step waited without a timeout if the client stopped reading, leaking file descriptors beyond `max_connections`. Shutdown now times out after 2 seconds and drops the socket.

### Medium

- **QUIC network switching bypassed IP rules and logs (`qshd` v0.1.0 - v2.5.0):** `qshd` remembered only the IP address from the initial handshake, so a client switching IPs mid-session was not re-checked against IP bans or key restrictions, and logs showed the old IP. `qshd` now tracks the live peer IP, disables QUIC migration when IP rules are configured, and closes connections that migrate away from IP-restricted keys or onto banned addresses.
- **Slow HTTP/2 readers could keep HTTPS tunnel slots busy for hours (`qshd`/`qsh` v2.3.0 - v2.5.0):** Allowing 1 byte every 29 seconds reset the flow-control timeout repeatedly, and closing the server session did not cancel a stalled HTTP/2 write. Each write now has one total deadline, and server pipes stop promptly when the session ends.
- **Post-quantum handshakes could stall other QUIC users (`qsh`/`qshd` v2.0.0 - v2.5.0):** Each ML-KEM-768 handshake spawned a new 4 MiB OS thread while holding QUIC's main endpoint lock, briefly pausing UDP traffic for all active sessions. Linux/macOS/BSD builds now run directly on worker threads without spawning threads, while Windows and static Linux (musl) builds reuse a small fixed worker pool.
- **`IdentitiesOnly yes` and explicit `IdentityFile` still fell back to default keys (`qsh` v0.5.0 - v2.5.0):** If configured key files were RSA, ECDSA, FIDO, `.pub`, or missing, `qsh` silently loaded `~/.ssh/id_ed25519` or `~/.config/qsh/id_ed25519`, sent it during login, and could add it to `ssh-agent`. `qsh` now respects `IdentitiesOnly` and explicit `IdentityFile` lists and matches `.pub` files against agent keys.
- **`qsh ui` and `qsh doctor` leaked real IP when `ProxyCommand` was set (`qsh` v1.0.0 - v2.5.0):** Automatic background checks in `qsh ui` and diagnostics in `qsh doctor` resolved DNS and connected directly even for hosts configured with `ProxyCommand` (such as Tor, SOCKS, or a bastion). Both now skip direct checks when `ProxyCommand` is used.
- **Untrusted servers could send terminal escape codes before login (`qsh` v0.1.0 - v2.5.0):** A malicious server or network attacker could put terminal escape sequences or hidden bidi characters in a QUIC close message before host key verification. Error messages from QUIC and client error printers are now stripped of control and hidden characters.
- **Wildcard file downloads could print terminal escape codes (`qsh` v2.1.0 - v2.5.0):** Malicious filenames returned for `qsh cp host:'*.log'` were printed raw to the terminal. Control and hidden characters are now rejected in wildcard matches and sanitized in progress output.
- **Windows file copies could escape the destination folder (`qsh` v0.6.0 - v2.5.0; wildcards since v2.1.0):** Server-supplied names like `C:evil.bat`, NTFS alternate data streams (`file:stream`), or Windows device names (`CON`, `NUL`, `COM1`) were not blocked in `qsh cp`. All copy paths now enforce the same Windows filename safety checks used by recursive `cp -r`.
- **Broken `KnownHostsCommand` silently skipped host key checks (`qsh` v1.0.0 - v2.5.0):** If `KnownHostsCommand` failed to run or returned an error, `qsh` logged a warning and connected anyway without revoked keys or dynamic pins. Any failure now aborts the connection.
- **One-click `qshd` install from `qsh ui` skipped signature verification (`qsh` v2.5.0):** Pressing `i` in `qsh ui` piped the remote `install.sh` directly to `sh` without checking the signed release manifest and ran plain `ssh` without the host's configured options. `qsh ui` now verifies the signed `SHA256SUMS` locally with the built-in release key, verifies `install.sh` on the server before running it, and uses the resolved SSH options.
- **Path traversal in host names and unsafe control socket cleanup (`qsh` v0.2.0 - v2.5.0; control socket since v0.8.0):** Host names allowed `/` and `..`, which could escape folders when expanded into paths like `ControlPath` or `Include`, and stale control socket cleanup could delete a regular file if one existed at that path. Host names now forbid path separators, brackets, and `..`, and control socket setup refuses to overwrite anything that is not a Unix socket.
- **macOS chroot helper ran after entering chroot (`qshd` v1.0.0 - v2.5.0):** On macOS, built-in helpers like `internal-sftp` tried to execute `qshd` again after entering a chroot, breaking chrooted SFTP and risking running a writable binary inside the chroot. macOS now drops privileges in-process and runs built-in helpers directly, matching Linux.
- **Installer could create a root service pointing to a user-writable folder (`install.sh` v1.0.3 - v2.5.0):** Setting a non-existent `QSH_BIN_DIR` inside `$HOME` when `sudo` was available could register a root system service pointing inside the user's home folder. `install.sh` now checks that the entire directory path up to `/` is owned by root and not writable by others before creating a system service, and safely quotes file paths.

### Low and hardening

- **Custom `known_hosts` isolation (`qsh` v0.5.0 - v2.5.0):** Default OpenSSH `known_hosts` files are no longer read when `UserKnownHostsFile` or `GlobalKnownHostsFile none` overrides them, and symlinked system files (such as on NixOS) no longer break connections.
- **Line length limit in `qsh multi` (`qsh` v0.8.0 - v2.5.0):** Output lines are now capped at 64 KiB so a misbehaving host sending endless text without newlines cannot exhaust client RAM.
- **Smaller pre-login message limits (`qshd` v0.1.0 - v2.5.0):** Key, password, TOTP, and pairing messages before login now use tight size limits instead of the full 1 MiB session limit.
- **Smaller pre-login QUIC datagram buffer (`qshd` v2.2.0 - v2.5.0):** Reduced the server QUIC datagram receive buffer from 1 MiB to 64 KiB before login.
- **One pairing code can only pair one device (`qshd` v1.0.6 - v2.5.0):** Two clients connecting at the exact same moment with the same code can no longer both succeed before the code is removed.
- **Clean termination of timed-out helpers (`qshd` v0.1.0 - v2.5.0):** Short-lived pairing/key helpers are now always terminated if the login times out.
- **Locked accounts and chroot shell enforcement (`qshd` v0.2.0 - v2.5.0; chroot since v1.0.1):** With `use_pam = false` on Linux, accounts explicitly locked in `/etc/shadow` (for example with `passwd -l`, `usermod -L`, or `*LK*`) are now also blocked from logging in by key while passwordless key-only accounts keep working, and `chroot_directory` no longer lets accounts with restricted shells (`nologin`, `git-shell`) run `qsh cp`.

## Bug fixes

- **`qshd ui` tab navigation (`qshd` v2.5.0):** On the `Per-User` tab, pressing `1`-`5` now switches sections just like on every other tab, `Left`/`Right` arrows also switch tabs, and the quick rule presets moved to `f`, `t`, `n`, and `b`.

## Downloads

Static Linux binaries (musl) for x86_64 and aarch64, macOS (Apple Silicon and Intel), Windows (`qsh` and `qshd`), and a native Android build for Termux (`qsh-aarch64-android`).

```sh
curl -fsSL https://github.com/VLOD-ZDOV/quic-ssh/releases/latest/download/install.sh | sh
```

Already installed: `qsh update`. The release includes installers, `SHA256SUMS`, and `SHA256SUMS.sig`.
