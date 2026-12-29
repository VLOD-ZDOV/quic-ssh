#!/bin/sh
# qsh installer for Linux, macOS and Termux:
#   curl -fsSL https://github.com/VLOD-ZDOV/quic-ssh/releases/latest/download/install.sh | sh
# Asks what to install. Without a terminal, or to skip the questions:
#   ... | sh -s -- --client | --server [--service | --no-service] [--share | --no-share]
#                  [--port N] [--totp off|optional|required] [--defaults]
# QSH_VERSION=v1.0.2 picks a release (default: the latest), QSH_BIN_DIR the install directory.
set -eu

REPO=VLOD-ZDOV/quic-ssh

say() { printf '%s\n' "$*"; }
die() { printf 'qsh install: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<EOF
Usage: install.sh [--client | --server | --update] [--service | --no-service] [--share | --no-share]
                  [--port N] [--totp off|optional|required] [--open-firewall | --no-firewall] [--defaults]
  --client         install qsh only
  --update         update what is installed in QSH_BIN_DIR (what qsh update runs)
  --server         install qsh and qshd
  --service        run qshd as a service that starts at boot
  --no-service     do not set up a service
  --share          one connection per host for 10 minutes (ControlMaster): later
                   qsh runs to it skip the login and its one-time code
  --no-share       leave the client config as it is
  --port N         qshd listens on port N (UDP and TCP; default 4422)
  --totp MODE      one-time codes: off, optional (for who sets them up, the
                   default) or required
  --open-firewall  open the qshd port (UDP and TCP) in ufw or firewalld if active
  --no-firewall    do not touch firewall rules
  --defaults       ask nothing more: what is not given keeps its default
Without options it asks. QSH_VERSION picks a release, QSH_BIN_DIR the directory.
EOF
}

what='' service='' share='' port='' totp='' firewall='' defaults=no
next=''
for a in "$@"; do
    case $next in
        port) port=$a; next=''; continue ;;
        totp) totp=$a; next=''; continue ;;
    esac
    case $a in
        --port) next=port ;;
        --port=*) port=${a#--port=} ;;
        --totp) next=totp ;;
        --totp=*) totp=${a#--totp=} ;;
        --defaults) defaults=yes ;;
        --client) what=client ;;
        --server) what=server ;;
        --update) what=update ;;
        --service) service=yes ;;
        --no-service) service=no ;;
        --share) share=yes ;;
        --no-share) share=no ;;
        --open-firewall) firewall=yes ;;
        --no-firewall) firewall=no ;;
        -h | --help) usage; exit 0 ;;
        *) die "unknown option: $a" ;;
    esac
done
[ -z "$next" ] || die "--$next needs a value"
case $port in
    "" | default) port='' ;;
    *[!0-9]* | 0) die "--port: not a port number: $port" ;;
    *) [ "$port" -le 65535 ] || die "--port: not a port number: $port" ;;
esac
case $totp in
    "" | default | off | optional | required) [ "$totp" = default ] && totp='' ;;
    *) die "--totp: off, optional or required, not $totp" ;;
esac

# Piped into sh, stdin is this script, so questions go to the terminal.
has_tty() { (exec </dev/tty) 2>/dev/null; }
ask() {
    printf '%s' "$1" >/dev/tty
    read -r REPLY </dev/tty || REPLY=
}

os=$(uname -s)
arch=$(uname -m)
case $arch in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) die "no prebuilt binaries for $arch; build from source (see the README)" ;;
esac
case $os in
    Linux)
        case ${PREFIX:-} in
            *com.termux*) plat=android ;;
            *) plat=linux ;;
        esac ;;
    Darwin) plat=macos ;;
    MINGW* | MSYS* | CYGWIN*) die "on Windows run in PowerShell: irm https://github.com/$REPO/releases/latest/download/install.ps1 | iex" ;;
    *) die "no prebuilt binaries for $os; build from source (see the README)" ;;
esac
[ "$plat" = android ] && [ "$arch" != aarch64 ] && die "the Termux build is for aarch64 only"

if [ -z "$what" ]; then
    if has_tty; then
        say "qsh installer ($plat, $arch)"
        say "  1) client only (qsh)"
        say "  2) client and server (qsh + qshd)"
        ask "Choose [1]: "
        case $REPLY in
            2) what=server ;;
            "" | 1) what=client ;;
            *) die "unknown choice: $REPLY" ;;
        esac
    else
        what=client
    fi
fi
if [ "$what" = server ] && [ -z "$service" ]; then
    if has_tty; then
        ask "Run qshd as a service that starts at boot? [Y/n]: "
        case $REPLY in
            "" | [Yy]*) service=yes ;;
            *) service=no ;;
        esac
    else
        service=no
    fi
fi

# A few settings of qshd, asked once. Enter keeps the default, s skips the
# question; either way the config keeps that setting commented out.
if [ "$what" = server ] && [ "$defaults" = no ] && has_tty; then
    say ""
    say "qshd settings (Enter: the default in brackets, s: skip):"
    while [ -z "$port" ]; do
        ask "  Port for UDP and TCP [4422]: "
        case $REPLY in
            "" | [Ss]) break ;;
            *[!0-9]* | 0) say "  A number from 1 to 65535, please." ;;
            *) if [ "$REPLY" -le 65535 ]; then port=$REPLY; else say "  A number from 1 to 65535, please."; fi ;;
        esac
    done
    while [ -z "$totp" ]; do
        ask "  One-time codes: off, optional (for who sets them up), required [optional]: "
        case $REPLY in
            "" | [Ss]) break ;;
            off | optional | required) totp=$REPLY ;;
            *) say "  off, optional or required, please." ;;
        esac
    done
fi
[ "$port" = 4422 ] && port=''
[ "$totp" = optional ] && totp=''

# root: how to run commands as root ("" when we are root, "none" when we cannot).
if [ "$(id -u)" = 0 ]; then
    root=
elif command -v sudo >/dev/null 2>&1; then
    root=sudo
elif command -v doas >/dev/null 2>&1; then
    root=doas
else
    root=none
fi
as_root() {
    [ "$root" = none ] && die "need root for: $*"
    $root "$@"
}

if [ "$plat" = android ]; then
    bin=${QSH_BIN_DIR:-$PREFIX/bin}
elif [ -n "${QSH_BIN_DIR:-}" ]; then
    bin=$QSH_BIN_DIR
elif [ "$root" != none ]; then
    bin=/usr/local/bin
else
    bin=$HOME/.local/bin
fi

update=no
if [ "$what" = update ]; then
    update=yes service=no
    [ -x "$bin/qsh" ] || die "no qsh in $bin"
    if [ -x "$bin/qshd" ]; then what=server; else what=client; fi
    have=$("$bin/qsh" --version 2>&1 | awk '{ print $2 }')
    if [ -n "${QSH_VERSION:-}" ]; then
        tag=$QSH_VERSION
    elif command -v curl >/dev/null 2>&1; then
        tag=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" 2>/dev/null) || tag=
        tag=${tag##*/}
    else
        tag=
    fi
    if [ -n "$have" ] && [ "v$have" = "$tag" ]; then
        say "qsh $have is up to date"
        exit 0
    fi
fi

fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$2" "$1"
    else
        die "need curl or wget"
    fi
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' INT TERM

if [ -n "${QSH_VERSION:-}" ]; then
    url=https://github.com/$REPO/releases/download/$QSH_VERSION
else
    url=https://github.com/$REPO/releases/latest/download
fi
name=qsh-$arch-$plat
say "Downloading $name.tar.gz"
fetch "$url/$name.tar.gz" "$tmp/$name.tar.gz" || die "download failed: $url/$name.tar.gz"
# QSH_SUMS: a SHA256SUMS that `qsh update` has checked the release signature of.
if [ -n "${QSH_SUMS:-}" ]; then
    cp "$QSH_SUMS" "$tmp/SHA256SUMS" || die "cannot read $QSH_SUMS"
else
    fetch "$url/SHA256SUMS" "$tmp/SHA256SUMS" || die "download failed: $url/SHA256SUMS"
fi

want=$(awk -v f="$name.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
[ -n "$want" ] || die "$name.tar.gz is not in SHA256SUMS"
if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$tmp/$name.tar.gz" | awk '{ print $1 }')
else
    got=$(shasum -a 256 "$tmp/$name.tar.gz" | awk '{ print $1 }')
fi
[ "$got" = "$want" ] || die "checksum mismatch for $name.tar.gz"
tar xzf "$tmp/$name.tar.gz" -C "$tmp"
dist=$tmp/$name

# True iff $1 and every parent up to / is a root-owned directory not writable by
# group or others (022), so a root service cannot be tricked into running a
# binary a non-root user can swap or rename.
dir_root_safe() {
    d=$(cd "$1" 2>/dev/null && pwd -P) || return 1
    while :; do
        if [ "$plat" = macos ]; then
            info=$(stat -f '%u %Lp' "$d" 2>/dev/null) || return 1
        else
            info=$(stat -c '%u %a' "$d" 2>/dev/null) || return 1
        fi
        owner=${info%% *}
        mode=${info##* }
        [ "$owner" = 0 ] || return 1
        # Check group/other write bits (022) in octal mode.
        [ $(( (0$mode) & 022 )) -eq 0 ] || return 1
        [ "$d" = / ] && return 0
        d=$(dirname "$d")
    done
}

# Nearest existing ancestor of a path (to decide whether creating $bin needs root).
nearest_dir() {
    d=$1
    while [ ! -e "$d" ]; do
        parent=$(dirname "$d")
        [ "$parent" = "$d" ] && break
        d=$parent
    done
    printf '%s\n' "$d"
}

if [ -d "$bin" ] && [ -w "$bin" ]; then
    sudo_bin=
elif [ ! -e "$bin" ] && [ -w "$(nearest_dir "$bin")" ]; then
    mkdir -p "$bin"
    sudo_bin=
elif [ "$root" = none ]; then
    mkdir -p "$bin"
    sudo_bin=
else
    sudo_bin=$root
    $sudo_bin mkdir -p "$bin"
fi
if [ "$what" = server ]; then
    $sudo_bin install -m755 "$dist/qsh" "$dist/qshd" "$bin/"
else
    $sudo_bin install -m755 "$dist/qsh" "$bin/"
fi
if [ "$what" = server ]; then say "Installed qsh and qshd to $bin"; else say "Installed qsh to $bin"; fi

qshd=$(cd "$bin" && pwd -P)/qshd
case $qshd in
    *"
"*) die "install path cannot contain a newline" ;;
esac
# A root service must only run a binary whose entire parent chain is root-owned
# and non-writable by others (prevents LPE via QSH_BIN_DIR=$HOME/bin).
if { [ "$(id -u)" = 0 ] || [ -n "$sudo_bin" ]; } && dir_root_safe "$bin"; then
    sys=yes
else
    sys=no
fi
svc_dir=
[ "$plat" = macos ] && svc_dir=/Library/qsh
[ "$plat" = linux ] && svc_dir=/usr/lib/qsh
if [ -n "$svc_dir" ] && [ "$what" = server ] && [ "$root" != none ]; then
    if [ "$sys" = no ] && [ "$service" = yes ] && [ -z "${QSH_BIN_DIR:-}" ]; then
        # /usr/local/bin is often user-owned (Homebrew on macOS) or group-writable
        # (Debian/Ubuntu staff, CI runners). Put the root service binary in a
        # root-only directory so non-root users cannot replace it.
        $root install -d -o 0 -g 0 -m755 "$svc_dir"
        $root install -o 0 -g 0 -m755 "$dist/qshd" "$svc_dir/qshd"
        if dir_root_safe "$svc_dir"; then
            qshd=$svc_dir/qshd
            sys=yes
            say "Installed root service binary to $qshd"
        fi
    elif [ "$update" = yes ] && [ -x "$svc_dir/qshd" ] && dir_root_safe "$svc_dir"; then
        $root install -o 0 -g 0 -m755 "$dist/qshd" "$svc_dir/qshd"
    fi
fi
# Units from before KillMode=process: a restart would end tmux and other
# jobs started from qsh sessions, which sshd keeps.
keep_jobs() { # unit drop-in-dir [root]
    if ! grep -qs '^KillMode=' "$1" "$2"/*.conf; then
        ${3:-} mkdir -p "$2"
        printf '[Service]\nKillMode=process\n' >"$tmp/killmode"
        ${3:-} cp "$tmp/killmode" "$2/killmode.conf"
        say "Wrote $2/killmode.conf (a restart keeps tmux and nohup jobs, as with sshd)"
        return 0
    fi
    return 1
}
# A unit that is already there may be edited by the admin: keep it.
put_unit() { # src dest [root]
    if [ -e "$2" ]; then
        say "Keeping the existing $2"
        keep_jobs "$2" "$2.d" "${3:-}" || true
    else
        esc_qshd=$(printf '%s' "$qshd" | sed 's/[\\&|]/\\&/g')
        sed "s|/usr/local/bin/qshd|$esc_qshd|g" "$1" >"$tmp/unit"
        ${3:-} mkdir -p "$(dirname "$2")"
        ${3:-} cp "$tmp/unit" "$2"
        say "Wrote $2"
    fi
}

service_linux() {
    if [ ! -d /run/systemd/system ]; then
        say "No systemd here: start '$qshd serve' with your init system (see the README)."
        return
    fi
    if [ "$sys" = yes ]; then
        put_unit "$dist/contrib/qshd.service" /etc/systemd/system/qshd.service "$root"
        as_root systemctl daemon-reload
        as_root systemctl enable --quiet qshd
        as_root systemctl restart qshd
        say "qshd runs as a system service (every user can log in): systemctl status qshd"
    else
        [ "$(id -u)" = 0 ] && die "a system service needs a root-owned directory; $bin is not root-only"
        put_unit "$dist/contrib/qshd-user.service" "$HOME/.config/systemd/user/qshd.service"
        systemctl --user daemon-reload
        systemctl --user enable --quiet qshd
        systemctl --user restart qshd
        loginctl enable-linger "$(id -un)" 2>/dev/null ||
            say "Run 'loginctl enable-linger' to keep qshd running after you log out."
        say "qshd runs as a user service (only you can log in): systemctl --user status qshd"
    fi
}

service_macos() {
    [ "$sys" = yes ] || die "a launchd service needs qshd installed by root; $bin is writable by you"
    put_unit "$dist/contrib/qshd.plist" /Library/LaunchDaemons/qshd.plist "$root"
    if as_root launchctl print system/qshd >/dev/null 2>&1; then
        as_root launchctl kickstart -k system/qshd
    else
        as_root launchctl bootstrap system /Library/LaunchDaemons/qshd.plist
    fi
    say "qshd runs as a launchd service; log: /var/log/qshd.log"
}

service_android() {
    sv=$PREFIX/var/service/qshd
    if [ -e "$sv/run" ]; then
        say "Keeping the existing $sv/run"
    else
        mkdir -p "$sv"
        printf '#!%s/bin/sh\nexec %s serve 2>&1\n' "$PREFIX" "$qshd" >"$sv/run"
        chmod 755 "$sv/run"
        say "Wrote $sv/run"
    fi
    if command -v sv-enable >/dev/null 2>&1 && sv-enable qshd 2>/dev/null; then
        sv restart qshd >/dev/null 2>&1 || true
        say "qshd runs as a Termux service: sv status qshd"
    else
        say "To run it as a service: pkg install termux-services, restart Termux, then sv-enable qshd"
    fi
}

# On an update, restart a running service so it uses the new qshd.
restart_running() {
    running=
    case $plat in
        linux)
            if [ -d /run/systemd/system ]; then
                if systemctl is-active --quiet qshd 2>/dev/null; then
                    running=system
                elif systemctl --user is-active --quiet qshd 2>/dev/null; then
                    running=user
                fi
            fi ;;
        macos)
            if [ "$root" != none ] && $root launchctl print system/qshd >/dev/null 2>&1; then
                running=launchd
            fi ;;
        android)
            if command -v sv >/dev/null 2>&1 && sv status qshd 2>/dev/null | grep -q '^run'; then
                running=runit
            fi ;;
    esac
    [ -n "$running" ] || return 0
    say "Restarting qshd closes the qsh sessions open on this machine."
    if has_tty; then
        ask "Restart the qshd service now? [Y/n]: "
        case $REPLY in
            "" | [Yy]*) ;;
            *) say "Restart it later to use the new qshd."; return 0 ;;
        esac
    fi
    case $running in
        system)
            # The update path keeps the unit too: give an old one KillMode=process.
            if keep_jobs "$(systemctl show -P FragmentPath qshd)" /etc/systemd/system/qshd.service.d "$root"; then
                as_root systemctl daemon-reload
            fi
            as_root systemctl restart qshd ;;
        user)
            if keep_jobs "$(systemctl --user show -P FragmentPath qshd)" "$HOME/.config/systemd/user/qshd.service.d"; then
                systemctl --user daemon-reload
            fi
            systemctl --user restart qshd ;;
        launchd) as_root launchctl kickstart -k system/qshd ;;
        runit) sv restart qshd >/dev/null ;;
    esac
    say "Restarted the qshd service"
}

# Writes the settings asked for into qshd's config (created first, all
# commented out); one already set by hand is left as it is.
configure_qshd() {
    [ -n "$port$totp" ] || return 0
    if [ "$sys" = yes ]; then
        as_root "$qshd" init >/dev/null
        cfg=/etc/qsh/config.toml
    else
        "$qshd" init >/dev/null
        cfg=$HOME/.config/qsh/qshd.toml
    fi
    if [ "$sys" = yes ]; then as_root cat "$cfg" >"$tmp/config"; else cat "$cfg" >"$tmp/config"; fi
    for kv in ${port:+"listen=\"[::]:$port\""} ${totp:+"totp=\"$totp\""}; do
        key=${kv%%=*} val=${kv#*=}
        if grep -q "^${key}[[:space:]]*=" "$tmp/config"; then
            say "$cfg already sets $key; left as it is"
            continue
        fi
        # The commented-out default becomes the setting; else it goes at the top.
        if grep -q "^# $key = " "$tmp/config"; then
            sed "s|^# $key = .*|$key = $val|" "$tmp/config" >"$tmp/config.new"
        else
            { printf '%s = %s\n' "$key" "$val"; cat "$tmp/config"; } >"$tmp/config.new"
        fi
        mv "$tmp/config.new" "$tmp/config"
        say "Set $key = $val in $cfg"
    done
    # tee keeps the file's owner and mode.
    if [ "$sys" = yes ]; then as_root tee "$cfg" <"$tmp/config" >/dev/null; else cat "$tmp/config" >"$cfg"; fi
}

is_private_ipv4() {
    case $1 in
        10.* | 127.* | 192.168.* | 169.254.* | 0.*) return 0 ;;
        172.1[6-9].* | 172.2[0-9].* | 172.3[0-1].*) return 0 ;;
        100.6[4-9].* | 100.[7-9][0-9].* | 100.1[0-1][0-9].* | 100.12[0-7].*) return 0 ;;
        *) return 1 ;;
    esac
}

behind_nat() {
    ips=''
    if command -v ip >/dev/null 2>&1; then
        ips=$(ip -4 -o addr show scope global 2>/dev/null | awk '{ sub(/\/.*/, "", $4); print $4 }')
    elif command -v ifconfig >/dev/null 2>&1; then
        ips=$(ifconfig 2>/dev/null | awk '/inet / && $2 != "127.0.0.1" { sub(/^addr:/, "", $2); print $2 }')
    fi
    [ -n "$ips" ] || return 1
    for ip in $ips; do
        is_private_ipv4 "$ip" || return 1
    done
    return 0
}

detect_firewall() {
    [ "$sys" = yes ] || return 0
    if command -v ufw >/dev/null 2>&1 && $root ufw status 2>/dev/null | grep -qi 'Status: active'; then
        printf '%s\n' ufw
    elif command -v firewall-cmd >/dev/null 2>&1 && $root firewall-cmd --state >/dev/null 2>&1; then
        printf '%s\n' firewalld
    fi
}

fw_opened=no
maybe_open_firewall() {
    [ "$firewall" = no ] && return 0
    fw=$(detect_firewall)
    [ -n "$fw" ] || return 0
    fw_port=${port:-4422}
    if [ -z "$firewall" ]; then
        if [ "$defaults" = no ] && has_tty; then
            ask "Open port $fw_port (UDP and TCP) in $fw? [Y/n]: "
            case $REPLY in
                "" | [Yy]*) firewall=yes ;;
                *) firewall=no; return 0 ;;
            esac
        else
            return 0
        fi
    fi
    case $fw in
        ufw)
            as_root ufw allow "$fw_port/udp" >/dev/null
            as_root ufw allow "$fw_port/tcp" >/dev/null
            say "Opened port $fw_port (UDP and TCP) in ufw"
            fw_opened=yes ;;
        firewalld)
            as_root firewall-cmd --permanent --add-port="$fw_port/udp" --add-port="$fw_port/tcp" >/dev/null
            as_root firewall-cmd --reload >/dev/null
            say "Opened port $fw_port (UDP and TCP) in firewalld"
            fw_opened=yes ;;
    esac
}

if [ "$what" = server ]; then
    [ "$update" = yes ] || configure_qshd
    if [ "$service" = yes ]; then
        "service_$plat"
    else
        restart_running
    fi
    [ "$update" = yes ] || maybe_open_firewall
fi

# Connection sharing for the client (`--share`), unless its config already has a say.
share_connections() {
    dir="$HOME/.config/qsh"
    cfg="$dir/config"
    # qsh creates the config (all commented out) on its first start: the
    # block below goes after it.
    "$bin/qsh" -V >/dev/null 2>&1 || true
    if grep -qi '^[[:space:]]*ControlMaster' "$cfg" 2>/dev/null; then
        say "$cfg already sets ControlMaster; left as it is"
        return 0
    fi
    [ -d "$dir" ] || { mkdir -p "$dir" && chmod 700 "$dir"; }
    gap=''
    [ -s "$cfg" ] && gap=yes
    {
        [ -n "$gap" ] && echo
        echo "# One connection per host for 10 minutes after the last use: later qsh and"
        echo "# qsh cp runs to it skip the login, and its one-time code. 'qsh -O exit HOST' ends it."
        echo "Host *"
        echo "    ControlMaster auto"
        echo "    ControlPersist 10m"
    } >>"$cfg"
    chmod 600 "$cfg"
    say "Turned on connection sharing in $cfg"
}
if [ "$update" != yes ] && [ -z "$share" ] && has_tty; then
    ask "Share one connection per host for 10 minutes, so a one-time code is typed once? [y/N]: "
    case $REPLY in
        [Yy]*) share=yes ;;
        *) share=no ;;
    esac
fi
[ "$share" = yes ] && share_connections

if [ "$update" = yes ]; then
    say "Updated to $("$bin/qsh" --version 2>&1 | awk '{ print $2 }')"
    exit 0
fi
case :$PATH: in
    *:"$bin":*) ;;
    *) say "Add $bin to your PATH." ;;
esac
say ""
if [ "$what" = server ]; then
    p=${port:-4422}
    if [ "$fw_opened" = yes ]; then
        say "Port $p (UDP and TCP) is open in the local firewall."
    else
        say "Open port $p for UDP and TCP in the firewall."
    fi
    if behind_nat; then
        say "This machine has only private IPv4 addresses (behind NAT): forward port $p (UDP and TCP) on your router (or in your cloud firewall) to this machine."
    elif [ "$fw_opened" = yes ]; then
        say "If your hosting provider has an external firewall / security group, allow $p/UDP and $p/TCP there too."
    fi
    say "To add a client, run 'qshd pair' on this machine as the user who will log in, then the 'qsh pair' command it prints on the client."
else
    say "Next: run 'qshd pair' on the server, then 'qsh pair user@server' here and type the code."
    say "With ssh access to the server already: 'qsh copy-id user@server' instead."
fi
