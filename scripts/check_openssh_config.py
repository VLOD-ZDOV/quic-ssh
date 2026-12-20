#!/usr/bin/env python3
"""Offline comparison of qsh --full -G and ssh -G on Unix. No server needed."""

import argparse
import os
import pwd
import shutil
import subprocess
import tempfile
from pathlib import Path


def run(program, args, root, user):
    # No user config, agent or inherited qsh state. PATH is empty by default.
    result = subprocess.run(
        [program, *args],
        cwd=root,
        check=False,
        timeout=8,
        stdin=subprocess.DEVNULL,
        env={
            "HOME": str(root),
            "PATH": str(root / "empty"),
            "SHELL": "/bin/sh",
            "USER": user,
            "LC_ALL": "C",
        },
        capture_output=True,
        text=True,
    )
    if result.returncode not in (0, 1, 255):
        raise RuntimeError(f"{args}: {result.returncode}, {result.stderr}")
    return result


def value(result, key, root):
    if result.returncode:
        if "was not found in PATH" in result.stderr:
            return "fallback"
        return "error"
    if key == "status":
        return "ok"
    if key == "calls":
        return str((root / "counter").stat().st_size)
    if key == "noise":
        return str(result.stdout.count("MARKER"))
    found = [
        line[len(key) + 1 :] for line in result.stdout.splitlines() if line.startswith(key + " ")
    ]
    if key == "requesttty":
        found = [{"true": "yes", "false": "no"}.get(v, v) for v in found]
    return ", ".join(found).replace(str(root), "DIR") or "(missing)"


def compare(qsh, ssh, root):
    login = pwd.getpwuid(os.getuid()).pw_name
    config = root / "config"
    (root / "empty").mkdir()
    (root / "parts").mkdir()
    part = root / "parts" / "one.conf"
    part.write_text("Port 2828\n")
    part.chmod(0o600)
    (root / "id").touch()
    rows = []

    def record(name, actual, reference):
        rows.append((name, actual, reference))
        print(f"{'OK' if actual == reference else 'DIFF':4} {name:24} {actual:25} {reference}")

    def check(
        name, *opts, cfg="", key="status", dest="box", command=(), user=login, filename="config"
    ):
        config.write_text(cfg.replace("@DIR@", str(root)) + "\n")
        config.chmod(0o600)
        args = [
            "-G",
            "-F",
            filename,
            *[s.replace("@DIR@", str(root)) for s in opts],
            dest,
            *command,
        ]
        results = []
        for program, extra in [(qsh, ["--full"]), (ssh, [])]:
            (root / "counter").write_text("")
            proc = run(program, extra + args, root, user)
            if (
                program == qsh
                and value(proc, key, root) == "fallback"
                and name in {"A09", "A10", "V03"}
            ):
                # --full delegates syntax it cannot parse. Verify the actual exit
                # status from ssh -G, only for these three fixed malformed inputs.
                executable = root / "empty" / "ssh"
                executable.symlink_to(ssh)
                try:
                    proc = run(program, extra + args, root, user)
                finally:
                    executable.unlink()
                print(f"     {name} delegated to {ssh} -G")
            results.append(value(proc, key, root))
        record(name, *results)

    # Positive controls for the harness and the OpenSSH version in use.
    check("C01", "-p", "2200", key="port")
    check("C02", cfg="Host box\n User demo", key="user")
    check("C03", cfg="Include @DIR@/parts/*.conf", key="port")
    check("C04", cfg='Match exec "test %h = box"\n Port 2211', key="port")
    check("C05", "-tt", key="requesttty")
    check("C06", "-oPort=0")
    check("C07", "-oIgnoreUnknown=UnusedOpt", "-oUnusedOpt=value")
    expected = ["2200", "demo", "2828", "2211", "force", "error", "ok"]
    if any(a != e or b != e for (_, a, b), e in zip(rows, expected)):
        raise RuntimeError("Control case failed. Check the binaries and environment.")

    check("A01", filename="missing")
    check("A02", "-p", "0")
    check("A03a", "-p", "2201", "-p", "2202", key="port")
    check("A03b", "-oPort=2201", "-p", "2202", key="port")
    check("A04a", "-l", "one", "-l", "two", key="user")
    check("A04b", "-oUser=one", "-l", "two", key="user")
    check("A04c", "-oUser=one", dest="two@box", key="user")
    check("A05a", "-Tt", key="requesttty")
    check("A05b", "-ttt", key="requesttty")
    check("A05c", "-oRequestTTY=yes", "-t", key="requesttty")
    check("A06a", "-J", "one", "-J", "two")
    check("A06b", "-oProxyCommand=none", "-J", "two")
    check("A07", "-W", "host:80", "-W", "host:81")
    check("A08", "-N", "-s", command=["sftp"])
    check("A09", "-e", "^9")
    check("A10", "-oUnusedOpt=value", "-oIgnoreUnknown=UnusedOpt")
    check("A11a", "-oHost=box")
    check("A11b", "-oMatch=all")
    check("A12", "-S", "@DIR@/with space", key="controlpath")
    check("A13", "-S", "@DIR@/one", "-S", "@DIR@/two", key="controlpath")
    (root / "none").write_text("Port 2211\n")
    (root / "none").chmod(0o600)
    check("A14", filename="none", key="port")

    check("M01", cfg='Match exec "printf z >>counter"\n Port 2222', key="calls")
    check("M02", cfg='Match exec "printf MARKER"\n Port 2222', key="noise")
    check("M03", "-p", "2233", cfg='Match exec "test %p = 2233"\n BatchMode yes', key="batchmode")
    check("M04", "-oUser=alice", cfg="Match user alice\n Port 2233", key="port")
    check("M05", "-oHostName=node", cfg="Match host node\n Port 2233", key="port")
    check("M06", cfg='HostName node-%h\nMatch exec "test %h = node-box"\n Port 2233', key="port")
    check("M07a", cfg='Match exec "test %k = box"\n Port 2233', key="port")
    check("M07b", cfg='Match exec "test %z = box"\n Port 2233')
    check("M08", cfg="Match tagged *\n Port 2233", key="port")
    check("M09a", cfg=f"Match localuser {login}\n Port 2233", user=login + "_other", key="port")
    if login != login.swapcase():
        check("M09b", cfg=f"Match localuser {login.swapcase()}\n Port 2233", key="port")
    check("M10", cfg="Host box\n HostName second\nMatch final\nHost second\n Port 2233", key="port")
    check(
        "M11",
        cfg="CanonicalizeHostname yes\nMatch canonical\n Port 2233",
        dest="127.0.0.1",
        key="port",
    )
    check("M12a", cfg="Match command echo\n Port 2233", command=["echo"], key="port")
    check("M12b", cfg="Match sessiontype exec\n Port 2233", command=["echo"], key="port")
    check("M13a", cfg="Include @DIR@/*/one.conf", key="port")
    check("M13b", cfg="Include @DIR@/parts/[o]ne.conf", key="port")
    check("M14a", cfg="Include ${HOME}/parts/one.conf", key="port")
    check("M14b", cfg="Include @DIR@/parts/%h.conf", dest="one", key="port")
    check("M15a", "-S", "@DIR@/%n.%p", key="controlpath")
    check("M15b", "-S", "@DIR@/%z", key="controlpath")
    check("M15c", "-oUserKnownHostsFile=@DIR@/%p", key="userknownhostsfile")
    check("M15d", "-oUserKnownHostsFile=@DIR@/${USER}", key="userknownhostsfile")

    check("V01a", "-oPort=")
    check("V01b", cfg="Port 1111 2222")
    check("V02", cfg='Port "2345')
    check("V03", "-oPort==42")
    check("V04a", cfg="Match\n Port 2222")
    check("V04b", cfg="Match all host box\n Port 2222")
    check("V05", cfg="Port invalid")
    check("V06a", "-oConnectTimeout=1M")
    check("V06b", "-oConnectTimeout=0m")
    check("V06c", "-oConnectTimeout=none")
    check("V07", "-oConnectionAttempts=0")
    check("V08a", "-oNumberOfPasswordPrompts=x")
    check("V08b", "-oCanonicalizeMaxDots=x")
    check("V08c", "-oForwardX11Timeout=x")
    check("V08d", "-oLogLevel=zzz")
    check("V08e", "-oAddKeysToAgent=xyz")
    check("V09a", "-oSetEnv=NAME")
    check("V09b", "-oSendEnv=A=B")
    check("V10", "-oObscureKeystrokeTiming=interval:0")

    check("G01", "-i", "@DIR@/id", key="identityfile")
    check("G02a", "-L", "7777:localhost:80", key="localforward")
    check("G02b", "-R", "8888:localhost:80", key="remoteforward")
    check("G02c", "-D", "5050", key="dynamicforward")
    check(
        "G03", "-oLocalForward=7777 localhost:80", "-oClearAllForwardings=yes", key="localforward"
    )
    check("G04a", "-W", "host:22", key="clearallforwardings")
    check("G04b", "-N", key="requesttty")
    check("G05", "-oUserKnownHostsFile=@DIR@/one @DIR@/two", key="userknownhostsfile")
    check("G06", "-oForwardX11Trusted=yes", key="forwardx11trusted")
    check("G07a", "-s")
    check("G07b", "-oSessionType=invalid")
    check("G07c", "-oRemoteCommand=echo", command=["other"])
    check("G07d", "-L", "bad")
    check("G07e", "-W", "bad")
    check("G08a", "-oRemoteCommand=echo", key="remotecommand")
    check("G08b", "-oSetEnv=NAME=demo", key="setenv")

    # qsh-only invariants: compare the reloaded alias with the original.
    common = ["-G", "-F", str(config)]
    config.write_text("")
    before = run(
        qsh,
        common + ["--save", "roundtrip", "-tt", "-l", "alice", "-p", "2222", "bob@box:3333"],
        root,
        login,
    )
    after = run(qsh, common + ["roundtrip"], root, login)
    if before.returncode or after.returncode:
        raise RuntimeError(before.stderr + after.stderr)
    for label, key in [("S01", "port"), ("S02", "user"), ("S03", "requesttty")]:
        record(label, value(after, key, root), value(before, key, root))

    # A local stand-in records the arguments on the early ssh handoff path.
    shim = root / "empty" / "ssh"
    shim.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    shim.chmod(0o700)
    tail = ["box", "echo", "--force", "--port", "8080"]
    args = common + ["-oUnknownForAudit=yes"] + tail
    handed = run(qsh, ["--full"] + args, root, login)
    if handed.returncode or "box" not in handed.stdout.splitlines():
        raise RuntimeError("Expected a local fallback to the argument recorder")
    argv = handed.stdout.splitlines()
    record("S04", repr(argv[argv.index("box") :]), repr(tail))
    shim.unlink()
    own = root / ".config" / "qsh" / "config"
    own.write_text("Host source\n HostName my.example\n User work\n Port 2020\n")
    own.chmod(0o600)
    before = run(qsh, common + ["--save", "aliascopy", "source"], root, login)
    after = run(qsh, common + ["aliascopy"], root, login)
    if before.returncode or after.returncode:
        raise RuntimeError(before.stderr + after.stderr)
    record("S05", value(after, "hostname", root), value(before, "hostname", root))
    saved = own.with_name("ui-hosts")
    original = saved.read_bytes()
    invalid = run(qsh, common + ["--save", "broken", "-oBatchMode=maybe", "box"], root, login)
    if not invalid.returncode:
        raise RuntimeError("Expected invalid BatchMode to be rejected")
    record("S06", "changed" if saved.read_bytes() != original else "unchanged", "unchanged")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qsh", type=Path, default=Path("target/debug/qsh"))
    parser.add_argument("--ssh", type=Path, default=shutil.which("ssh"))
    parser.add_argument("--strict", action="store_true", help="return 1 on differences")
    options = parser.parse_args()
    if not options.ssh:
        parser.error("OpenSSH not found")
    print(f"{'':4} {'Case':24} {'qsh':25} OpenSSH / expected")
    with tempfile.TemporaryDirectory(prefix="qsh-compat-") as tmp:
        cases = compare(options.qsh.resolve(), Path(options.ssh).resolve(), Path(tmp))
    differences = sum(a != b for _, a, b in cases)
    print(f"{len(cases)} cases, {differences} differences")
    raise SystemExit(int(options.strict and differences > 0))
