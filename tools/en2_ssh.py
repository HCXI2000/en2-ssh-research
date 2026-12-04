#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_ssh.py - small SSH helper for an EntryNav2 head unit

Requires:  pip install paramiko

Defaults match a stock EntryEvo after a Feature Installer activation:
    host  169.254.1.0
    user  root
    pass  Entry0?Evo!1

Examples
--------
    python en2_ssh.py run "uname -a"
    python en2_ssh.py run "cat /proc/uptime" "hostname" "id"
    python en2_ssh.py shell                    # interactive
    python en2_ssh.py get /etc/shadow shadow.txt
    python en2_ssh.py put local.txt /tmp/local.txt
    python en2_ssh.py reboot

Exit codes: 0 ok, 1 connection/auth failure, 2 command failure
"""

import argparse
import os
import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

try:
    import paramiko
except ImportError:
    sys.exit("paramiko is required:  pip install paramiko")

DEFAULT_HOST = "169.254.1.0"
DEFAULT_USER = "root"
DEFAULT_PASS = "Entry0?Evo!1"


# --------------------------------------------------------------------------
# connection
# --------------------------------------------------------------------------

def connect(host=DEFAULT_HOST, user=DEFAULT_USER, password=DEFAULT_PASS,
            timeout=15, port=22):
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    cli.connect(host, port=port, username=user, password=password,
                timeout=timeout, allow_agent=False, look_for_keys=False)
    return cli


def run(cli, cmd, timeout=60):
    """Run one command, return (stdout, stderr, exit_status)."""
    _in, out, err = cli.exec_command(cmd, timeout=timeout)
    o = out.read().decode("utf-8", "replace").rstrip()
    e = err.read().decode("utf-8", "replace").rstrip()
    return o, e, out.channel.recv_exit_status()


def run_many(cli, cmds, timeout=60, show_cmd=True):
    """Run a list of commands, print each result. Returns list of statuses."""
    statuses = []
    for cmd in cmds:
        if show_cmd:
            print()
            print("$ %s" % cmd)
        try:
            o, e, st = run(cli, cmd, timeout=timeout)
        except Exception as ex:
            print("  ! %s" % ex)
            statuses.append(-1)
            continue
        for line in o.split("\n"):
            if line.strip():
                print("  %s" % line)
        for line in e.split("\n")[:8]:
            if line.strip():
                print("  [e] %s" % line)
        statuses.append(st)
    return statuses


# --------------------------------------------------------------------------
# convenience wrappers used by the other tools in this directory
# --------------------------------------------------------------------------

def read_file(cli, remote_path):
    """Return the bytes of a remote file."""
    sftp = cli.open_sftp()
    try:
        with sftp.open(remote_path, "rb") as f:
            f.prefetch()
            return f.read()
    finally:
        sftp.close()


def write_file(cli, remote_path, data, mode=None):
    """Write bytes to a remote path. Caller is responsible for rw remount."""
    sftp = cli.open_sftp()
    try:
        with sftp.open(remote_path, "wb") as f:
            f.write(data)
        if mode is not None:
            sftp.chmod(remote_path, mode)
    finally:
        sftp.close()


def remount_rw(cli):
    o, _, _ = run(cli, "mount -o remount,rw / 2>&1; grep ' / ' /proc/mounts")
    return "rw" in o and "ext4 rw" in o.replace("rootfs", "")


def remount_ro(cli):
    run(cli, "sync; mount -o remount,ro / 2>&1")
    o, _, _ = run(cli, "grep ' / ' /proc/mounts")
    return "ext4 ro" in o


def reboot(cli):
    """
    Reliable reboot for this platform.

    systemctl reboot does NOT work: reboot.target is disabled.
    sysrq works, but the default value is 16, which does NOT include the
    reboot bit, so it has to be set to 1 first.
    """
    run(cli, "echo 1 > /proc/sys/kernel/sysrq; cat /proc/sys/kernel/sysrq", timeout=10)
    run(cli, "sync; sync", timeout=30)
    try:
        run(cli, "echo b > /proc/sysrq-trigger", timeout=5)
    except Exception:
        pass


def wait_for_ssh(host=DEFAULT_HOST, timeout=300, quiet=False):
    """Block until port 22 accepts a connection again. Returns True on success."""
    import socket
    t0 = time.time()
    seen_down = False
    while time.time() - t0 < timeout:
        try:
            s = socket.create_connection((host, 22), timeout=2)
            banner = s.recv(64)
            s.close()
            if seen_down:
                if not quiet:
                    print("  SSH back after %.0f s" % (time.time() - t0))
                return True
            if not quiet:
                print("  ... %.0f s (still up)" % (time.time() - t0))
        except OSError:
            if not seen_down:
                if not quiet:
                    print("  port closed at %.0f s, rebooting" % (time.time() - t0))
                seen_down = True
        time.sleep(2)
    return False


def hmi_pids(cli):
    o, _, _ = run(cli, "pidof HmiMain3D")
    return [int(x) for x in o.split() if x.isdigit()]


def hmi_plugins(cli):
    """Return the set of plugin directory names mapped into the HMI process."""
    pids = hmi_pids(cli)
    if not pids:
        return set()
    o, _, _ = run(cli, "grep -o 'hmiplugins/[A-Za-z0-9_]*' /proc/%d/maps 2>/dev/null"
                 % pids[0])
    names = set()
    for line in o.split("\n"):
        line = line.strip()
        if line.startswith("hmiplugins/"):
            names.add(line.split("/", 1)[1])
    return names


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="EntryNav2 SSH helper")
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--user", default=DEFAULT_USER)
    ap.add_argument("--password", default=DEFAULT_PASS)
    ap.add_argument("--port", type=int, default=22)
    ap.add_argument("--timeout", type=int, default=60)

    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("run", help="run one or more shell commands")
    p.add_argument("commands", nargs="+")

    sub.add_parser("shell", help="interactive shell")
    sub.add_parser("reboot", help="reliable sysrq reboot, then wait for SSH")
    sub.add_parser("info", help="one-shot summary (uptime, HMI, plugins, ports)")

    p = sub.add_parser("get", help="download a file")
    p.add_argument("remote")
    p.add_argument("local")

    p = sub.add_parser("put", help="upload a file")
    p.add_argument("local")
    p.add_argument("remote")

    a = ap.parse_args()

    try:
        cli = connect(a.host, a.user, a.password, port=a.port)
    except Exception as ex:
        sys.exit("cannot connect to %s: %s" % (a.host, ex))

    try:
        if a.cmd == "run":
            st = run_many(cli, a.commands, timeout=a.timeout)
            return 0 if all(s == 0 for s in st) else 2

        if a.cmd == "shell":
            chan = cli.invoke_shell()
            import select
            while True:
                import sys as _s
                r, _, _ = select.select([chan, _s.stdin], [], [], 0.1)
                if chan in r:
                    data = chan.recv(4096)
                    if not data:
                        break
                    _s.stdout.write(data.decode("utf-8", "replace"))
                    _s.stdout.flush()
                if _s.stdin in r:
                    line = _s.stdin.readline()
                    if not line:
                        break
                    chan.send(line)
            return 0

        if a.cmd == "reboot":
            print("rebooting %s ..." % a.host)
            reboot(cli)
            cli.close()
            cli = None
            ok = wait_for_ssh(a.host, timeout=300)
            if not ok:
                return 1
            time.sleep(25)
            for _ in range(15):
                try:
                    cli = connect(a.host, a.user, a.password)
                    break
                except Exception:
                    time.sleep(8)
            if cli is None:
                return 1
            run_many(cli, ["cat /proc/uptime", "ps | grep HmiMain3D | grep -v grep"])
            return 0

        if a.cmd == "info":
            cmds = [
                "cat /proc/uptime",
                "hostname",
                "id",
                "ps | grep HmiMain3D | grep -v grep",
                "netstat -tln 2>/dev/null | grep -E ':0016|:0050' || true",
                "iptables -L INPUT -n 2>/dev/null | grep -E 'dpt:22|dpt:3125' || true",
                "df -h | grep -E 'mmcblk|rootfs|/dev/root'",
            ]
            run_many(cli, cmds)
            plugins = hmi_plugins(cli)
            print()
            print("plugins loaded: %s" % (", ".join(sorted(plugins)) or "(none)"))
            return 0

        if a.cmd == "get":
            sftp = cli.open_sftp()
            sftp.get(a.remote, a.local)
            sftp.close()
            print("%s -> %s (%d bytes)"
                  % (a.remote, a.local, os.path.getsize(a.local)))
            return 0

        if a.cmd == "put":
            sftp = cli.open_sftp()
            sftp.put(a.local, a.remote)
            sftp.close()
            print("%s -> %s (%d bytes)"
                  % (a.local, a.remote, os.path.getsize(a.local)))
            return 0

    finally:
        if cli is not None:
            try:
                cli.close()
            except Exception:
                pass

    return 0


if __name__ == "__main__":
    sys.exit(main())
