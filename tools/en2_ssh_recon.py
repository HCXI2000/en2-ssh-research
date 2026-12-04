#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_ssh_recon.py - one-shot system reconnaissance over SSH

Read-only. Prints the things worth knowing about an EntryNav2 head unit the
first time you get root on one: identity, mounts, partitions, network, the
persistence record, and the HMI plugin state.

Requires:  pip install paramiko

    python en2_ssh_recon.py
    python en2_ssh_recon.py --save recon.txt
"""

import argparse
import os
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from en2_ssh import connect, run, DEFAULT_HOST, DEFAULT_USER, DEFAULT_PASS  # noqa: E402

SECTIONS = [
    ("identity", [
        "id",
        "uname -a",
        "hostname",
        "cat /etc/os-release 2>/dev/null || cat /etc/issue 2>/dev/null",
        "cat /proc/cmdline",
        "cat /proc/uptime",
    ]),
    ("partitions and mounts", [
        "cat /proc/partitions",
        "cat /proc/mounts",
        "df -h",
    ]),
    ("read-only check", [
        "touch /_rwtest_$$ 2>&1 && echo WRITABLE && rm -f /_rwtest_$$ || echo READONLY",
    ]),
    ("network", [
        "ip addr",
        "ip route",
        "netstat -tlnp 2>/dev/null | head -n 25 || cat /proc/net/tcp",
    ]),
    ("services", [
        "systemctl list-units --type=service --state=running --no-pager 2>/dev/null | head -n 40",
        "systemctl is-enabled shadow-odp.service sshd.socket sshd.service 2>&1",
        "cat /etc/systemd/system/HmiMain3D.service 2>/dev/null",
    ]),
    ("the SSH gate, live", [
        "ls -la /tmp/.DebugModeFlag /run/backdoor 2>&1",
        "iptables -L INPUT -n 2>/dev/null | grep -E 'dpt:22|dpt:3125'",
        "grep root /etc/shadow",
        "dmesg | grep -i -E 'DebugModeFlag|Debug Mode file'",
    ]),
    ("HMI and plugins", [
        "ps | grep HmiMain3D | grep -v grep",
        "ls -la /opt/hmi/data/ro/ 2>/dev/null | head -n 25",
        "ls -la /opt/app/usr/hmi/data/ro/hmiplugins/ 2>/dev/null",
        "ls -la /etc/firewall/ 2>/dev/null | grep -i entrynav",
    ]),
    ("display", [
        "cat /sys/class/graphics/fb0/virtual_size 2>/dev/null",
        "cat /sys/class/graphics/fb0/bits_per_pixel 2>/dev/null",
        "cat /sys/class/graphics/fb0/stride 2>/dev/null",
        "ls -la /dev/dri/ 2>/dev/null",
        "ps | grep winston | grep -v grep",
    ]),
    ("firmware versions", [
        "cat /etc/version 2>/dev/null",
        "cat /var/local/.version_inf 2>/dev/null",
        "cat /tmp/logdata/sw_version.txt 2>/dev/null",
        "cat /dev/shmem/version_textdb.txt 2>/dev/null",
    ]),
    ("hardware", [
        "cat /proc/cpuinfo | grep -E 'model name|Hardware|processor' | head -n 8",
        "grep -E 'MemTotal|MemFree' /proc/meminfo",
        "ls -la /dev/mtdblock* 2>/dev/null",
    ]),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--user", default=DEFAULT_USER)
    ap.add_argument("--password", default=DEFAULT_PASS)
    ap.add_argument("--save", default=None, help="also write the report to this file")
    a = ap.parse_args()

    cli = connect(a.host, a.user, a.password)
    lines = []

    def out(s=""):
        lines.append(s)
        print(s)

    out("=" * 76)
    out("EntryNav2 reconnaissance - %s" % a.host)
    out("=" * 76)

    try:
        for title, cmds in SECTIONS:
            out()
            out("#" * 76)
            out("# %s" % title)
            out("#" * 76)
            for cmd in cmds:
                out()
                out("$ %s" % cmd)
                try:
                    o, e, _st = run(cli, cmd, timeout=45)
                except Exception as ex:
                    out("  ! %s" % ex)
                    continue
                for line in o.split("\n"):
                    if line.strip():
                        out("  %s" % line)
                for line in e.split("\n")[:6]:
                    if line.strip():
                        out("  [e] %s" % line)

        # the NOR record - the single most important thing to confirm
        out()
        out("#" * 76)
        out("# the activation record")
        out("#" * 76)
        out()
        out("$ dump NOR mtdblock257 around 0xA5100")
        try:
            o, _, _ = run(
                cli,
                "dd if=/dev/mtdblock257 bs=1 skip=$((0xA5100)) count=16 "
                "2>/dev/null | od -A n -t x1",
                timeout=45)
            hexbytes = o.split()
            out("  %s" % " ".join(hexbytes))
            if hexbytes[:4] == ["bd", "4a", "c3", "a6"]:
                out("  -> 0xBD4AC3A6 present: ACTIVATION IS IN PLACE")
            else:
                out("  -> magic NOT found at 0xA5100")
        except Exception as ex:
            out("  ! %s" % ex)

    finally:
        cli.close()

    if a.save:
        with open(a.save, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        print()
        print("written to %s" % a.save)


if __name__ == "__main__":
    main()
