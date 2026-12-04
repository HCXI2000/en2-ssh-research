#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_screen.py - screenshot the iDrive screen to your PC

Why this is not `cat /dev/fb0`:  the UI is Wayland, composited by `winston`
straight into DRM planes. /dev/fb0 exists (800x480, stride 4096) and reads back
all zeros. The compositor's own layers are what you want, and BMW ships a
Layer Manager tool that can dump them.

    XDG_RUNTIME_DIR=/run/system/0 LayerManagerControl dump screen 0 to <file>

produces a PNG. This script runs that, pulls the file back, and writes a tidy
PNG locally.

Requires:  pip install paramiko

Examples
--------
    python en2_screen.py                       # -> ./screen.png
    python en2_screen.py -o before.png
    python en2_screen.py --keep-remote         # leave /tmp/shot.png in place
    python en2_screen.py --scene               # also dump the layer/scene info
"""

import argparse
import os
import re
import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from en2_ssh import connect, run, DEFAULT_HOST, DEFAULT_USER, DEFAULT_PASS  # noqa: E402


def screenshot(cli, remote="/tmp/en2_shot.png"):
    """Take a screen dump on the unit. Returns (ok, size_bytes, stderr)."""
    cmd = ('XDG_RUNTIME_DIR=/run/system/0 LayerManagerControl '
           'dump screen 0 to %s' % remote)
    _o, e, st = run(cli, cmd, timeout=60)
    o2, _, _ = run(cli, "ls -la %s 2>/dev/null" % remote, timeout=20)
    size = 0
    m = re.search(r"\s(\d+)\s+\S+\s+\S+\s+\S+\s+\S+\s*$", o2.strip())
    if m:
        size = int(m.group(1))
    return st == 0 and size > 1024, size, e


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--user", default=DEFAULT_USER)
    ap.add_argument("--password", default=DEFAULT_PASS)
    ap.add_argument("-o", "--output", default="screen.png")
    ap.add_argument("--remote", default="/tmp/en2_shot.png")
    ap.add_argument("--keep-remote", action="store_true")
    ap.add_argument("--scene", action="store_true",
                    help="also print the LayerManager scene description")
    a = ap.parse_args()

    cli = connect(a.host, a.user, a.password)
    try:
        if a.scene:
            print("=" * 70)
            print("LayerManager scene")
            print("=" * 70)
            o, _, _ = run(cli, "XDG_RUNTIME_DIR=/run/system/0 "
                               "LayerManagerControl get scene", timeout=45)
            for line in o.split("\n")[:40]:
                if line.strip():
                    print("  %s" % line[:160])
            print()

        ok, size, err = screenshot(cli, a.remote)
        if not ok:
            print("screenshot failed")
            if err:
                print("  stderr: %s" % err[:400])
            o, _, _ = run(cli, "ls -la %s 2>&1" % a.remote)
            print("  %s" % o)
            return 1
        print("unit wrote %d bytes to %s" % (size, a.remote))

        sftp = cli.open_sftp()
        tmp = a.output + ".part"
        sftp.get(a.remote, tmp)
        sftp.close()

        # confirm it really is a PNG before renaming
        with open(tmp, "rb") as f:
            head = f.read(8)
        if head[:8] != b"\x89PNG\r\n\x1a\n":
            print("warning: not a PNG, keeping as-is")
            os.replace(tmp, a.output)
            return 1
        os.replace(tmp, a.output)
        print("saved %s (%d bytes)" % (a.output, os.path.getsize(a.output)))

        if not a.keep_remote:
            run(cli, "rm -f %s" % a.remote, timeout=20)
    finally:
        cli.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
