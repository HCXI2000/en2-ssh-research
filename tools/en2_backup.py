#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_backup.py - back an EntryNav2 head unit up over SSH

What to back up, and why, is in docs/13_NOR_PERSISTENCE.md. Short version:

    the 64 MB SPI NOR dump contains the SSH activation and is the one thing
    you cannot recreate without buying another code.

Two modes:

    raw   device -> byte-for-byte file          (NOR, bootloader, FAT32)
    tar   directory -> tar.gz streamed over SSH (filesystems)

Nothing is written to the unit's own /tmp, so the small rootfs is not a
constraint. Raw regions are read with SFTP and written straight to disk.

Requires:  pip install paramiko

Examples
--------
    python en2_backup.py --only nor          # NOR + small partitions (fast)
    python en2_backup.py --only fs           # /var/local + /opt/app/cisu + rootfs
    python en2_backup.py                     # everything except /opt/navd
    python en2_backup.py --include-navd      # adds the ~21 GB map partition
"""

import argparse
import hashlib
import os
import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from en2_ssh import connect, run, DEFAULT_HOST, DEFAULT_USER, DEFAULT_PASS  # noqa: E402

DEFAULT_OUT = os.path.join(os.path.expanduser("~"), "en2-backup")

# (remote device, filename, description)
RAW = [
    ("/dev/mtdblock0",   "nor_full_mtd0.bin",      "SPI NOR whole chip 64 MB - CONTAINS THE ACTIVATION"),
    ("/dev/mtdblock256", "nor_mtd256.bin",         "NOR region 256 (6.5 MB)"),
    ("/dev/mtdblock257", "nor_mtd257.bin",         "NOR persistence 257 (800 KB) - the record itself"),
    ("/dev/mmcblk0p1",   "emmc_p1_bootloader.bin", "bootloader rootfs (92 MB)"),
    ("/dev/mmcblk0p5",   "emmc_p5_fat32.bin",      "FAT32 partition (48 MB)"),
]

# (remote path, filename, description)
FS = [
    ("/var/local",    "var_local.tgz",    "/var/local - PCL persistence database"),
    ("/opt/app/cisu", "opt_app_cisu.tgz", "/opt/app/cisu"),
    ("/",             "rootfs.tgz",       "root filesystem (5.1 GB used, excludes navd)"),
]

# BusyBox tar does NOT support --exclude, only -X <file>. That cost us a
# silent 0-byte backup once, so the exclude list is written to a file first.
EXCLUDES = """proc
sys
tmp
run
dev
media
mnt
opt/navd
opt/app/cisu
var/local
var/volatile
var/cache
var/lib
home/root
"""


def human(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return "%.1f %s" % (n, u)
        n /= 1024.0
    return "%.1f TB" % n


def sha256(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--user", default=DEFAULT_USER)
    ap.add_argument("--password", default=DEFAULT_PASS)
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--only", default="", choices=["", "nor", "fs"])
    ap.add_argument("--include-navd", action="store_true")
    a = ap.parse_args()

    os.makedirs(a.out, exist_ok=True)
    cli = connect(a.host, a.user, a.password)
    manifest = []
    t0 = time.time()

    def rec(name, src, size, kind):
        manifest.append({"file": name, "src": src, "bytes": size,
                         "sha256": sha256(os.path.join(a.out, name)), "kind": kind})

    def do_raw(remote, name, desc):
        local = os.path.join(a.out, name)
        print()
        print("-- %s" % desc)
        print("   %s -> %s" % (remote, name))
        try:
            sftp = cli.open_sftp()
            with sftp.open(remote, "rb") as f:
                f.prefetch()
                data = f.read()
            sftp.close()
            with open(local, "wb") as f:
                f.write(data)
            print("   ok  %s" % human(len(data)))
            rec(name, remote, len(data), "raw")
        except Exception as ex:
            print("   FAIL %s" % ex)

    def do_tar(remote_path, name, desc):
        local = os.path.join(a.out, name)
        print()
        print("-- %s" % desc)
        if remote_path == "/":
            run(cli, "cat > /tmp/en2_exclude.txt << 'EOF'\n%sEOF" % EXCLUDES)
            inner = "-C / -X /tmp/en2_exclude.txt ."
        else:
            inner = "-C %s ." % remote_path
        cmd = "tar czf - %s 2>/dev/null" % inner
        print("   on unit: tar czf - %s" % inner)
        try:
            _i, out, _e = cli.exec_command(cmd, timeout=7200)
            chan = out.channel
            chan.settimeout(600)
            total = 0
            last = time.time()
            with open(local, "wb") as f:
                while True:
                    try:
                        chunk = chan.recv(65536)
                    except Exception:
                        break
                    if not chunk:
                        break
                    f.write(chunk)
                    total += len(chunk)
                    if time.time() - last > 10:
                        print("   ... %s" % human(total))
                        last = time.time()
            got = os.path.getsize(local)
            if got < 1024:
                print("   WARN only %d bytes - check the unit-side tar" % got)
                return
            print("   ok  %s" % human(got))
            rec(name, remote_path, got, "tar.gz")
        except Exception as ex:
            print("   FAIL %s" % ex)

    print("=" * 76)
    print("EntryNav2 backup   %s" % a.host)
    print("  to: %s" % a.out)
    print("=" * 76)

    if a.only in ("", "nor"):
        print()
        print("#" * 76)
        print("# NOR first - this is the important one")
        print("#" * 76)
        for remote, name, desc in RAW[:3]:
            do_raw(remote, name, desc)

    if a.only in ("", "fs"):
        print()
        print("#" * 76)
        print("# remaining raw partitions")
        print("#" * 76)
        for remote, name, desc in RAW[3:]:
            do_raw(remote, name, desc)

        print()
        print("#" * 76)
        print("# filesystems")
        print("#" * 76)
        for path, name, desc in FS:
            do_tar(path, name, desc)

    if a.include_navd:
        do_tar("/opt/navd", "opt_navd.tgz", "/opt/navd (~21 GB map data)")

    cli.close()

    man = os.path.join(a.out, "MANIFEST.txt")
    with open(man, "w", encoding="utf-8") as f:
        f.write("EntryNav2 backup manifest\n")
        f.write("host: %s\n" % a.host)
        f.write("time: %s\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
        f.write("took: %.1f s\n\n" % (time.time() - t0))
        for m in manifest:
            f.write("%-30s %-32s %12d  %s\n"
                    % (m["file"], m["src"], m["bytes"], m["sha256"]))

    print()
    print("=" * 76)
    print("done in %.1f s" % (time.time() - t0))
    print("  %s" % a.out)
    print("  %s" % man)
    total = sum(m["bytes"] for m in manifest)
    print("  %s in %d files" % (human(total), len(manifest)))
    print("=" * 76)
    print()
    print("NOW VERIFY THE MAGIC IS IN YOUR BACKUP:")
    print('  python -c "d=open(r\'%s\',\'rb\').read();'
          ' i=d.find(bytes.fromhex(\'bd4ac3a6\'));'
          ' print(hex(i) if i>=0 else \'NOT FOUND\')"'
          % os.path.join(a.out, "nor_mtd257.bin"))
    print("  expected: 0xa5100")


if __name__ == "__main__":
    main()
