#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nor_analyze.py — 分析 EN2 的 SPI NOR 镜像（S25FL512S，64MB）

用法：
    python nor_analyze.py <dump.bin>

做的事（全部只读）：
  1. 识别文件系统（JFFS2 / UBIFS / ext4 / squashfs）
  2. 找关键字符串（DebugModeFlag / m4 / pcl_custom / store 等）
  3. 找引导器结构（ibc 头：size 0x94B8 + load 0x40300000）
  4. 找 ARM Linux 内核（zImage）
  5. 输出分区/结构地图，指出哪些区域值得深挖
"""

import os
import sys
import struct
import re

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# ------------------------------------------------------------------ 已知特征
MAGICS = [
    (b"\x19\x85", "JFFS2 (big-endian)", "可能是持久化文件系统"),
    (b"\x85\x19", "JFFS2 (little-endian)", "可能是持久化文件系统"),
    (b"UBI#", "UBI (UBIFS 容器)", "可能是持久化文件系统"),
    (b"hsqs", "squashfs (LE)", "只读文件系统"),
    (b"sqsh", "squashfs (BE)", "只读文件系统"),
    (b"\x53\xef", "ext2/3/4 superblock", "文件系统"),
    (b"\x1f\x8b\x08", "gzip 压缩数据", "可能是压缩的分区"),
    (b"UBI\x00", "UBI", ""),
]

# ibc 头：size(LE32) + load(LE32)=0x40300000
IBC_LOAD = 0x40300000

# 要搜的字符串
NEEDLES = [
    b"DebugModeFlag", b"m4/", b"pcl_custom_key_value_file", b"/mnt-c/",
    b"shadow-odp", b"store_plugin", b"earlystarter", b"backdoor",
    b"sshd.rules", b"persistence", b"DebugMode", b"Fahrzeug",
    b"BMWVIN", b"persComDb", b"gLocalWt", b"gSharedWt",
    b"rootfs_release", b"entryevo", b"EntryEvo",
    b"btld_", b"BTLD", b"ibc", b"mkemmc",
    b"SWE", b"SWFL", b"CAFD",
]

def fmt_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return "%.1f%s" % (n, unit)
        n /= 1024.0
    return "%.1fTB" % n

def main():
    if len(sys.argv) < 2:
        print("用法: python nor_analyze.py <dump.bin>")
        return 1
    p = sys.argv[1]
    if not os.path.exists(p):
        print("文件不存在:", p)
        return 1
    sz = os.path.getsize(p)
    print("=" * 78)
    print("NOR 镜像分析: %s" % p)
    print("大小: %d 字节 (%s)" % (sz, fmt_size(sz)))
    print("=" * 78)
    if sz < 1024 * 1024:
        print("  [!] 文件太小，可能读失败了")

    d = open(p, "rb").read()
    print()
    print("前 256 字节:")
    for i in range(0, min(256, len(d)), 16):
        chunk = d[i:i + 16]
        hexs = " ".join("%02x" % b for b in chunk)
        txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print("  %08X  %-47s  %s" % (i, hexs, txt))

    # ---- 1) 魔数扫描（全盘，找所有出现位置）
    print()
    print("=" * 78)
    print("1) 文件系统 / 压缩数据 魔数扫描")
    print("=" * 78)
    hits = {}
    for magic, name, note in MAGICS:
        pos = 0
        lst = []
        while True:
            i = d.find(magic, pos)
            if i < 0:
                break
            # 只保留 64KB 对齐或前 64 个
            lst.append(i)
            if len(lst) >= 64:
                break
            pos = i + 1
        if lst:
            hits[name] = lst
            aligned = [x for x in lst if x % 0x10000 == 0]
            print("  %-24s %4d 处  (64K 对齐的: %d 处) %s"
                  % (name, len(lst), len(aligned), note))
            for x in (aligned[:6] if aligned else lst[:6]):
                print("        @0x%08X (%s)" % (x, fmt_size(x)))
    if not hits:
        print("  （没有找到已知文件系统魔数）")

    # ---- 2) 字符串扫描
    print()
    print("=" * 78)
    print("2) 关键字符串扫描")
    print("=" * 78)
    for n in NEEDLES:
        pos = 0
        cnt = 0
        first = []
        while True:
            i = d.find(n, pos)
            if i < 0:
                break
            cnt += 1
            if len(first) < 5:
                first.append(i)
            pos = i + 1
            if cnt > 5000:
                break
        if cnt:
            print("  %-26s %5d 次  首个: %s" % (n.decode("latin1"), cnt,
                  ", ".join("0x%08X" % x for x in first)))
            # 打印第一个的上下文
            i = first[0]
            a, b = max(0, i - 60), min(len(d), i + 100)
            ctx = "".join(chr(x) if 32 <= x < 127 else "." for x in d[a:b])
            print("        ...%s..." % ctx)
    print()

    # ---- 3) ibc 引导器结构
    print("=" * 78)
    print("3) ibc 引导器结构（size + load=0x40300000）")
    print("=" * 78)
    found = 0
    pat = struct.pack("<I", IBC_LOAD)
    pos = 0
    while found < 10:
        i = d.find(pat, pos)
        if i < 0:
            break
        if i >= 4:
            szv = struct.unpack_from("<I", d, i - 4)[0]
            if 0x1000 <= szv <= 0x400000:
                print("  @0x%08X  size=0x%X (%d)  load=0x40300000  ★" % (i - 4, szv, szv))
                found += 1
        pos = i + 1
    if not found:
        print("  （没找到）")

    # ---- 4) ARM zImage
    print()
    print("=" * 78)
    print("4) ARM Linux 内核（zImage 魔数 0x016F2818 @0x24）")
    print("=" * 78)
    found = 0
    for i in range(0, len(d) - 0x30, 0x100):
        if d[i:i + 4] == b"\x18\x28\x6f\x01":
            print("  zImage @0x%08X" % i)
            found += 1
            if found >= 6:
                break
    if not found:
        # 宽松搜
        pat = b"\x18\x28\x6f\x01"
        pos = 0
        while True:
            i = d.find(pat, pos)
            if i < 0:
                break
            print("  zImage 候选 @0x%08X" % i)
            found += 1
            if found >= 6:
                break
            pos = i + 1
    if not found:
        print("  （没找到，内核可能被压缩或加密）")

    # ---- 5) 分区地图（按 64K 块统计熵）
    print()
    print("=" * 78)
    print("5) 64KB 块内容地图（前 64MB，只显示非空白块）")
    print("=" * 78)
    BLK = 0x10000
    nblk = min(len(d) // BLK, 1024)
    line = []
    for bi in range(nblk):
        chunk = d[bi * BLK:(bi + 1) * BLK]
        # 简单判断：全 0 / 全 FF / 有数据
        if chunk == b"\x00" * BLK:
            c = "."
        elif chunk == b"\xff" * BLK:
            c = "E"
        else:
            nz = sum(1 for b in chunk if b not in (0x00, 0xFF))
            c = "#" if nz > BLK // 10 else "+"
        line.append(c)
    for i in range(0, len(line), 64):
        row = "".join(line[i:i + 64])
        print("  0x%06X  %s" % (i * BLK, row))
    print()
    print("  图例: # = 有数据  + = 少量非空  E = 全 0xFF(擦除)  . = 全 0x00")
    print()
    print("  → 每行 64 块 = 4MB")
    print("  → 0xFFFFFFFF 区域通常是未用的擦除态")
    print("  → 找 '#' 密集的区域，那就是有内容的分区")

    print()
    print("=" * 78)
    print("分析完成。把这段输出发给我。")
    print("=" * 78)
    return 0

if __name__ == "__main__":
    sys.exit(main())
