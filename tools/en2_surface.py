#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_surface.py — EN2 的 UDS 接口面系统扫描器

目的：找出所有「可写」和「异常」的入口，特别是能影响持久化的 DID。

扫描内容：
  1. 10 <sub>     所有会话子功能 0x00..0xFF
  2. 22 <did>     ReadDataByIdentifier（关键 DID 区间）
  3. 2E <did>     WriteDataByIdentifier（关键 DID 区间）★ 重点
  4. 31 01 <rid>  剩余未扫的例程区间

用法：
    python en2_surface.py sessions
    python en2_surface.py dids
    python en2_surface.py writes
    python en2_surface.py all
"""

import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

sys.path.insert(0, r"C:\Users\HCX\Desktop\BMWEVO")
from en2tool import Hsfz, HsfzError, fmt

IP = "169.254.121.54"   # EXAMPLE-IP: replace with your car's gateway
TA = 0x63

NRC = {
    0x10: "generalReject", 0x11: "svcNotSupported", 0x12: "subFuncNotSupported",
    0x13: "incorrectLength", 0x21: "busy", 0x22: "conditionsNotCorrect",
    0x24: "seqError", 0x31: "outOfRange", 0x33: "securityDenied",
    0x35: "invalidKey", 0x72: "progFailure", 0x7E: "notInSession",
    0x7F: "svcNotInSession",
}


def conn(t=4):
    return Hsfz(IP, 6801, sa=0xF4, ta=TA, timeout=t).connect()


def tx(h, uds, tmo=3):
    try:
        r = h.request(bytes(uds), timeout=tmo)
    except Exception:
        return None
    return r


def desc(r):
    if r is None:
        return "timeout"
    if len(r) >= 3 and r[0] == 0x7F:
        return "NRC%02X %s" % (r[2], NRC.get(r[2], "?"))
    return "POS " + r.hex(" ")[:60]


# ---------------------------------------------------------------- 1. 会话
def scan_sessions(h):
    print("=" * 78)
    print("1) 诊断会话 10 <sub>  全扫 0x00..0xFF")
    print("=" * 78)
    pos = []
    for sub in range(0x00, 0x100):
        r = tx(h, [0x10, sub], 2)
        if r is not None and not (len(r) >= 3 and r[0] == 0x7F):
            print("  10 %02X -> %s  ★★★" % (sub, fmt(r, 30)))
            pos.append(sub)
        time.sleep(0.02)
    print()
    print("  可用会话: %s" % " ".join("0x%02X" % x for x in pos))
    # 回到默认
    tx(h, [0x10, 0x01], 4)
    return pos


# ---------------------------------------------------------------- 2. 读 DID
DID_RANGES = [
    (0x0000, 0x00FF, "0x00xx"),
    (0x1000, 0x10FF, "0x10xx"),
    (0x1700, 0x17FF, "0x17xx"),
    (0x2500, 0x25FF, "0x25xx"),
    (0x3000, 0x30FF, "0x30xx"),
    (0x3100, 0x31FF, "0x31xx"),
    (0x4000, 0x40FF, "0x40xx"),
    (0xF100, 0xF1FF, "0xF1xx"),
]


def scan_dids(h):
    print("=" * 78)
    print("2) 读 DID 22 <did>")
    print("=" * 78)
    found = []
    for lo, hi, name in DID_RANGES:
        cnt = 0
        print("  --- %s ---" % name)
        for did in range(lo, hi + 1):
            r = tx(h, [0x22, did >> 8, did & 0xFF], 1.5)
            if r is not None and not (len(r) >= 3 and r[0] == 0x7F):
                print("    22 %04X -> %s" % (did, fmt(r, 44)))
                found.append(did)
                cnt += 1
                if cnt > 40:
                    print("    ...(截断)")
                    break
            time.sleep(0.015)
    print()
    print("  共 %d 个可读 DID" % len(found))
    return found


# ---------------------------------------------------------------- 3. 写 DID
WRITE_RANGES = [
    (0x0000, 0x00FF),
    (0x1000, 0x10FF),
    (0x2500, 0x25FF),
    (0x3000, 0x31FF),
    (0x4000, 0x40FF),
]


def scan_writes(h):
    print("=" * 78)
    print("3) 写 DID 2E <did>（带 4 字节 0 载荷，只探测返回码）")
    print("=" * 78)
    interesting = []
    for lo, hi in WRITE_RANGES:
        print("  --- 0x%04X..0x%04X ---" % (lo, hi))
        for did in range(lo, hi + 1):
            r = tx(h, [0x2E, did >> 8, did & 0xFF, 0x00, 0x00, 0x00, 0x00], 1.5)
            if r is None:
                continue
            if len(r) >= 3 and r[0] == 0x7F:
                code = r[2]
                # 31=不存在 12=子功能不支持 13=长度不对 —— 这些是"没戏"
                # 33=需要安全 22=条件不对 21=忙 72=编程失败 —— 这些有戏
                if code in (0x21, 0x22, 0x33, 0x72, 0x35):
                    print("    2E %04X -> NRC 0x%02X %s  ★" % (did, code, NRC.get(code, "?")))
                    interesting.append((did, code))
            else:
                print("    2E %04X -> %s  ★★★ 写进去了？！" % (did, fmt(r, 40)))
                interesting.append((did, "POS"))
            time.sleep(0.015)
    print()
    print("  共 %d 个值得注意的写 DID" % len(interesting))
    return interesting


# ---------------------------------------------------------------- 4. 例程
def scan_routines(h):
    print("=" * 78)
    print("4) 例程 31 01 <rid>  剩余区间")
    print("=" * 78)
    RANGES = [(0x0100, 0x01FF), (0x0300, 0x03FF), (0x1100, 0x17FF),
              (0x2000, 0x23FF), (0x4100, 0x4FFF), (0x7100, 0x7FFF),
              (0xB000, 0xB0FF), (0xFE00, 0xFFFF)]
    found = []
    for lo, hi in RANGES:
        cnt = 0
        print("  --- 0x%04X..0x%04X ---" % (lo, hi))
        for rid in range(lo, hi + 1):
            r = tx(h, [0x31, 0x01, rid >> 8, rid & 0xFF], 1.2)
            if r is not None and not (len(r) >= 3 and r[0] == 0x7F):
                print("    31 01 %04X -> %s  ★★★" % (rid, fmt(r, 40)))
                found.append(rid)
                cnt += 1
                if cnt > 25:
                    print("    ...(截断)")
                    break
            time.sleep(0.01)
    print()
    print("  共 %d 个正响应例程" % len(found))
    return found


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "all"
    h = conn(4)
    try:
        tx(h, [0x10, 0x03], 5)
        time.sleep(0.2)
        if cmd in ("sessions", "all"):
            scan_sessions(h)
        if cmd in ("dids", "all"):
            scan_dids(h)
        if cmd in ("writes", "all"):
            scan_writes(h)
        if cmd in ("routines", "all"):
            scan_routines(h)
    finally:
        try:
            tx(h, [0x10, 0x01], 5)
        except Exception:
            pass
        try:
            h.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()
