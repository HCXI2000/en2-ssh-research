#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_coding_trace.py — 读写 EN2 的编码块 0x3004（SYSTEM_EINSTELLUNGEN）

目标参数（来自 syset_table.txt，块 0x3004，共 285 个参数，字节 0..32）：
    byte 11  mask 0xFF   TRACE
        0x00 = nicht_aktiv
        0x01 = ext_tracing      ← 打开后 control-dlt-firewall.sh 会放行 vbr0:3490
        0x02 = int_tracing

    byte 10  mask 0x40   HTTP_ILEVEL_UPDATE
        0x00 = nicht_aktiv
        0x40 = 开启

用法：
    python en2_coding_trace.py read                 读块 0x3004 并解析关键位
    python en2_coding_trace.py probe                探 2E 3004 各长度的返回
    python en2_coding_trace.py write --trace ext    写 TRACE=ext_tracing（需 --commit）
    python en2_coding_trace.py write --trace ext --http-on
"""

import argparse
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
BLOCK = 0x3004
MAXB = 32            # 参数最大 byte 偏移
BLOCK_LEN = MAXB + 1  # 33

TRACE_BYTE = 11
TRACE_MASK = 0xFF
TRACE_VALUES = {"off": 0x00, "ext": 0x01, "int": 0x02}

HTTP_BYTE = 10
HTTP_MASK = 0x40

# 已知的其它位（用于回显，避免误判）
KNOWN = {
    (11, 0xFF): ("TRACE", {0x00: "nicht_aktiv", 0x01: "ext_tracing", 0x02: "int_tracing"}),
    (10, 0x40): ("HTTP_ILEVEL_UPDATE", {0x00: "nicht_aktiv", 0x40: "aktiv"}),
}


def conn(t=5):
    return Hsfz(IP, 6801, sa=0xF4, ta=TA, timeout=t).connect()


def rq(h, u, label=None, tmo=5, show=True):
    try:
        r = h.request(bytes(u), timeout=tmo)
    except Exception:
        if show and label:
            print("  %-44s -> [timeout]" % label)
        return None
    if show and label:
        if len(r) >= 3 and r[0] == 0x7F:
            print("  %-44s -> NRC 0x%02X" % (label, r[2]))
        else:
            print("  %-44s -> %s" % (label, fmt(r, 80)))
    return r


def enter_coding(h):
    """10 03 -> 10 41"""
    r = rq(h, [0x10, 0x03], "10 03")
    time.sleep(0.25)
    r = rq(h, [0x10, 0x41], "10 41 codingSession")
    if not (r and r[0] == 0x50):
        return False
    time.sleep(0.2)
    r = rq(h, [0x22, 0xF1, 0x86], "22 F186 会话")
    return True


def read_block(h):
    """读块 0x3004，返回 (bytes, 来源说明)"""
    # 尝试 22 30 04
    r = rq(h, [0x22, BLOCK >> 8, BLOCK & 0xFF], "22 3004 (ReadDataByIdentifier)")
    if r and r[0] == 0x62 and len(r) > 3:
        return bytes(r[3:]), "22 3004"
    # 尝试编码专用读法：2E 3004 不带数据（有些 ECU 用它做读）
    # 或者通过 31 01 1002 IDR
    return None, None


def parse_block(data):
    print()
    print("  块 0x3004 数据 (%d 字节):" % len(data))
    print("   ", data.hex(" "))
    print()
    print("  关键参数:")
    for (byte, mask), (name, vals) in KNOWN.items():
        if byte < len(data):
            v = data[byte] & mask
            desc = vals.get(v, "0x%02X" % v)
            print("    byte %2d mask 0x%02X  %-22s = 0x%02X (%s)" % (byte, mask, name, v, desc))
    print()
    print("  全部字节（带 ASCII）:")
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hx = " ".join("%02x" % b for b in chunk)
        txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print("    %02X  %-47s  %s" % (i, hx, txt))


def cmd_read(a):
    h = conn()
    try:
        if not enter_coding(h):
            print("  进不了编码会话")
            return
        data, src = read_block(h)
        if data is None:
            print()
            print("  *** 22 3004 读不到 ***")
            print("  试试扩展会话、或者 31 01 1002 IDR")
            return
        parse_block(data)
    finally:
        try:
            h.request([0x10, 0x01], timeout=5)
        except Exception:
            pass
        try:
            h.close()
        except Exception:
            pass


def cmd_probe(a):
    h = conn()
    try:
        if not enter_coding(h):
            print("  进不了编码会话")
            return
        print()
        print("=" * 70)
        print("探测 2E 3004 各长度的返回（不提交真实数据，全 0）")
        print("=" * 70)
        for n in (0, 1, 2, 4, 8, 16, 24, 32, 33, 34, 40, 64):
            u = [0x2E, BLOCK >> 8, BLOCK & 0xFF] + [0x00] * n
            r = rq(h, u, "2E 3004 + %2d 字节" % n, tmo=4, show=False)
            if r is None:
                print("  2E 3004 + %2d -> [timeout]" % n)
            elif len(r) >= 3 and r[0] == 0x7F:
                print("  2E 3004 + %2d -> NRC 0x%02X" % (n, r[2]))
            else:
                print("  2E 3004 + %2d -> %s  ★★★" % (n, fmt(r, 40)))
            time.sleep(0.12)
    finally:
        try:
            h.request([0x10, 0x01], timeout=5)
        except Exception:
            pass
        try:
            h.close()
        except Exception:
            pass


def cmd_write(a):
    target = TRACE_VALUES.get(a.trace, 0x01)
    print("目标: TRACE = %s (0x%02X)" % (a.trace, target))
    if a.http_on:
        print("      HTTP_ILEVEL_UPDATE = aktiv (mask 0x40)")

    h = conn()
    try:
        if not enter_coding(h):
            print("  进不了编码会话")
            return
        data, src = read_block(h)
        if data is None:
            print()
            print("  *** 读不到当前块，拒绝盲写 ***")
            print("  先让 read 能用，再写。")
            return
        if len(data) < BLOCK_LEN:
            data = data + b"\x00" * (BLOCK_LEN - len(data))
            print("  [!] 读到的数据不足 %d 字节，补齐" % BLOCK_LEN)

        print()
        parse_block(data)

        new = bytearray(data)
        old = new[TRACE_BYTE]
        new[TRACE_BYTE] = (new[TRACE_BYTE] & ~TRACE_MASK & 0xFF) | (target & TRACE_MASK)
        if a.http_on:
            new[HTTP_BYTE] |= HTTP_MASK

        print()
        print("  修改:")
        print("    byte %d: 0x%02X -> 0x%02X  (TRACE)" % (TRACE_BYTE, old, new[TRACE_BYTE]))
        if old == new[TRACE_BYTE] and not a.http_on:
            print("  （已经是目标值，无需写入）")
            return

        if not a.commit:
            print()
            print("  DRY-RUN。加 --commit 才真的写。")
            print("  将要发送: 2E 3004 %s" % bytes(new).hex(" "))
            return

        print()
        print("  *** 3 秒后写入，Ctrl+C 可中止 ***")
        for i in (3, 2, 1):
            print("   %d..." % i)
            time.sleep(1)

        r = rq(h, bytes([0x2E, BLOCK >> 8, BLOCK & 0xFF]) + bytes(new), "2E 3004 写入  ★★★", tmo=10)
        if r and not (len(r) >= 3 and r[0] == 0x7F):
            print("  ✅ 写入成功")
        else:
            print("  ❌ 写入失败")
            return

        time.sleep(0.5)
        print()
        print("  回读验证:")
        data2, _ = read_block(h)
        if data2:
            parse_block(data2)
    finally:
        try:
            h.request([0x10, 0x01], timeout=5)
        except Exception:
            pass
        try:
            h.close()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser(description="EN2 编码块 0x3004 读写（TRACE 开关）")
    ap.add_argument("cmd", choices=["read", "probe", "write"])
    ap.add_argument("--trace", choices=["off", "ext", "int"], default="ext")
    ap.add_argument("--http-on", action="store_true", help="同时打开 HTTP_ILEVEL_UPDATE")
    ap.add_argument("--commit", action="store_true")
    a = ap.parse_args()
    if a.cmd == "read":
        cmd_read(a)
    elif a.cmd == "probe":
        cmd_probe(a)
    else:
        cmd_write(a)


if __name__ == "__main__":
    main()
