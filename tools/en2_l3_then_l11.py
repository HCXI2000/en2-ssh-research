#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_l3_then_l11.py — 先解锁 L3（27 11/12），再试 27 15

假设：级别 11 需要先解锁级别 9（L3）。很多 ECU 是分层安全访问。
如果成立，顺序就是：

    进编程会话
    27 11 <tester:4>   → 种子
    27 12 <sig:134>    → 67 12  (L3 解锁)
    27 15 <tester:4>   → 看还给不给 0x7E

给了种子就直接用 L3 密钥签，然后 27 16。
"""

import hashlib
import json
import os
import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from en2tool import Hsfz, HsfzError, fmt

IP = "169.254.121.54"; PORT = 6801
CONTROLLER = bytes.fromhex("000034ac")
KEYFILE = r"C:\BMW\nbtkit\l3_en2.json"
NRC = {0x10:"generalReject",0x11:"svcNotSupported",0x12:"subFnNotSupported",
       0x13:"incorrectLength",0x22:"conditionsNotCorrect",0x24:"seqError",
       0x31:"outOfRange",0x33:"securityDenied",0x35:"invalidKey",
       0x36:"exceedAttempts",0x37:"delayNotExpired",0x7E:"notInSession",
       0x7F:"svcNotInSession"}


def sign(seed, tester_id):
    d = json.load(open(KEYFILE, encoding="utf-8"))
    n = int(d["modulus_hex"], 16)
    dd = int(d["private_exponent_hex"], 16)
    block = bytes(tester_id) + CONTROLLER + bytes(seed)
    D = int.from_bytes(hashlib.md5(block).digest(), "little")
    s = pow(D, dd, n)
    sig = s.to_bytes(128, "little")
    wire = b"".join(sig[i:i + 4][::-1] for i in range(0, 128, 4))
    return b"\x00\x00\x00\x20" + wire


def call(hs, data, label, timeout=12):
    try:
        r = hs.request(bytes(data), timeout=timeout)
        extra = ""
        if r and len(r) >= 3 and r[0] == 0x7F:
            extra = "  [%s]" % NRC.get(r[2], "?")
        print("    %-36s -> %s%s" % (label, fmt(r, 68) if r else "（空）", extra))
        return r
    except HsfzError as e:
        print("    %-36s -> ERR %s" % (label, e))
        return None


def enter_prog(hs):
    call(hs, [0x10, 0x03], "10 03")
    call(hs, [0x31, 0x01, 0x0F, 0x0C, 0x03], "31 01 0F0C 03 EnergyMode=Flash")
    time.sleep(0.4)
    call(hs, [0x85, 0x02], "85 02")
    call(hs, [0x28, 0x01, 0x01], "28 01 01")
    call(hs, [0x31, 0x01, 0x10, 0x03, 0x01], "31 01 1003 01 ExtendedMode")
    time.sleep(0.4)
    call(hs, [0x10, 0x03], "10 03")
    call(hs, [0x10, 0x02], "10 02")


def main():
    tester_id = bytes.fromhex("00000000")

    print("=" * 76)
    print("阶段 1：进编程会话")
    print("=" * 76)
    hs = Hsfz(IP, PORT, sa=0xF4, ta=0x63, timeout=12).connect()
    try:
        enter_prog(hs)
    finally:
        try: hs.close()
        except Exception: pass

    time.sleep(3)
    hs = Hsfz(IP, PORT, sa=0xF4, ta=0x63, timeout=12).connect()
    try:
        r = call(hs, [0x22, 0xF1, 0x86], "22 F1 86")
        cur = r[3] if (r and len(r) >= 4) else None
        print("    会话 = %s" % (("0x%02X" % cur) if cur is not None else "?"))
        if cur != 0x02:
            print("    ❌ 没进编程会话，中止")
            return

        # ---------- 步骤 A：先解锁 L3 ----------
        print()
        print("=" * 76)
        print("步骤 A：解锁 L3 (27 11 / 27 12)")
        print("=" * 76)
        r = call(hs, bytes([0x27, 0x11]) + tester_id, "27 11 <tester:4>")
        if not r or r[0] != 0x67:
            print("    ❌ 拿不到 L3 种子")
            return

        seed9 = bytes(r[2:])
        print("    种子: %s" % seed9.hex(" "))
        if all(b == 0 for b in seed9):
            print("    种子全零 = L3 已解锁")
        else:
            w = sign(seed9, tester_id)
            r2 = call(hs, bytes([0x27, 0x12]) + w, "27 12 <sig:134>", timeout=15)
            if not r2 or r2[0] != 0x67:
                print("    ❌ L3 解锁失败")
                return
            print("    ★ L3 已解锁")

        # ---------- 步骤 B：现在再试 27 15 ----------
        print()
        print("=" * 76)
        print("步骤 B：L3 解锁后再试 27 15")
        print("=" * 76)
        for n in (4, 0, 6):
            r3 = call(hs, bytes([0x27, 0x15]) + bytes(n), "27 15 + %d 字节" % n)
            time.sleep(0.2)
            if r3 and r3[0] == 0x67:
                seed11 = bytes(r3[2:])
                print()
                print("    ★★★ 拿到级别 11 种子: %s" % seed11.hex(" "))
                if all(b == 0 for b in seed11):
                    print("    种子全零 = 级别 11 已解锁！")
                else:
                    w = sign(seed11, tester_id)
                    r4 = call(hs, bytes([0x27, 0x16]) + w, "27 16 <sig:134>", timeout=15)
                    if r4 and r4[0] == 0x67:
                        print()
                        print("    ★★★★ 级别 11 解锁成功！★★★★")
                    else:
                        print()
                        print("    ❌ 级别 11 密钥被拒 —— 用的是不同于 L3 的密钥")
                        if r4 and len(r4) >= 3 and r4[0] == 0x7F:
                            print("       NRC 0x%02X %s" % (r4[2], NRC.get(r4[2], "?")))
                break

        # ---------- 步骤 C：如果 L3 解锁了，先试试 A0B0 ----------
        print()
        print("=" * 76)
        print("步骤 C：L3 解锁状态下试 SSH 例程")
        print("=" * 76)
        call(hs, [0x31, 0x01, 0xA0, 0xB0], "31 01 A0 B0")
        call(hs, [0x31, 0x03, 0xA0, 0xF6], "31 03 A0 F6")
        call(hs, [0x31, 0x01, 0xA0, 0xFD], "31 01 A0 FD")
    finally:
        print()
        print("=" * 76)
        print("收尾")
        print("=" * 76)
        call(hs, [0x10, 0x03], "10 03")
        call(hs, [0x31, 0x01, 0x0F, 0x0C, 0x00], "EnergyMode off")
        call(hs, [0x10, 0x03], "10 03")
        call(hs, [0x31, 0x01, 0x10, 0x03, 0x00], "ExtendedMode off")
        call(hs, [0x28, 0x00, 0x01], "通信正常")
        call(hs, [0x85, 0x01], "DTC 开")
        call(hs, [0x10, 0x01], "10 01")
        try: hs.close()
        except Exception: pass


if __name__ == "__main__":
    main()
