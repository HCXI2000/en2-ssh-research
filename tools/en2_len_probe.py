#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对照测试：编程会话里 27 11（已知可用）vs 27 15（目标）的各种长度"""

import sys, os, time
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from en2tool import Hsfz, HsfzError, fmt

IP = "169.254.121.54"; PORT = 6801
NRC = {0x10:"generalReject",0x11:"svcNotSupported",0x12:"subFnNotSupported",
       0x13:"incorrectLength",0x22:"conditionsNotCorrect",0x24:"seqError",
       0x31:"outOfRange",0x33:"securityDenied",0x35:"invalidKey",
       0x36:"exceedAttempts",0x37:"delayNotExpired",0x7E:"notInSession",
       0x7F:"svcNotInSession"}

def call(hs, data, label, timeout=10):
    try:
        r = hs.request(bytes(data), timeout=timeout)
        extra = ""
        if r and len(r) >= 3 and r[0] == 0x7F:
            extra = "  %s" % NRC.get(r[2], "?")
        print("    %-34s -> %s%s" % (label, fmt(r, 64) if r else "（空）", extra))
        return r
    except HsfzError as e:
        print("    %-34s -> ERR %s" % (label, e))
        return None

def enter_prog(hs):
    call(hs, [0x10, 0x03], "10 03")
    call(hs, [0x31, 0x01, 0x0F, 0x0C, 0x03], "31 01 0F0C 03")
    time.sleep(0.4)
    call(hs, [0x85, 0x02], "85 02")
    call(hs, [0x28, 0x01, 0x01], "28 01 01")
    call(hs, [0x31, 0x01, 0x10, 0x03, 0x01], "31 01 1003 01")
    time.sleep(0.4)
    call(hs, [0x10, 0x03], "10 03")
    call(hs, [0x10, 0x02], "10 02")

def main():
    print("=" * 74)
    print("进编程会话")
    print("=" * 74)
    hs = Hsfz(IP, PORT, sa=0xF4, ta=0x63, timeout=10).connect()
    try:
        enter_prog(hs)
    finally:
        try: hs.close()
        except Exception: pass

    time.sleep(3)
    hs = Hsfz(IP, PORT, sa=0xF4, ta=0x63, timeout=10).connect()
    try:
        r = call(hs, [0x22, 0xF1, 0x86], "22 F1 86")
        cur = r[3] if (r and len(r) >= 4) else None
        print("    当前会话 = %s" % (("0x%02X" % cur) if cur is not None else "?"))
        if cur != 0x02:
            print("    ❌ 没进编程会话")
            return

        for sub, name in ((0x11, "27 11 (L3, 已知可用)"), (0x15, "27 15 (L11, 目标)")):
            print()
            print("=" * 74)
            print(name)
            print("=" * 74)
            # 试各种长度：0 / 2 / 4 / 6 / 8 字节附加
            for n in (0, 2, 4, 6, 8):
                payload = [0x27, sub] + [0x00] * n
                call(hs, payload, "长度 %d (%d 字节)" % (n, len(payload)))
                time.sleep(0.2)
    finally:
        print()
        print("=" * 74)
        print("收尾")
        print("=" * 74)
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
