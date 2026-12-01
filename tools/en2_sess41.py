#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""最后一搏：带 EnergyMode 准备进会话 41 和其它扩展会话，在里面试 27 15"""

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
            extra = "  [%s]" % NRC.get(r[2], "?")
        print("      %-30s -> %s%s" % (label, fmt(r, 56) if r else "（空）", extra))
        return r
    except HsfzError as e:
        print("      %-30s -> ERR %s" % (label, e))
        return None

def probe_27(hs):
    """在每个会话里试 27 15 和 27 11"""
    for sub, name in ((0x15, "27 15"), (0x11, "27 11")):
        r = call(hs, bytes([0x27, sub]) + bytes(4), name)
        time.sleep(0.15)

def main():
    hs = Hsfz(IP, PORT, sa=0xF4, ta=0x63, timeout=10).connect()
    try:
        # 先做 EnergyMode 准备（这样 41 才可能进去）
        print("=" * 76)
        print("前置：EnergyMode 准备")
        print("=" * 76)
        call(hs, [0x10, 0x03], "10 03")
        call(hs, [0x31, 0x01, 0x0F, 0x0C, 0x03], "31 01 0F0C 03")
        time.sleep(0.4)
        call(hs, [0x85, 0x02], "85 02")
        call(hs, [0x28, 0x01, 0x01], "28 01 01")
        call(hs, [0x31, 0x01, 0x10, 0x03, 0x01], "31 01 1003 01")
        time.sleep(0.4)

        # 试各种会话
        for sess in (0x41, 0x60, 0x61, 0x40, 0x42, 0x03):
            print()
            print("=" * 76)
            print("会话 0x%02X" % sess)
            print("=" * 76)
            call(hs, [0x10, 0x03], "10 03 先回扩展")
            time.sleep(0.2)
            r = call(hs, [0x10, sess], "10 %02X" % sess)
            time.sleep(0.4)
            r2 = call(hs, [0x22, 0xF1, 0x86], "22 F1 86")
            cur = r2[3] if (r2 and len(r2) >= 4) else None
            if cur == sess:
                print("      ★ 进入成功，试 27：")
                probe_27(hs)
            else:
                print("      （当前会话 %s）" % (("0x%02X" % cur) if cur is not None else "?"))
            # 回扩展
            call(hs, [0x10, 0x03], "10 03 回退")
            time.sleep(0.2)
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
