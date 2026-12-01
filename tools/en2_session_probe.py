#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""会话排查：确认进没进扩展/编程会话，并在每个会话里试 27 13/15/1D"""

import sys, os, time
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from en2tool import Hsfz, HsfzError, fmt

IP = "169.254.121.54"
PORT = 6801

def show(hs, uds, label):
    try:
        r = hs.request(bytes.fromhex(uds), timeout=6)
        print("    %-26s -> %s" % (label, fmt(r, 60) if r else "（空）"))
        return r
    except HsfzError as e:
        print("    %-26s -> ERR %s" % (label, e))
        return None

hs = Hsfz(IP, PORT, sa=0xF4, ta=0x63, timeout=6).connect()
try:
    print("=" * 72)
    print("0) 当前状态")
    print("=" * 72)
    show(hs, "22 F1 86", "22 F1 86 (SVK+会话)")
    show(hs, "22 F1 01", "22 F1 01 (SVK)")
    show(hs, "22 F1 00", "22 F1 00 (substate)")

    for sess, name in ((0x03, "extended"), (0x02, "programming"), (0x41, "coding")):
        print()
        print("=" * 72)
        print("进入会话 0x%02X (%s)" % (sess, name))
        print("=" * 72)
        show(hs, "10 %02X" % sess, "10 %02X" % sess)
        time.sleep(0.3)
        show(hs, "22 F1 86", "22 F1 86 确认会话")
        print()
        print("  试 SecurityAccess 各种子功能：")
        for sub in (0x01, 0x03, 0x09, 0x0B, 0x0B, 0x11, 0x13, 0x15, 0x1D):
            show(hs, "27 %02X" % sub, "27 %02X" % sub)
            time.sleep(0.15)
        # 回默认会话
        show(hs, "10 01", "10 01 回默认")
        time.sleep(0.3)

    print()
    print("=" * 72)
    print("回到默认会话，并关掉可能打开的模式")
    print("=" * 72)
    show(hs, "10 03", "10 03")
    show(hs, "31 01 0F0C 00", "EnergyMode off")
    show(hs, "31 01 1003 00", "ExtendedMode off")
    show(hs, "10 01", "10 01")
finally:
    try:
        hs.close()
    except Exception:
        pass
