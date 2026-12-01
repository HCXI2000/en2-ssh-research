#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_progmode_probe.py — 按文档序列进编程会话，然后在里面试 SecurityAccess

背景：`27` 在会话 01/03 里返回 0x7F，连已知能用的 27 11 也是。
      10 02 直接进返回 0x22 conditionsNotCorrect。
      → 说明必须走完整的 EnergyMode 准备序列。

序列（docs/05_FLASH_ANALYSIS.md）：
    10 03
    22 2504
    31 01 0F0C 03     EnergyMode = Flash
    22 100A           验证
    85 02             DTC 关闭
    28 01 01          通信控制
    22 F100
    31 01 1003 01     SetExtendedMode
    22 100E           验证
    10 03             再进一次扩展
    22 2504
    10 02             → 编程会话
        [断线重连，用 22 F186 确认会话变成 02]
    然后 27 11 / 13 / 15 / 1D

收尾一律关掉 EnergyMode。
"""

import sys, os, time
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from en2tool import Hsfz, HsfzError, fmt   # noqa: E402

IP = "169.254.121.54"
PORT = 6801


def call(hs, uds_hex, label, timeout=8):
    try:
        r = hs.request(bytes.fromhex(uds_hex), timeout=timeout)
        print("    %-30s -> %s" % (label, fmt(r, 70) if r else "（空）"))
        return r
    except HsfzError as e:
        print("    %-30s -> ERR %s" % (label, e))
        return None


def connect():
    return Hsfz(IP, PORT, sa=0xF4, ta=0x63, timeout=8).connect()


def teardown(hs):
    """无论如何都把模式关掉"""
    print()
    print("  ── 收尾：关闭 EnergyMode / ExtendedMode ──")
    call(hs, "10 03", "10 03")
    call(hs, "31 01 0F0C 00", "EnergyMode off")
    call(hs, "10 03", "10 03")
    call(hs, "31 01 1003 00", "ExtendedMode off")
    call(hs, "28 00 01", "通信正常")
    call(hs, "85 01", "DTC 开启")
    call(hs, "10 01", "10 01")


def main():
    print("=" * 74)
    print("按文档序列准备编程会话")
    print("=" * 74)

    hs = connect()
    ok_prog = False
    try:
        call(hs, "10 03", "10 03 扩展会话")
        call(hs, "22 2504", "22 2504 闪存时序")
        call(hs, "22 100A", "22 100A EnergyMode (前)")
        call(hs, "31 01 0F0C 03", "31 01 0F0C 03 → Flash")
        time.sleep(0.4)
        call(hs, "22 100A", "22 100A EnergyMode (后)")
        call(hs, "85 02", "85 02 DTC 关")
        call(hs, "28 01 01", "28 01 01 通信控制")
        call(hs, "22 F100", "22 F100 sub-state")
        call(hs, "31 01 1003 01", "31 01 1003 01 SetExtendedMode")
        time.sleep(0.4)
        call(hs, "22 100E", "22 100E ExtendedMode")
        call(hs, "10 03", "10 03 再次扩展")
        call(hs, "22 2504", "22 2504")
        print()
        print("  ── 现在尝试进入编程会话 10 02 ──")
        r = call(hs, "10 02", "10 02 编程会话")
        ok_prog = r is not None and len(r) >= 1 and r[0] == 0x50
    finally:
        try:
            hs.close()
        except Exception:
            pass

    # 等车机切换
    print()
    print("  等待 3 秒（车机会重启诊断栈）...")
    time.sleep(3)

    # 重连确认会话
    hs = connect()
    try:
        r = call(hs, "22 F1 86", "22 F1 86 确认会话")
        cur = r[3] if (r and len(r) >= 4 and r[0] == 0x62) else None
        print()
        if cur == 0x02:
            print("  ★★★ 已进入编程会话 0x02 —— 现在试 SecurityAccess")
            print()
            for sub in (0x11, 0x13, 0x15, 0x1D, 0x01, 0x03, 0x09):
                call(hs, "27 %02X" % sub, "27 %02X 请求种子" % sub)
                time.sleep(0.2)
            print()
            print("  ── 试 SSH 例程 ──")
            call(hs, "31 01 A0 B0", "31 01 A0 B0")
            call(hs, "31 03 A0 F6", "31 03 A0 F6")
            call(hs, "31 01 A0 FD", "31 01 A0 FD")
        elif cur == 0x01:
            print("  ❌ 还是默认会话 0x01 —— 编程会话没进去")
            print("     （有些单元需要 E-Sys 的特定前置条件）")
        else:
            print("  当前会话: %s" % (("0x%02X" % cur) if cur is not None else "读不到"))
    finally:
        teardown(hs)
        try:
            hs.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()
