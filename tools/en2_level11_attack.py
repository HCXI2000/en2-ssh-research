#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_level11_attack.py — 进编程会话，用完整 payload 打 27 15 / 27 16

关键发现：
  编程会话 0x02 里，27 11 和 27 15 都返回 NRC 0x13（长度错误）= 服务存在
  而 27 13 / 27 1D 返回 NRC 0x12 = 不存在
  → 级别 11 的请求要带 4 字节 tester ID

流程：
  1. 走 EnergyMode 准备序列进 10 02
  2. 27 15 <tester:4>  → 拿 8 字节种子
  3. 用 L3 密钥签名（controller 000034AC）
  4. 27 16 <134 字节>  → 看能不能过
  5. 如果过了 → 31 01 A0 B0
  6. 无论如何关掉 EnergyMode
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
from en2tool import Hsfz, HsfzError, fmt          # noqa: E402

IP = "169.254.121.54"
PORT = 6801
TESTER = 0xF4
TA = 0x63

CONTROLLER = bytes.fromhex("000034ac")
KEYFILE = r"C:\BMW\nbtkit\l3_en2.json"

NRC = {
    0x10: "generalReject", 0x11: "serviceNotSupported", 0x12: "subFunctionNotSupported",
    0x13: "incorrectLength", 0x22: "conditionsNotCorrect", 0x24: "seqError",
    0x31: "outOfRange", 0x33: "securityDenied", 0x35: "invalidKey",
    0x36: "exceedAttempts", 0x37: "delayNotExpired", 0x7E: "notInSession",
    0x7F: "svcNotInSession",
}


def load_l3(path=KEYFILE):
    d = json.load(open(path, encoding="utf-8"))
    return (int(d["modulus_hex"], 16),
            int(d["private_exponent_hex"], 16),
            int(d.get("public_exponent", 3)))


def sign_l3(seed, tester_id):
    n, dd, e = load_l3()
    block = bytes(tester_id) + CONTROLLER + bytes(seed)
    D = int.from_bytes(hashlib.md5(block).digest(), "little")
    s = pow(D, dd, n)
    sig = s.to_bytes(128, "little")
    wire = b"".join(sig[i:i + 4][::-1] for i in range(0, 128, 4))
    return b"\x00\x00\x00\x20" + wire, D


def call(hs, data, label, timeout=10):
    try:
        r = hs.request(bytes(data), timeout=timeout)
        print("    %-32s -> %s" % (label, fmt(r, 72) if r else "（空）"))
        return r
    except HsfzError as e:
        print("    %-32s -> ERR %s" % (label, e))
        return None


def main():
    tester_id = bytes.fromhex("00000000")

    print("=" * 74)
    print("阶段 1：进编程会话")
    print("=" * 74)
    hs = Hsfz(IP, PORT, sa=TESTER, ta=TA, timeout=10).connect()
    try:
        call(hs, [0x10, 0x03], "10 03")
        call(hs, [0x31, 0x01, 0x0F, 0x0C, 0x03], "31 01 0F0C 03 EnergyMode=Flash")
        time.sleep(0.4)
        r = call(hs, [0x22, 0x10, 0x0A], "22 100A 确认")
        call(hs, [0x85, 0x02], "85 02 DTC 关")
        call(hs, [0x28, 0x01, 0x01], "28 01 01")
        call(hs, [0x31, 0x01, 0x10, 0x03, 0x01], "31 01 1003 01 ExtendedMode")
        time.sleep(0.4)
        call(hs, [0x22, 0x10, 0x0E], "22 100E 确认")
        call(hs, [0x10, 0x03], "10 03 再次")
        r = call(hs, [0x10, 0x02], "10 02 编程会话")
    finally:
        try:
            hs.close()
        except Exception:
            pass

    print()
    print("  等 3 秒重连...")
    time.sleep(3)

    hs = Hsfz(IP, PORT, sa=TESTER, ta=TA, timeout=10).connect()
    try:
        r = call(hs, [0x22, 0xF1, 0x86], "22 F1 86 确认会话")
        cur = r[3] if (r and len(r) >= 4) else None
        if cur != 0x02:
            print()
            print("  ❌ 没进编程会话（当前 0x%02X），中止" % (cur or 0))
            return

        print()
        print("=" * 74)
        print("阶段 2：27 15 请求种子（带 4 字节 tester ID）")
        print("=" * 74)
        req = bytes([0x27, 0x15]) + tester_id
        print("    发送: %s" % req.hex(" "))
        r = call(hs, req, "27 15 <tester:4>")

        if not r or r[0] != 0x67:
            print()
            if r and len(r) >= 3 and r[0] == 0x7F:
                print("  ❌ 拿不到种子: NRC 0x%02X %s" % (r[2], NRC.get(r[2], "?")))
                if r[2] == 0x13:
                    print("     长度还是不对。试 2 / 6 / 10 字节的其它 tester 形式。")
            return

        seed = bytes(r[2:])
        print()
        print("  ★★★ 拿到种子: %s" % seed.hex(" "))
        if all(b == 0 for b in seed):
            print("     种子全零 = 该级别已解锁！")
            print()
            print("  ── 直接试 SSH 例程 ──")
            call(hs, [0x31, 0x01, 0xA0, 0xB0], "31 01 A0 B0")
            return

        print()
        print("=" * 74)
        print("阶段 3：用 L3 密钥签名")
        print("=" * 74)
        try:
            wire, D = sign_l3(seed, tester_id)
            print("    MD5 输入 : %s" % (tester_id + CONTROLLER + seed).hex(" "))
            print("    D        : 0x%032X" % D)
            print("    签名长度 : %d 字节" % len(wire))
        except Exception as ex:
            print("    ❌ 签名失败: %s" % ex)
            return

        print()
        print("=" * 74)
        print("阶段 4：27 16 发送密钥")
        print("=" * 74)
        r2 = call(hs, bytes([0x27, 0x16]) + wire, "27 16 <134 字节>", timeout=15)

        print()
        if r2 and r2[0] == 0x67:
            print("  ★★★ 级别 11 解锁成功！★★★")
            print()
            print("=" * 74)
            print("阶段 5：试 SSH 例程")
            print("=" * 74)
            call(hs, [0x31, 0x01, 0xA0, 0xB0], "31 01 A0 B0")
            call(hs, [0x31, 0x03, 0xA0, 0xF6], "31 03 A0 F6")
            call(hs, [0x31, 0x01, 0xA0, 0xFD], "31 01 A0 FD")
            print()
            print("  查端口：")
            import socket
            for p in (22, 3125):
                s = socket.socket()
                s.settimeout(2)
                try:
                    s.connect((IP, p)); s.close()
                    print("    tcp/%-5d ✅ 开" % p)
                except OSError:
                    print("    tcp/%-5d ❌ 不通" % p)
        elif r2 and len(r2) >= 3 and r2[0] == 0x7F:
            print("  ❌ 密钥被拒: NRC 0x%02X %s" % (r2[2], NRC.get(r2[2], "?")))
            if r2[2] == 0x35:
                print("     → 级别 11 用的是**不同于 L3 的密钥**（VIN 绑定）")
                print("     → 只能等 Feature Installer 的码")
            elif r2[2] == 0x36:
                print("     → 尝试次数超限，别再试这一级")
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
        call(hs, [0x85, 0x01], "DTC 开启")
        call(hs, [0x10, 0x01], "10 01")
        try:
            hs.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()
