#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_sa_probe.py — EntryEvo SecurityAccess 级别探测器

为什么需要它
------------
`en2tool.py sa` 只把 `27 <奇数>` 发一遍看有没有种子，**不会签名**。
而真正的答案是：某个级别的种子，能不能用**我们手上的 L3 密钥**签过去。

如果能 —— 说明宝马的 SecurityAccess 是**级别无关**的，那么 `27 15`（SSH 关口）
很可能也能用同一把密钥过，那就**不用等 Feature Installer 的码**了。

协议（已在真车上验证的 L3）
--------------------------
    27 11 <tester:4>          →  67 11 <seed:8>
    MD5 输入 = [tester:4][000034AC:4][seed:8]
    D  = int.from_bytes(md5(输入).digest(), "little")
    s  = pow(D, d, n)                       # RSA-1024, e=3
    sig = s.to_bytes(128, "little")
    线上格式 = 00 00 00 20 + 每个 32 位字按字节反转   (共 134 字节)
    27 12 <wire>              →  67 12

用法
----
    python en2_sa_probe.py                 # 枚举 27 01..27 1F 的所有奇数
    python en2_sa_probe.py --levels 9,10,11,15
    python en2_sa_probe.py --test-a0b0     # 解锁后自动试 SSH 例程

级别 ↔ 子功能
-------------
    级别 N = 请求种子 2N-1，发送密钥 2N
    27 11/27 12 → 级别 9   ← 社区叫它 "L3"，已破
    27 13/27 14 → 级别 10  ← FSC 写的前置
    27 15/27 16 → 级别 11  ← ★ SSH 关口
    27 1D/27 1E → 级别 15  ← M4 里有 LVL_15 的比较
"""

import argparse
import hashlib
import json
import os
import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from en2tool import Hsfz, HsfzError, fmt   # noqa: E402

IP = "169.254.121.54"
PORT = 6801
TESTER = 0xF4
TA = 0x63

# EntryEvo BTLD SWID
CONTROLLER = bytes.fromhex("000034ac")
KEYFILE = r"C:\BMW\nbtkit\l3_en2.json"


def load_l3(path=KEYFILE):
    d = json.load(open(path, encoding="utf-8"))
    return (int(d["modulus_hex"], 16),
            int(d["private_exponent_hex"], 16),
            int(d.get("public_exponent", 3)))


L3_N, L3_D, L3_E = load_l3()


def md5_block(seed, tester_id=b"\x00\x00\x00\x00", controller=CONTROLLER):
    return bytes(tester_id) + bytes(controller) + bytes(seed)


def sign(block):
    D = int.from_bytes(hashlib.md5(block).digest(), "little")
    s = pow(D, L3_D, L3_N)
    sig = s.to_bytes(128, "little")
    if pow(int.from_bytes(sig, "little"), L3_E, L3_N) != D:
        raise RuntimeError("签名自校验失败")
    return sig


def wire(sig):
    mag = b"".join(sig[i:i + 4][::-1] for i in range(0, 128, 4))
    return b"\x00\x00\x00\x20" + mag


NRC = {
    0x10: "generalReject", 0x11: "serviceNotSupported", 0x12: "subFunctionNotSupported",
    0x13: "incorrectLength", 0x22: "conditionsNotCorrect", 0x24: "seqError",
    0x31: "outOfRange", 0x33: "securityDenied", 0x35: "invalidKey",
    0x36: "exceedAttempts", 0x37: "delayNotExpired", 0x7E: "notInSession",
    0x7F: "svcNotInSession",
}


def classify(resp):
    if resp is None:
        return "timeout", None
    if len(resp) >= 3 and resp[0] == 0x7F:
        return "NRC", resp[2]
    return "POS", None


def probe_level(hs, level, tester_id, timeout=4.0):
    """返回 dict，包含完整结果"""
    sub_req = (level * 2 - 1) & 0xFF
    sub_key = (level * 2) & 0xFF
    res = {
        "level": level,
        "request_sub": "0x%02X" % sub_req,
        "sendkey_sub": "0x%02X" % sub_key,
        "seed_resp": None,
        "seed_ok": False,
        "seed_len": 0,
        "zero_seed": False,
        "sign_result": None,
        "unlocked": False,
        "note": "",
    }

    # 1) 请求种子
    try:
        r = hs.request(bytes([0x27, sub_req]) + bytes(tester_id), timeout=timeout)
    except HsfzError as e:
        res["seed_resp"] = "ERR %s" % e
        res["note"] = "请求超时"
        return res

    tag, code = classify(r)
    if tag != "POS":
        if tag == "timeout":
            res["seed_resp"] = "timeout"
            res["note"] = "无响应"
            return res
        res["seed_resp"] = "NRC 0x%02X %s" % (code, NRC.get(code, "?"))
        if code == 0x12:
            res["note"] = "该级别不存在"
        elif code == 0x7F or code == 0x7E:
            res["note"] = "当前会话不支持 —— 换 10 02 / 10 41 再试"
        elif code == 0x33:
            res["note"] = "被拒绝（可能需要先做前置例程）"
        elif code == 0x22:
            res["note"] = "条件不满足"
        return res

    if r[0] != 0x67 or len(r) < 2:
        res["seed_resp"] = fmt(r, 40)
        res["note"] = "正响应但格式异常"
        return res

    seed = bytes(r[2:])
    res["seed_resp"] = "67 %02X %s" % (sub_req, seed.hex(" "))
    res["seed_ok"] = True
    res["seed_len"] = len(seed)
    res["zero_seed"] = all(b == 0 for b in seed) if seed else True

    if res["zero_seed"]:
        res["note"] = "★ 零种子 = 该级别已解锁，可直接做后续操作"
        res["unlocked"] = True
        return res

    # 2) 用 L3 密钥签名
    try:
        blk = md5_block(seed, tester_id=tester_id)
        sig = sign(blk)
        w = wire(sig)
    except Exception as e:
        res["sign_result"] = "签名失败: %s" % e
        return res

    # 3) 发送密钥
    try:
        r2 = hs.request(bytes([0x27, sub_key]) + w, timeout=timeout + 2)
    except HsfzError as e:
        res["sign_result"] = "ERR %s" % e
        res["note"] = "发送密钥超时"
        return res

    tag2, code2 = classify(r2)
    if tag2 == "POS":
        res["sign_result"] = "67 %02X  ← 解锁成功" % sub_key
        res["unlocked"] = True
        res["note"] = "★★★ 同一把 L3 密钥可以过这一级！"
    else:
        res["sign_result"] = "NRC 0x%02X %s" % (code2, NRC.get(code2, "?"))
        if code2 == 0x35:
            res["note"] = "密钥被拒 —— 这一级用的是**不同的密钥**（很可能是 VIN 绑定）"
        elif code2 == 0x36:
            res["note"] = "尝试次数超限 —— 停止测试这一级"
        elif code2 == 0x37:
            res["note"] = "冷却中，等 10 分钟"
        else:
            res["note"] = "未知拒绝"
    return res


def hexdump_short(b, n=40):
    s = b.hex(" ")
    return s if len(s) <= n else s[:n] + "…"


def main():
    ap = argparse.ArgumentParser(description="EntryEvo SecurityAccess 级别探测")
    ap.add_argument("--ip", default=IP)
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--levels", default="",
                    help="逗号分隔的级别号；留空 = 1..16 全试")
    ap.add_argument("--tester-id", default="00000000")
    ap.add_argument("--session", default="03", help="先进入的会话子功能（默认 03 扩展）")
    ap.add_argument("--test-a0b0", action="store_true", help="解锁后自动试 31 01 A0 B0")
    ap.add_argument("--out", default="")
    a = ap.parse_args()

    if a.levels:
        levels = [int(x) for x in a.levels.split(",") if x.strip()]
    else:
        levels = list(range(1, 17))

    tester_id = bytes.fromhex(a.tester_id)

    print("=" * 70)
    print("EntryEvo SecurityAccess 级别探测")
    print("=" * 70)
    print("  controller : %s" % CONTROLLER.hex())
    print("  tester id  : %s" % tester_id.hex())
    print("  待测级别   : %s" % levels)
    print()

    hs = Hsfz(a.ip, a.port, sa=TESTER, ta=TA, timeout=5).connect()
    results = []
    unlocked_any = []
    try:
        # 进扩展会话
        try:
            hs.request(bytes([0x10, int(a.session, 16)]), timeout=5)
        except HsfzError:
            pass
        time.sleep(0.2)

        for lv in levels:
            print("-" * 70)
            print("级别 %d   (%02X / %02X)" % (lv, (lv * 2 - 1) & 0xFF, (lv * 2) & 0xFF))
            r = probe_level(hs, lv, tester_id)
            results.append(r)

            print("  请求种子 : %s" % (r["seed_resp"] or "-"))
            if r["seed_ok"]:
                print("  种子长度 : %d 字节" % r["seed_len"])
            if r["sign_result"]:
                print("  签名结果 : %s" % r["sign_result"])
            if r["note"]:
                print("  判断     : %s" % r["note"])
            if r["unlocked"]:
                unlocked_any.append(lv)
            print()
            time.sleep(0.3)

        # 如果有解锁的级别，测 A0B0
        if a.test_a0b0 and unlocked_any:
            print("=" * 70)
            print("检测到已解锁的级别: %s —— 试 SSH 例程" % unlocked_any)
            print("=" * 70)
            for uds, label in (
                ([0x31, 0x01, 0xA0, 0xB0], "31 01 A0 B0 SSH enable"),
                ([0x31, 0x03, 0xA0, 0xF6], "31 03 A0 F6 read status"),
                ([0x31, 0x01, 0xA0, 0xFD], "31 01 A0 FD read result"),
            ):
                try:
                    rr = hs.request(bytes(uds), timeout=8)
                    print("  %-34s -> %s" % (label, fmt(rr, 60)))
                except HsfzError as e:
                    print("  %-34s -> ERR %s" % (label, e))
                time.sleep(0.4)

    finally:
        try:
            hs.request([0x10, 0x01], timeout=5)
        except Exception:
            pass
        try:
            hs.close()
        except Exception:
            pass

    # 总结
    print()
    print("=" * 70)
    print("总结")
    print("=" * 70)
    exists = [r for r in results if r["seed_ok"]]
    if not exists:
        print("  ❌ 没有任何级别返回种子")
    else:
        print("  返回种子的级别: %s" % [r["level"] for r in exists])
    if unlocked_any:
        print("  ★ 已解锁的级别: %s" % unlocked_any)
        print("  ★ 下一步: python en2tool.py raw --uds \"31 01 A0 B0\"")
    else:
        print("  没有级别用 L3 密钥解锁成功")

    out = a.out or ("en2_sa_probe_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"controller": CONTROLLER.hex(),
                   "tester_id": tester_id.hex(),
                   "results": results,
                   "unlocked": unlocked_any}, f, ensure_ascii=False, indent=1)
    print()
    print("  报告已写入: %s" % out)


if __name__ == "__main__":
    main()
