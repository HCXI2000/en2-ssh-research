#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_quicktest.py — 上车一条命令跑完全部关键测试，输出报告

它把《09_CAR_TEST_PLAN.md》第 1、2 轮做成一次执行：

  A. 连通性 + 身份（VIN / HWEL / 会话）
  B. ★ UDS 服务扫描 —— 找 0x23 / 0x3D / 0xBA / 0xBB
  C. ★ SecurityAccess 级别探测 —— 27 13 / 15 / 1D 能不能用 L3 密钥过
  D. 如果 C 解锁了，自动试 31 01 A0 B0 并检查 tcp/22
  E. 端口快照（22 / 3125 / 3490 / 6801）

用法
----
    python en2_quicktest.py                     # 全部跑
    python en2_quicktest.py --ip 169.254.121.54
    python en2_quicktest.py --only b            # 只跑服务扫描
    python en2_quicktest.py --only c

输出
----
    屏幕：人类可读的逐项结果
    文件：en2_quicktest_<时间>.json  +  en2_quicktest_<时间>.txt
    最后一段是「结论」，直接贴到 GitHub issue 就行。
"""

import argparse
import json
import os
import socket
import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from en2tool import Hsfz, HsfzError, fmt          # noqa: E402

DEFAULT_IP = "169.254.121.54"
DEFAULT_PORT = 6801
TA = 0x63
SA = 0xF4

NRC = {
    0x10: "generalReject", 0x11: "serviceNotSupported", 0x12: "subFunctionNotSupported",
    0x13: "incorrectLength", 0x21: "busy", 0x22: "conditionsNotCorrect",
    0x24: "seqError", 0x31: "outOfRange", 0x33: "securityDenied",
    0x35: "invalidKey", 0x36: "exceedAttempts", 0x37: "delayNotExpired",
    0x70: "uploadDownloadNotAccepted", 0x72: "progFailure", 0x73: "wrongBlockSeq",
    0x78: "responsePending", 0x7E: "notInSession", 0x7F: "svcNotInSession",
}

# 最能一击必杀的四个服务
HOT_SIDS = {
    0x23: "ReadMemoryByAddress",
    0x3D: "WriteMemoryByAddress",
    0xBA: "BMW private memory read",
    0xBB: "BMW private memory write",
}

# 主要关心这些
NOTABLE_SIDS = {
    0x10: "DiagnosticSessionControl", 0x11: "ECUReset", 0x14: "ClearDiagnosticInformation",
    0x19: "ReadDTCInformation", 0x22: "ReadDataByIdentifier", 0x27: "SecurityAccess",
    0x28: "CommunicationControl", 0x2A: "ReadDataByPeriodicIdentifier",
    0x2C: "DynamicallyDefineDataIdentifier", 0x2E: "WriteDataByIdentifier",
    0x2F: "InputOutputControlByIdentifier", 0x31: "RoutineControl",
    0x34: "RequestDownload", 0x35: "RequestUpload", 0x36: "TransferData",
    0x37: "RequestTransferExit", 0x38: "RequestFileTransfer",
    0x3E: "TesterPresent", 0x85: "ControlDTCSetting",
    0x86: "ResponseOnEvent", 0x87: "LinkControl",
}


class Report:
    def __init__(self):
        self.lines = []
        self.data = {}

    def w(self, s=""):
        print(s)
        self.lines.append(s)

    def head(self, title):
        self.w()
        self.w("=" * 74)
        self.w(title)
        self.w("=" * 74)

    def save(self, stem):
        txt = os.path.join(HERE, stem + ".txt")
        js = os.path.join(HERE, stem + ".json")
        with open(txt, "w", encoding="utf-8") as f:
            f.write("\n".join(self.lines))
        with open(js, "w", encoding="utf-8") as f:
            json.dump(self.data, f, ensure_ascii=False, indent=1)
        return txt, js


def tcp_open(host, port, timeout=1.5):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        s.close()
        return True
    except OSError:
        s.close()
        return False


# --------------------------------------------------------------- A. 身份
def step_a(rep, hs):
    rep.head("A. 连通性 / 身份")
    out = {}

    r = hs.request([0x22, 0xF1, 0x90], timeout=6)
    vin = None
    if r and r[0] == 0x62 and len(r) >= 3:
        vin = bytes(r[3:]).decode("ascii", "replace").strip("\x00")
    rep.w("  VIN        : %s" % (vin or "读取失败"))
    out["vin"] = vin

    # 真机实测（2026-12-01）：22 F1 86 -> 62 F1 86 <session:1>，共 4 字节。
    # mock 返回 7 字节（含 SVK），所以要按长度自适应。
    r = hs.request([0x22, 0xF1, 0x86], timeout=6)
    if r and r[0] == 0x62 and len(r) >= 4:
        sess = r[-1]
        if len(r) >= 7:
            svk = bytes(r[3:6]).hex()
        else:
            svk = None
        rep.w("  SVK        : %s" % (svk or "（真机不返回 SVK，用 22 F101 读）"))
        rep.w("  当前会话   : 0x%02X" % sess)
        out["svk"] = svk
        out["session"] = sess
    else:
        rep.w("  会话读取失败: %s" % fmt(r, 40) if r else "  会话读取失败")

    rep.data["identity"] = out
    return out


# --------------------------------------------------------------- B. SID 扫描
def step_b(rep, hs):
    rep.head("B. UDS 服务扫描（找 0x23 / 0x3D / 0xBA / 0xBB）")
    rep.w("  对每个 SID 发最小载荷；7F xx 11 = 不存在，其他 = 存在")
    rep.w()

    present = {}
    hot_found = {}

    for sid in range(0x00, 0x100):
        if sid == 0x3E:
            continue
        try:
            r = hs.request([sid], timeout=0.35)
        except HsfzError:
            continue
        if not r:
            continue
        if r[0] == 0x7F:
            if len(r) >= 3 and r[2] == 0x11:
                continue          # 明确不存在
            present[sid] = "NRC 0x%02X %s" % (r[2], NRC.get(r[2], "?"))
        else:
            present[sid] = "正响应 %s" % fmt(r, 24)
        if sid in HOT_SIDS:
            hot_found[sid] = present[sid]
            rep.w("  ★★★ 0x%02X %-28s %s" % (sid, HOT_SIDS[sid], present[sid]))

    rep.w()
    rep.w("  存在的 SID 共 %d 个：" % len(present))
    for sid in sorted(present):
        name = NOTABLE_SIDS.get(sid, HOT_SIDS.get(sid, ""))
        rep.w("    0x%02X  %-32s %s" % (sid, name, present[sid]))

    rep.data["sids_present"] = {("0x%02X" % k): v for k, v in present.items()}
    rep.data["hot_sids"] = {("0x%02X" % k): v for k, v in hot_found.items()}

    rep.w()
    if 0x3D in present or 0xBB in present:
        rep.w("  ★★★ 结论：存在内存写服务 —— 有空直接写 0x01147C = 0xBD4AC3A6")
    elif 0x23 in present or 0xBA in present:
        rep.w("  ★ 结论：只能读内存，不能写。先读 0x01147C 看当前值。")
    else:
        rep.w("  ❌ 结论：没有任何内存读写服务。这条路封死。")
    return present


# --------------------------------------------------------------- C. SA 探测
def step_c(rep, hs, tester_id, levels):
    rep.head("C. SecurityAccess 级别探测（用 L3 密钥试签）")
    try:
        from en2_sa_probe import probe_level, load_l3, CONTROLLER  # noqa
        n, dv, e = load_l3()
        rep.w("  L3 密钥已加载，controller = %s" % CONTROLLER.hex())
    except Exception as ex:
        rep.w("  ❌ 无法加载 L3 密钥或探测模块: %s" % ex)
        rep.w("     需要 %s\\nbtkit\\l3_en2.json" % os.path.dirname(HERE))
        return []

    rep.w()
    results = []
    unlocked = []
    for lv in levels:
        try:
            r = probe_level(hs, lv, tester_id)
        except Exception as ex:
            rep.w("  级别 %-2d  ❌ 异常: %s" % (lv, ex))
            continue
        results.append(r)
        tag = ""
        if r["unlocked"]:
            tag = "  ★★★ 已解锁"
            unlocked.append(lv)
        rep.w("  级别 %-2d  (%02X/%02X)" % (lv, (lv*2-1) & 0xFF, (lv*2) & 0xFF))
        rep.w("     种子   : %s" % (r["seed_resp"] or "-"))
        if r["sign_result"]:
            rep.w("     签名   : %s" % r["sign_result"])
        if r["note"]:
            rep.w("     判断   : %s%s" % (r["note"], tag))
        rep.w()
        time.sleep(0.3)

    rep.data["security_access"] = results
    rep.data["unlocked_levels"] = unlocked
    return unlocked


# --------------------------------------------------------------- D. A0B0
def step_d(rep, hs, hu_ip):
    rep.head("D. SSH 例程（只有 C 解锁了才有意义）")
    checks = {}
    for uds, label in (
        ([0x31, 0x01, 0xA0, 0xB0], "31 01 A0 B0  SSH enable"),
        ([0x31, 0x03, 0xA0, 0xF6], "31 03 A0 F6  read status"),
        ([0x31, 0x01, 0xA0, 0xFD], "31 01 A0 FD  read result"),
    ):
        try:
            r = hs.request(bytes(uds), timeout=10)
            rep.w("  %-32s -> %s" % (label, fmt(r, 60)))
            checks[label] = fmt(r, 60)
        except HsfzError as ex:
            rep.w("  %-32s -> ERR %s" % (label, ex))
            checks[label] = "ERR %s" % ex
        time.sleep(0.4)

    rep.w()
    rep.w("  端口检查：")
    ports = {}
    for p in (22, 3125, 6801):
        ok = tcp_open(hu_ip, p)
        ports[p] = ok
        rep.w("    tcp/%-5d %s" % (p, "✅ 开" if ok else "❌ 不通"))
    rep.data["routines"] = checks
    rep.data["ports_after"] = ports
    return ports


# --------------------------------------------------------------- E. 端口
def step_e(rep, ip):
    rep.head("E. 端口快照")
    ports = {}
    for p in (22, 3125, 3490, 6801, 6811):
        ok = tcp_open(ip, p)
        ports[p] = ok
        rep.w("  tcp/%-5d %s" % (p, "✅ 开" if ok else "❌ 不通"))
    rep.data["ports"] = ports
    return ports


# --------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="EntryEvo 上车一键测试")
    ap.add_argument("--ip", default=DEFAULT_IP)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--tester-id", default="00000000")
    ap.add_argument("--only", default="", help="a / b / c / d / e，逗号分隔；留空 = 全部")
    ap.add_argument("--levels", default="10,11,15", help="要探测的 SA 级别")
    a = ap.parse_args()

    only = [x.strip().lower() for x in a.only.split(",") if x.strip()]
    def want(x):
        return (not only) or (x in only)

    try:
        tester_id = bytes.fromhex(a.tester_id)
    except ValueError:
        raise SystemExit("--tester-id 要写成 8 个十六进制字符，如 00000000")

    levels = [int(x) for x in a.levels.split(",") if x.strip()]

    rep = Report()
    rep.head("EntryEvo 一键测试")
    rep.w("  目标   : %s:%d" % (a.ip, a.port))
    rep.w("  tester : %s" % tester_id.hex())
    rep.w("  时间   : %s" % time.strftime("%Y-%m-%d %H:%M:%S"))

    if not tcp_open(a.ip, a.port, 3):
        rep.w()
        rep.w("  ❌ 连不上 %s:%d" % (a.ip, a.port))
        rep.w()
        rep.w("  依次检查：")
        rep.w("    1. ENET 线两端都插好")
        rep.w("    2. 车机在车上、点火在诊断模式（不踩刹车，快速按启动 3 下）")
        rep.w("    3. 电脑网卡 IP 是不是 169.254.x.x，同网段")
        rep.w("    4. 试另一个地址：169.254.1.0")
        rep.w("    5. 拔插 ENET 后等 30 秒再试")
        stem = "en2_quicktest_%s" % time.strftime("%Y%m%d_%H%M%S")
        rep.save(stem)
        raise SystemExit(2)

    hs = Hsfz(a.ip, a.port, sa=SA, ta=TA, timeout=6).connect()
    try:
        try:
            hs.request([0x10, 0x03], timeout=5)
        except HsfzError:
            pass
        time.sleep(0.2)

        if want("a"):
            step_a(rep, hs)
        if want("b"):
            step_b(rep, hs)
        if want("e"):
            step_e(rep, a.ip)

        unlocked = []
        if want("c"):
            unlocked = step_c(rep, hs, tester_id, levels)

        if want("d"):
            if unlocked:
                step_d(rep, hs, a.ip)
            else:
                rep.head("D. SSH 例程")
                rep.w("  跳过 —— C 阶段没有任何级别用 L3 密钥解锁。")
                rep.w("  31 01 A0 B0 在没有 27 15 的情况下只会返回 NRC 33。")

        # 收尾
        try:
            hs.request([0x10, 0x01], timeout=5)
        except Exception:
            pass
    finally:
        try:
            hs.close()
        except Exception:
            pass

    # 结论
    rep.head("结论（可直接贴到 issue）")
    hot = rep.data.get("hot_sids")
    ran_b = rep.data.get("sids_present") is not None
    unl = rep.data.get("unlocked_levels")
    if hot is None:
        if not ran_b:
            rep.w("  内存读写服务（0x23/0x3D/0xBA/0xBB）：本阶段未运行（--only 跳过了 b）")
        else:
            rep.w("  内存读写服务（0x23/0x3D/0xBA/0xBB）：一个都没有")
        if hot and not ran_b:
            pass
    elif hot:
        for k, v in hot.items():
            rep.w("  ★ %s 存在：%s" % (k, v))
        rep.w("  → 下一步：用 0x3D / 0xBB 写 0x01147C = 0xBD4AC3A6")
    else:
        rep.w("  内存读写服务（0x23/0x3D/0xBA/0xBB）：一个都没有")

    if unl is None:
        rep.w("  SecurityAccess：本阶段未运行（--only 跳过了 c）")
    elif unl:
        rep.w("  ★ SecurityAccess 已解锁级别：%s" % unl)
        rep.w("  → 下一步：31 01 A0 B0 后查 tcp/22")
    else:
        rep.w("  SecurityAccess：没有任何级别用 L3 密钥解锁")

    rep.w()
    if hot == {} and unl == []:
        rep.w("  两项都是否 —— 只能等 Feature Installer 的码了。")

    stem = "en2_quicktest_%s" % time.strftime("%Y%m%d_%H%M%S")
    txt, js = rep.save(stem)
    rep.w()
    rep.w("  报告: %s" % txt)
    rep.w("  数据: %s" % js)


if __name__ == "__main__":
    main()
