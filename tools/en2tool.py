#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2tool.py — HU_ENTRYNAV2 (EntryEvo) 诊断/研究工具

基于 BMW HSFZ 协议（TCP 6801），无第三方依赖。

用法:
    python en2tool.py id                      读 VIN / SVK / 识别
    python en2tool.py scan-ta                 扫描诊断目标地址 0x00-0xFF
    python en2tool.py scan-did                扫描 DID
    python en2tool.py sessions                测试所有诊断会话
    python en2tool.py routines                探测所有已知例程
    python en2tool.py swt                     SWT 只读操作
    python en2tool.py sa                      测试 SecurityAccess 各级别
    python en2tool.py all                     全部跑一遍并出报告
    python en2tool.py raw 22F190              发原始 UDS

全局参数:
    --ip 169.254.121.54   车机地址
    --port 6801           HSFZ 端口
    --ta 0x63             目标诊断地址
    --sa 0xF4             测试仪地址
    --out DIR             报告输出目录
    --json                以 JSON 输出（便于粘贴分享）
"""

import argparse
import io
import json
import os
import socket
import struct
import sys
import time
from datetime import datetime

# 控制台编码兜底（Windows GBK 终端打不出 emoji/特殊字符）
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# ---------------------------------------------------------------- HSFZ 协议

NRC_NAMES = {
    0x10: "generalReject",
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x14: "responseTooLong",
    0x21: "busyRepeatRequest",
    0x22: "conditionsNotCorrect",
    0x24: "requestSequenceError",
    0x31: "requestOutOfRange",
    0x33: "securityAccessDenied",
    0x35: "invalidKey",
    0x36: "exceedNumberOfAttempts",
    0x37: "requiredTimeDelayNotExpired",
    0x70: "uploadDownloadNotAccepted",
    0x71: "transferDataSuspended",
    0x72: "generalProgrammingFailure",
    0x73: "wrongBlockSequenceCounter",
    0x78: "responsePending",
    0x7E: "subFunctionNotSupportedInActiveSession",
    0x7F: "serviceNotSupportedInActiveSession",
}


class HsfzError(Exception):
    pass


class Hsfz:
    """BMW HSFZ（ISO-14229 over TCP 6801，无 DoIP 路由激活）"""

    def __init__(self, ip, port=6801, sa=0xF4, ta=0x63, timeout=3.0, verbose=False):
        self.ip = ip
        self.port = port
        self.sa = sa
        self.ta = ta
        self.timeout = timeout
        self.verbose = verbose
        self.sock = None

    def connect(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        try:
            self.sock.connect((self.ip, self.port))
        except Exception as e:
            raise HsfzError("connect %s:%d failed: %s" % (self.ip, self.port, e))
        return self

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *a):
        self.close()

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise HsfzError("connection closed")
            buf += chunk
        return buf

    def request(self, uds, ta=None, sa=None, timeout=None):
        """发送一条 UDS 请求，返回 (payload_bytes) 或抛 HsfzError。"""
        uds = bytes(uds)          # ★ 允许传 list
        ta = self.ta if ta is None else ta
        sa = self.sa if sa is None else sa
        total = 2 + len(uds)
        frame = struct.pack(">I", total) + b"\x00\x01" + bytes([sa, ta]) + uds
        if self.verbose:
            print("  >> " + frame.hex(" "))
        try:
            self.sock.sendall(frame)
        except Exception as e:
            raise HsfzError("send failed: %s" % e)

        deadline = time.time() + (timeout if timeout is not None else self.timeout)
        while time.time() < deadline:
            try:
                self.sock.settimeout(max(0.05, deadline - time.time()))
                hdr = self._recv_exact(8)
            except socket.timeout:
                raise HsfzError("timeout")
            except Exception as e:
                raise HsfzError("recv failed: %s" % e)
            ln = struct.unpack(">I", hdr[:4])[0]
            if ln < 2 or ln > 65536:
                raise HsfzError("bad frame length %d" % ln)
            body = self._recv_exact(ln - 2)
            if hdr[5] != 0x01:      # 0x02 = ack
                continue
            if self.verbose:
                print("  << " + body.hex(" "))
            # NRC 0x78 = pending，继续等
            if len(body) >= 3 and body[0] == 0x7F and body[2] == 0x78:
                continue
            return body
        raise HsfzError("timeout")


def nrc_of(resp):
    if len(resp) >= 3 and resp[0] == 0x7F:
        return resp[2]
    return None


def fmt(resp, maxlen=64):
    if resp is None:
        return "no-response"
    if len(resp) >= 3 and resp[0] == 0x7F:
        code = resp[2]
        return "NRC 0x%02X (%s)" % (code, NRC_NAMES.get(code, "?"))
    h = resp.hex(" ")
    if len(resp) > maxlen:
        h = h[:maxlen * 3] + " ... (%d bytes)" % len(resp)
    return h


# ---------------------------------------------------------------- 探测命令集

# 已知例程（来自 ODX 解析）
ROUTINES = [
    # (RID, 名称, 来源层)
    (0x0202, "RC_REQ_CHECK_MEM",            "HTTP"),
    (0x0208, "RC_PIA_04_CHANGE_PROFILE",    "HU_SERVICES"),
    (0x0F01, "RC_CCS CheckCodingSignature", "COD"),
    (0x0F0C, "SetEnergyMode (flash mode)",  "PROG"),
    (0x0F1F, "SwtRoutine (FSC/证书)",       "SWT"),
    (0x1002, "RC_RLE_IDR 个体数据列表",      "IDR"),
    (0x1003, "RC_SEM SetExtendedMode",      "PROG"),
    (0x1013, "RC_RLE_GWTB",                 "PROG"),
    (0x1021, "RC_REQ_PRE_PRO",              "HTTP"),
    (0x1022, "RC_CHECK_CONNECTION",         "HTTP"),
    (0x1045, "RC_ETH_IP_CONFIGURATION",     "PROG"),
    (0x100D, "RC_ACM ActivateCodingMode",   "GW"),
    (0x100E, "RC_APM ActivateProgrammingMode", "GW"),
    (0x100F, "RC_AAM ActivateApplicationMode", "GW"),
    (0x1010, "RC_SDB SetDefaultBus",        "GW"),
    (0x1011, "RC_GAC GetActualConfig",      "GW"),
    (0x1024, "RC_RAL ResetActivationLine",  "GW"),
    (0x4007, "RC_UPD_MODE",                 "HTTP"),
    (0x4008, "RC_HTTP_UPDATE",              "HTTP"),
    (0x0220, "RC_ERASE_SW_PACKAGE",         "PROG"),
    (0x0221, "RC_UPDATE_SMAC_CONFIGURATION", "PROG"),
    (0xFF00, "RC_EM eraseMemory",           "PROG"),
    (0xFF01, "RC_EPT eraseMemory(0xFF01)",  "PROG"),
    (0x7000, "RC_PROCESSING_APPDATA",       "IDR"),
    (0x020C, "RC_KE KeyExchange",           "AUTH(未继承)"),
    (0x0211, "RC_EA ECUCertificateAuth",    "AUTH(未继承)"),
    # ★ 社区逆向出的 SSH 开关例程（NBT 平台确认，EN2 未验证）
    (0xA0B0, "★ SSH 开关例程 (社区逆向)",    "SECRET"),
]

SWT_RCOS = [
    (0x0E, "SWT_VERSION_LESEN 读版本"),
    (0x03, "SOFTWARE_SIGNATURE_LESEN 读签名ID"),
    (0x04, "SL 读软件签名"),
    (0x0F, "STATUS_LESEN_SWSIG 读签名状态"),
    (0x01, "SWID_FUNKTIONAL_LESEN 读SWID"),
    (0x0D, "SG_DATEN_LESEN 读ECU数据"),
    (0x0B, "FREISCHALTCODE_LESEN 读FSC"),
    (0x06, "ZERTIFIKAT_LESEN 读证书"),
    (0x05, "ZERTIFIKAT_PRUEFEN 检查证书"),
    (0x09, "FREISCHALTCODE_PRUEFEN 检查FSC"),
    (0x0C, "PERIODISCHE_PRUEFUNG 周期检查"),
]

DID_RANGES = [
    (0xF100, 0xF1FF, "标识类 F1xx"),
    (0xF180, 0xF1FF, "宝马标准 F18x"),
    (0x2400, 0x24FF, "PIA 状态 24xx"),
    (0x1700, 0x17FF, "IDR 个体数据 17xx"),
    (0x1000, 0x10FF, "编程参数 10xx"),
    (0x3700, 0x37FF, "编码/生产戳 37xx"),
]

SESSION_IDS = [
    (0x01, "defaultSession"),
    (0x02, "programmingSession"),
    (0x03, "extendedDiagnosticSession"),
    (0x41, "codingSession"),
    (0x40, "codingSession(0x40)"),
    (0x85, "?0x85"),
]


# ---------------------------------------------------------------- 各探测功能

class Tool:
    def __init__(self, args):
        self.a = args
        self.hs = Hsfz(args.ip, args.port, sa=args.sa, ta=args.ta,
                       timeout=args.timeout, verbose=args.verbose)
        self.results = {}
        self.log_lines = []

    def w(self, s=""):
        print(s)
        self.log_lines.append(s)

    # ---- 基础
    def cmd_id(self):
        self.w("=" * 64)
        self.w("设备识别")
        self.w("=" * 64)
        r = self.safe([0x22, 0xF1, 0x90], "22 F190 VIN")
        if r and r[0] == 0x62:
            vin = "".join(chr(b) for b in r[3:] if 32 <= b < 127)
            self.w("   VIN: %s" % vin)
            self.results["vin"] = vin
        self.safe([0x22, 0xF1, 0x01], "22 F101 SVK (软件版本)")
        self.safe([0x22, 0x37, 0xFE], "22 37FE CodingProductionStamp")
        self.safe([0x3E, 0x00], "3E 00 TesterPresent")

    def cmd_sessions(self):
        self.w("=" * 64)
        self.w("诊断会话能力")
        self.w("=" * 64)
        out = []
        for sid, label in SESSION_IDS:
            r = self.safe([0x10, sid], "10 %02X %s" % (sid, label))
            out.append((sid, label, fmt(r)))
        self.results["sessions"] = out
        # 回到默认会话
        self.safe([0x10, 0x01], "10 01 回到默认会话")

    def cmd_routines(self):
        self.w("=" * 64)
        self.w("例程存在性探测（发 SID+功能+RID，无 RCO/参数）")
        self.w("  NRC 13=存在但缺参数  NRC 12/7E=子功能/会话不支持  31=不存在  33=需安全访问")
        self.w("=" * 64)
        out = []
        for rid, name, layer in ROUTINES:
            uds = [0x31, 0x01, (rid >> 8) & 0xFF, rid & 0xFF]
            r = self.safe(uds, "31 01 %04X  %-34s [%s]" % (rid, name, layer))
            out.append({"rid": "0x%04X" % rid, "name": name, "layer": layer, "resp": fmt(r)})
            time.sleep(0.12)
        self.results["routines"] = out

    def cmd_swt(self):
        self.w("=" * 64)
        self.w("SWT 层只读操作  31 01 0F 1F <RCO>")
        self.w("=" * 64)
        out = []
        for rco, label in SWT_RCOS:
            uds = [0x31, 0x01, 0x0F, 0x1F, rco]
            r = self.safe(uds, "31 01 0F1F %02X  %s" % (rco, label), disp=200)
            out.append({"rco": "0x%02X" % rco, "label": label, "resp": fmt(r, 200)})
            time.sleep(0.12)
        self.results["swt"] = out

    def cmd_sa(self):
        self.w("=" * 64)
        self.w("SecurityAccess 级别枚举（发 27 <奇数子功能> 看是否给种子）")
        self.w("=" * 64)
        out = []
        subs = list(range(0x01, 0x30, 2)) + [0x03, 0x0F, 0x11, 0x13]
        for sub in sorted(set(subs)):
            r = self.safe([0x27, sub], "27 %02X requestSeed" % sub)
            out.append({"sub": "0x%02X" % sub, "resp": fmt(r)})
            time.sleep(0.1)
        self.results["security_access"] = out

    def cmd_scan_ta(self):
        """扫描诊断目标地址：主机上可能还有其它端点（M4 子核、引导器等）"""
        self.w("=" * 64)
        self.w("诊断目标地址扫描 TA=0x00..0xFF（用 22 F190 VIN 作探针）")
        self.w("=" * 64)
        alive = []
        for ta in range(0x00, 0x100):
            try:
                r = self.hs.request([0x22, 0xF1, 0x90], ta=ta, timeout=0.45)
            except HsfzError:
                continue
            if not r:
                continue
            # 有应答就记录（不论正负）
            alive.append({"ta": "0x%02X" % ta, "resp": fmt(r, 40)})
            self.w("  TA=0x%02X  ->  %s" % (ta, fmt(r, 40)))
        if not alive:
            self.w("  （没有任何 TA 应答 —— 可能是网关只路由 0x63）")
        self.results["ta_scan"] = alive

    def cmd_scan_did(self):
        self.w("=" * 64)
        self.w("DID 扫描（22 <DID>，只读）")
        self.w("=" * 64)
        allout = []
        for lo, hi, label in DID_RANGES:
            found = []
            for did in range(lo, hi + 1):
                try:
                    r = self.hs.request([0x22, (did >> 8) & 0xFF, did & 0xFF], timeout=0.35)
                except HsfzError:
                    continue
                if r and r[0] == 0x62:
                    found.append({"did": "0x%04X" % did, "resp": fmt(r, 40)})
            self.w("  %-24s 可读 %d 个" % (label, len(found)))
            for f in found:
                self.w("     %s -> %s" % (f["did"], f["resp"]))
            allout.extend(found)
        self.results["did_scan"] = allout

    def cmd_http_test(self):
        """测试 HTTP 更新 / HDD 下载通道 —— EN2 的数据写入机制"""
        self.w("=" * 64)
        self.w("HTTP 更新 / HDD 下载通道测试")
        self.w("=" * 64)
        # 读 HDD 状态（DID 0x2510 / 0x2511）
        self.safe([0x22, 0x25, 0x10], "22 2510 HDDStatus")
        self.safe([0x22, 0x25, 0x11], "22 2511 HDDStatus2")
        self.w()
        self.w("--- 例程存在性 ---")
        self.safe([0x31, 0x01, 0x02, 0x02], "31 01 0202 REQ_CHECK_MEM")
        self.safe([0x31, 0x01, 0x10, 0x21], "31 01 1021 REQ_PRE_PRO")
        self.safe([0x31, 0x01, 0x40, 0x07], "31 01 4007 UPD_MODE")
        self.safe([0x31, 0x01, 0x40, 0x02], "31 01 4002 HDDDownload(无参数)")
        self.safe([0x31, 0x01, 0x40, 0x08], "31 01 4008 HTTP_UPDATE(无参数)")
        # 带 URL 的连接测试
        if self.a.url:
            self.w()
            self.w("--- 让车机访问我们的 URL ---")
            url = self.a.url.encode("ascii")
            uds = bytes([0x31, 0x01, 0x10, 0x22, 0, 0, 0, 10]) + url
            r = self.safe(list(uds), "31 01 1022 CHECK_CONNECTION", timeout=30)
            self.results["http_check_connection"] = fmt(r)
            # HDD 下载（带 SGBMID + URL）—— 只发一次，观察是否连过来
            if self.a.sgbmid:
                sg = bytes.fromhex(self.a.sgbmid.replace(" ", "").replace(":", ""))
                if len(sg) == 8:
                    uds2 = bytes([0x31, 0x01, 0x40, 0x02]) + sg + url
                    r2 = self.safe(list(uds2), "31 01 4002 HDDDownload SGBMID=%s URL=%s"
                                   % (self.a.sgbmid, self.a.url), timeout=40)
                    self.results["hdd_download"] = fmt(r2)
                else:
                    self.w("  SGBMID 必须是 8 字节（16 个 hex 字符）")

    def cmd_write_did(self):
        """测试 HDDD 层的「命令执行」DID 0xFEE9

        ODX 证据（HDDD_UDS.odx-d）：
          WDBI_SET_IPSAFE 的 dataRecord =
            87 65 43 21 + "echo \"\"\" > /tmp/pppd ; ln -sP /tmp/pppd /usr/sbin/pppd" + 00
          即 2E FEE9 <4字节魔数><shell 命令><NUL>

        如果 EN2 实现了这个 DID，就能通过 UDS 执行 shell 命令。
        用「回连」验证最可靠：让车机访问我们起在 --url 上的服务器。
        """
        self.w("=" * 64)
        self.w("HDDD 命令执行 DID 测试  2E FEE9 87654321 <cmd> 00")
        self.w("=" * 64)
        self.safe([0x22, 0xFE, 0xE9], "22 FEE9 先试试读这个 DID")
        if not self.a.cmdtext:
            self.w("  需要 --cmdtext 指定要执行的命令")
            return
        cmd = self.a.cmdtext
        payload = bytes([0x2E, 0xFE, 0xE9]) + bytes([0x87, 0x65, 0x43, 0x21]) \
                  + cmd.encode("utf-8", "replace") + b"\x00"
        r = self.safe(list(payload), "2E FEE9 执行: %s" % cmd, timeout=20)
        self.results["write_did_fee9"] = fmt(r)
    def cmd_ssh_routine(self):
        """测试社区逆向出的 SSH 开关例程 31 01 A0 B0

        来源：SupraMKV「SSH Access Guide - Supra NBTEvo Headunit」帖，
              nanaisu 的逆向记录：
                "the code for closing ssh seems to be 31 01 A0 B0"
                "To open ssh, an 'L5 security key' seems to be needed"

        本命令只发「无参数」的例程，观察 NRC，判断该例程在 EN2 上是否存在：
          NRC 31 = 例程不存在
          NRC 13 = 存在，但需要参数
          NRC 33 = 存在，但需要安全访问（L5）
          71 ... = 存在且执行了（罕见，此时立即停手并报告）

        ★ 安全：不带任何参数，因此不可能触发实际的开关动作。
        """
        self.w("=" * 64)
        self.w("SSH 开关例程探测  31 01 A0 B0（社区逆向）")
        self.w("=" * 64)
        self.safe([0x22, 0xA0, 0xB0], "22 A0B0 先试读（多数 ECU 不支持）")
        base = [0x31, 0x01, 0xA0, 0xB0]
        r = self.safe(base, "31 01 A0B0  startRoutine（NBT EVO 社区值）", timeout=8)
        self.results["ssh_routine_a0b0"] = fmt(r)
        # ★ 关键规律（来自 MGU 开源实现 idrive7-8-ssh-root）：
        #    31 01 A0 xx = startRoutine（激活）
        #    31 02 A0 xx = stopRoutine （关闭）
        #    NBT EVO 用 A0B0，MGU 用 A0FD，RID 在 A0xx 家族里
        self.w()
        self.w("--- A0xx 家族全扫（start/stop/results）---")
        for rid_lo, rid_hi, name in ((0xA0, 0xB0, "A0B0 (NBT EVO)"),
                                     (0xA0, 0xFD, "A0FD (MGU)"),
                                     (0xA0, 0xB1, "A0B1"),
                                     (0xA0, 0xFE, "A0FE")):
            for rct, lab in ((0x01, "start"), (0x02, "stop"), (0x03, "results")):
                uds = [0x31, rct, rid_lo, rid_hi]
                r2 = self.safe(uds, "31 %02X %s %s" % (rct, name, lab), timeout=6)
                if r2 is not None and nrc_of(r2) is None:
                    self.w("      ★★ 有响应，值得注意！")
                time.sleep(0.25)
        # A6 71：MGU 的证书挑战（EN2 未必有，但很便宜）
        self.w()
        self.w("--- A6 71 挑战读取（MGU 用，EN2 未必有）---")
        self.safe([0xA6, 0x71], "A6 71 readChallenge", timeout=6)
        # 带参数的变体（老假设：参数控制开关）
        self.w()
        self.w("--- 带参数的变体（备用假设）---")
        for p, lab in ((0x00, "00"), (0x01, "01")):
            self.safe(base + [p], "31 01 A0B0 %s" % lab, timeout=6)
            time.sleep(0.3)
        # 顺带看一下 SSH 相关的其它可能 DID（只读）
        for did in (0xA0B0, 0xF1A0, 0x2501, 0x2502, 0x2503):
            self.safe([0x22, (did >> 8) & 0xFF, did & 0xFF],
                      "22 %04X" % did)
        self.w()
        self.w("判读：NRC 31=不存在 / NRC 13=需参数 / NRC 33=需 L5 / 71=存在")


    def safe(self, uds, label, disp=64, timeout=None):
        try:
            r = self.hs.request(uds, timeout=timeout)
            self.w("  %-56s -> %s" % (label, fmt(r, disp)))
            return r
        except HsfzError as e:
            self.w("  %-56s -> [%s]" % (label, e))
            return None

    def report(self):
        d = self.a.out or "."
        os.makedirs(d, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        if self.a.json:
            p = os.path.join(d, "en2_report_%s.json" % ts)
            with open(p, "w", encoding="utf-8") as f:
                json.dump(self.results, f, ensure_ascii=False, indent=2)
        else:
            p = os.path.join(d, "en2_report_%s.txt" % ts)
            with open(p, "w", encoding="utf-8") as f:
                f.write("\n".join(self.log_lines))
        print()
        print("报告已保存: %s" % p)
        # 同时保存一份 JSON 便于分享
        pj = os.path.join(d, "en2_report_%s.json" % ts)
        if not self.a.json:
            with open(pj, "w", encoding="utf-8") as f:
                json.dump(self.results, f, ensure_ascii=False, indent=2)
            print("JSON 版本: %s" % pj)


# ---------------------------------------------------------------- 入口

def main():
    ap = argparse.ArgumentParser(
        description="HU_ENTRYNAV2 (EntryEvo) 诊断/研究工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__)
    ap.add_argument("cmd", nargs="?", default="id",
                    help="id|sessions|routines|swt|sa|scan-ta|scan-did|http|ssh|cmd|all|raw")
    ap.add_argument("raw", nargs="?", help="raw 命令的 UDS 十六进制串，如 22F190")
    ap.add_argument("--ip", default="169.254.121.54")  # EXAMPLE-IP: your car's gateway
    ap.add_argument("--port", type=int, default=6801)
    ap.add_argument("--ta", type=lambda x: int(x, 0), default=0x63)
    ap.add_argument("--sa", type=lambda x: int(x, 0), default=0xF4)
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--out", default=None)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--url", default=None, help="HTTP 连接测试 / HDD 下载用的 URL")
    ap.add_argument("--cmdtext", default=None, help="cmd 子命令要执行的 shell 命令")
    ap.add_argument("--sgbmid", default=None,
                    help="8 字节 SGBMID（hex），如 0800003bb802b001 = SWFL 00003BB8")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    t = Tool(a)
    try:
        t.hs.connect()
    except HsfzError as e:
        print("[X] 连不上车机: %s" % e)
        print()
        print("检查清单：")
        print("  1. ENET 线插好，点火开关 ON")
        print("  2. 网卡拿到 169.254.x.x 地址（ipconfig）")
        print("  3. ping %s 通" % a.ip)
        print("  4. 关掉 Windows 防火墙试一次")
        return 2

    print("已连接 %s:%d  SA=0x%02X TA=0x%02X" % (a.ip, a.port, a.sa, a.ta))
    print()

    cmd = a.cmd.lower()
    try:
        if cmd == "raw":
            if not a.raw:
                print("需要十六进制串，例如: python en2tool.py raw 22F190")
                return 1
            uds = bytes.fromhex(a.raw.replace(" ", "").replace(",", ""))
            r = t.hs.request(list(uds))
            print(">> " + uds.hex(" "))
            print("<< " + (r.hex(" ") if r else "no-response"))
        elif cmd == "id":
            t.cmd_id()
        elif cmd == "sessions":
            t.cmd_sessions()
        elif cmd == "routines":
            t.cmd_routines()
        elif cmd == "swt":
            t.cmd_swt()
        elif cmd == "sa":
            t.cmd_sa()
        elif cmd == "scan-ta":
            t.cmd_scan_ta()
        elif cmd == "scan-did":
            t.cmd_scan_did()
        elif cmd == "ssh":
            t.cmd_ssh_routine()
        elif cmd == "cmd":
            t.cmd_write_did()
        elif cmd == "http":
            t.cmd_http_test()
        elif cmd == "all":
            t.cmd_id()
            t.w()
            t.cmd_sessions()
            t.w()
            t.cmd_routines()
            t.w()
            t.cmd_swt()
            t.w()
            t.cmd_ssh_routine()
            t.w()
            t.cmd_sa()
            t.w()
            t.cmd_http_test()
        else:
            print("未知命令: %s" % a.cmd)
            return 1
    finally:
        t.hs.close()

    if cmd != "raw":
        t.report()
    return 0


if __name__ == "__main__":
    sys.exit(main())




