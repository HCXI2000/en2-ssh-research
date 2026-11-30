#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hsfz_pcap_decode.py — 从 pcap 抓包里解出 HSFZ/UDS 会话

用途
----
拿到 Feature Installer 的码、把车机解锁的那一刻，**用 Wireshark 抓一份包**，
再用这个工具解出 UDS 命令，就能看到：

  * `27 15` 的**种子**（8 字节）
  * FI 发回的 **`27 16` 密钥**（134 字节）
  * `31 01 A0 B0` 是否真的发了、参数是什么
  * FI 的完整操作序列

如果种子是**固定的**，我们就能重放 —— 以后不用再要码。
如果种子是随机的，至少能确认算法和密钥长度。

抓包方法
--------
  1. 装 Npcap（wireshark 安装时勾选）
  2. Wireshark 选 ENET 网卡，过滤器：`tcp port 6801`
  3. 开始抓 → 跑 Feature Installer → 停止
  4. 文件 → 另存为 → **pcap**（不是 pcapng）
  5. python hsfz_pcap_decode.py capture.pcap

只依赖标准库，不需要 scapy。
"""

import argparse
import os
import struct
import sys
from collections import defaultdict

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


# ------------------------------------------------------------------ pcap
def read_pcap(path):
    """读经典 pcap，返回 [(序号, ts, src, dst, sport, dport, payload)]"""
    with open(path, "rb") as f:
        data = f.read()

    if len(data) < 24:
        raise SystemExit("文件太短，不是 pcap")

    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == 0xA1B2C3D4:
        endian, nano = "<", False
    elif magic == 0xA1B23C4D:
        endian, nano = "<", True
    elif magic == 0xD4C3B2A1:
        endian, nano = ">", False
    else:
        raise SystemExit("不是经典 pcap（magic 0x%08X）。"
                         "如果是 pcapng，请在 Wireshark 里另存为 pcap。" % magic)

    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    if linktype != 1:
        raise SystemExit("只支持以太网（linktype 1），当前是 %d" % linktype)

    out = []
    off = 24
    n = 0
    while off + 16 <= len(data):
        ts_sec, ts_usec, incl, orig = struct.unpack_from(endian + "IIII", data, off)
        off += 16
        if off + incl > len(data):
            break
        pkt = data[off:off + incl]
        off += incl
        n += 1

        parsed = parse_eth_ip_tcp(pkt)
        if parsed:
            src, dst, sport, dport, payload = parsed
            if payload:
                out.append((n, ts_sec + ts_usec / 1e6, src, dst, sport, dport, payload))
    return out


def parse_eth_ip_tcp(pkt):
    if len(pkt) < 14:
        return None
    eth_type = struct.unpack_from(">H", pkt, 12)[0]
    pos = 14
    # VLAN 标签
    while eth_type in (0x8100, 0x88A8) and pos + 4 <= len(pkt):
        eth_type = struct.unpack_from(">H", pkt, pos + 2)[0]
        pos += 4
    if eth_type != 0x0800:
        return None
    if pos + 20 > len(pkt):
        return None
    ihl = (pkt[pos] & 0x0F) * 4
    proto = pkt[pos + 9]
    if proto != 6:
        return None
    src = ".".join(str(b) for b in pkt[pos + 12:pos + 16])
    dst = ".".join(str(b) for b in pkt[pos + 16:pos + 20])
    tpos = pos + ihl
    if tpos + 20 > len(pkt):
        return None
    sport, dport = struct.unpack_from(">HH", pkt, tpos)
    doff = (pkt[tpos + 12] >> 4) * 4
    dpos = tpos + doff
    if dpos > len(pkt):
        return None
    return src, dst, sport, dport, pkt[dpos:]


# ------------------------------------------------------------------ HSFZ
def hsfz_frames(payload):
    """从 TCP 载荷里切出 HSFZ 帧"""
    out = []
    pos = 0
    while pos + 6 <= len(payload):
        length, ctrl = struct.unpack_from(">IH", payload, pos)
        if length < 2 or length > 0x20000:
            break
        total = 4 + length  # len(4) + payload
        if pos + total > len(payload):
            break
        body = payload[pos + 6:pos + total]
        out.append((ctrl, body))
        pos += total
    return out


NRC = {
    0x10: "generalReject", 0x11: "serviceNotSupported", 0x12: "subFunctionNotSupported",
    0x13: "incorrectLength", 0x21: "busy", 0x22: "conditionsNotCorrect",
    0x24: "seqError", 0x31: "outOfRange", 0x33: "securityDenied",
    0x35: "invalidKey", 0x36: "exceedAttempts", 0x37: "delayNotExpired",
    0x70: "uploadDownloadNotAccepted", 0x72: "progFailure",
    0x73: "wrongBlockSeq", 0x78: "responsePending", 0x7E: "notInSession",
    0x7F: "svcNotInSession",
}

SID = {
    0x10: "DiagnosticSessionControl", 0x11: "ECUReset", 0x14: "ClearDTC",
    0x19: "ReadDTCInformation", 0x22: "ReadDataByIdentifier",
    0x23: "ReadMemoryByAddress", 0x27: "SecurityAccess", 0x28: "CommunicationControl",
    0x2E: "WriteDataByIdentifier", 0x31: "RoutineControl", 0x34: "RequestDownload",
    0x36: "TransferData", 0x37: "RequestTransferExit", 0x3E: "TesterPresent",
    0x3D: "WriteMemoryByAddress", 0x85: "ControlDTCSetting",
}

SA_SUB = {
    0x11: "L3 seed req", 0x12: "L3 send key",
    0x13: "L10 seed req", 0x14: "L10 send key",
    0x15: "L11 seed req", 0x16: "L11 send key",
    0x1D: "L15 seed req", 0x1E: "L15 send key",
}

RID = {
    0x0F0C: "EnergyMode", 0x0F1F: "SWT/FSC", 0x1003: "SetExtendedMode",
    0x100E: "ProgMode", 0x100F: "ActAppMode", 0x1002: "IDR",
    0x0202: "CheckMemory", 0xFF00: "EraseMemory", 0xFF01: "CheckProgDeps",
    0xA0B0: "★ SSH ENABLE", 0xA0FC: "★ debug OFF", 0xA0FD: "read result",
    0xA0F6: "read status", 0xA000: "trace", 0xA00A: "status",
}


def describe(uds):
    """给一条 UDS 命令加注释"""
    if not uds:
        return ""
    sid = uds[0]
    note = SID.get(sid, "")
    if sid == 0x27 and len(uds) >= 2:
        note = SA_SUB.get(uds[1], "SecurityAccess sub 0x%02X" % uds[1])
    elif sid == 0x31 and len(uds) >= 4:
        rid = (uds[2] << 8) | uds[3]
        note = "RoutineControl %s" % RID.get(rid, "0x%04X" % rid)
    elif sid == 0x10 and len(uds) >= 2:
        note = "session 0x%02X" % uds[1]
    return note


def is_request(uds):
    """粗判：SID 在 0x00-0x3F 或 0x80-0xFF 是请求，SID+0x40 是响应"""
    if not uds:
        return False
    return uds[0] not in (0x7F,) and (uds[0] + 0x40) not in SID


def main():
    ap = argparse.ArgumentParser(description="从 pcap 解出 HSFZ/UDS")
    ap.add_argument("pcap")
    ap.add_argument("--port", type=int, default=6801)
    ap.add_argument("--full", action="store_true", help="打印完整载荷")
    ap.add_argument("--out", default="")
    a = ap.parse_args()

    if not os.path.exists(a.pcap):
        raise SystemExit("找不到: %s" % a.pcap)

    pkts = read_pcap(a.pcap)
    print("pcap 包数: %d" % len(pkts))

    # 找出诊断流
    flows = defaultdict(list)
    for n, ts, src, dst, sport, dport, payload in pkts:
        if dport == a.port or sport == a.port:
            key = (src, sport, dst, dport)
            flows[key].append((n, ts, payload))

    if not flows:
        print("=" * 70)
        print("⚠️ 没有找到端口 %d 的流量。" % a.port)
        print("   检查：")
        print("   1. Wireshark 过滤器是不是 `tcp port %d`" % a.port)
        print("   2. 抓的是不是 ENET 网卡（不是 Wi-Fi）")
        print("   3. 车机真实 IP 可能不是 169.254.1.0，看看抓到什么")
        print("=" * 70)
        # 打印看到的所有 TCP 端口，帮用户定位
        ports = defaultdict(int)
        for n, ts, src, dst, sport, dport, payload in pkts:
            ports[dport] += 1
            ports[sport] += 1
        print("  抓包里出现过的端口（前 20）：")
        for p, c in sorted(ports.items(), key=lambda x: -x[1])[:20]:
            print("    %5d  %d 个包" % (p, c))
        return

    print("诊断流: %d 条" % len(flows))
    lines = []

    def emit(s=""):
        print(s)
        lines.append(s)

    for key, plist in flows.items():
        src, sport, dst, dport = key
        emit()
        emit("=" * 74)
        emit("流 %s:%d → %s:%d   (%d 个 TCP 段)" % (src, sport, dst, dport, len(plist)))
        emit("=" * 74)

        # 重组成帧
        buf = b""
        for n, ts, payload in plist:
            buf += payload
            frames = hsfz_frames(buf)
            # 只保留完整解析掉的
            consumed = 0
            for ctrl, body in frames:
                consumed += 4 + (2 + len(body))
            buf = buf[consumed:] if consumed else buf

            for ctrl, body in frames:
                if ctrl == 0x0002:
                    continue
                if len(body) < 3:
                    continue
                sa, ta = body[0], body[1]
                uds = body[2:]
                if not uds or uds[0] == 0x7E:
                    continue
                tag = "REQ" if is_request(uds) else "RSP"
                if uds[0] == 0x7F:
                    nrc = uds[2] if len(uds) > 2 else 0
                    desc = "%s 0x%02X → NRC 0x%02X %s" % (
                        SID.get(uds[1], "SID 0x%02X" % uds[1]), uds[1],
                        nrc, NRC.get(nrc, "?"))
                else:
                    desc = "%s %s" % (describe(uds), "")
                if a.full:
                    hexs = uds.hex(" ")
                else:
                    hexs = uds.hex(" ")
                    if len(hexs) > 60:
                        hexs = hexs[:57] + "…"
                emit("  #%-4d %s  SA=%02X TA=%02X  %s" % (n, tag, sa, ta, hexs))
                if desc.strip():
                    emit("        ↳ %s" % desc.strip())

    # 重点标记
    emit()
    emit("=" * 74)
    emit("★ 关键帧")
    emit("=" * 74)
    found_seed = False
    for ln in lines:
        if "L11 seed" in ln or "L10 seed" in ln or "L15 seed" in ln:
            emit("  种子请求: %s" % ln.strip())
            found_seed = True
        if "L11 send key" in ln or "L10 send key" in ln:
            emit("  密钥发送: %s" % ln.strip())
        if "SSH ENABLE" in ln:
            emit("  ★★ %s" % ln.strip())
    if not found_seed:
        emit("  没有看到 27 1x 的种子请求 —— 可能 FI 没跑，或者抓包漏了")

    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        print()
        print("已写入: %s" % a.out)


if __name__ == "__main__":
    main()
