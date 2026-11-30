#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_sids.py — 扫描 EN2 支持的全部 UDS 服务（SID）

方法：对每个 SID 发一个最小请求，看返回：
    NRC 0x11 (服务不支持)      -> 该 SID 不存在
    NRC 0x12/0x13/0x31/0x22/0x33/... -> 服务存在！只是参数/条件不对
    正响应 (SID+0x40)          -> 服务可用

重点关注的"高危"服务：
    0x23 ReadMemoryByAddress
    0x3D WriteMemoryByAddress
    0x2F InputOutputControlByIdentifier
    0x2A ReadDataByPeriodicIdentifier
    0x2C DynamicallyDefineDataIdentifier
    0x34-0x37 Upload/Download
    0x38 RequestFileTransfer
    0x31 RoutineControl（已知丰富）

用法：
    python en2_sids.py                 # 扫全部 SID
    python en2_sids.py --focus         # 只扫高危服务
"""

import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

sys.path.insert(0, r"C:\Users\HCX\Desktop\BMWEVO")
from en2tool import Hsfz, HsfzError, fmt

IP = "169.254.121.54"   # EXAMPLE-IP: replace with your car's gateway
TA = 0x63

NRC = {
    0x10: "generalReject", 0x11: "svcNotSupported", 0x12: "subFuncNotSupported",
    0x13: "incorrectLength", 0x21: "busy", 0x22: "conditionsNotCorrect",
    0x24: "seqError", 0x25: "noResponseFromSubnet", 0x31: "outOfRange",
    0x33: "securityDenied", 0x35: "invalidKey", 0x36: "exceedAttempts",
    0x37: "delayNotExpired", 0x70: "uploadDownloadNotAccepted",
    0x71: "transferSuspended", 0x72: "progFailure", 0x73: "wrongBlockSeq",
    0x78: "responsePending", 0x7E: "notInSession", 0x7F: "svcNotInSession",
}

SID_NAMES = {
    0x10: "DiagnosticSessionControl", 0x11: "ECUReset", 0x14: "ClearDTC",
    0x19: "ReadDTCInformation", 0x22: "ReadDataByIdentifier",
    0x23: "ReadMemoryByAddress  ★", 0x24: "ReadScalingDataByIdentifier",
    0x27: "SecurityAccess", 0x28: "CommunicationControl",
    0x2A: "ReadDataByPeriodicIdentifier  ★", 0x2C: "DynamicallyDefineDataIdentifier",
    0x2E: "WriteDataByIdentifier", 0x2F: "InputOutputControlByIdentifier  ★",
    0x31: "RoutineControl", 0x34: "RequestDownload", 0x35: "RequestUpload",
    0x36: "TransferData", 0x37: "RequestTransferExit", 0x38: "RequestFileTransfer  ★",
    0x3D: "WriteMemoryByAddress  ★", 0x3E: "TesterPresent",
    0x83: "AccessTimingParameter", 0x84: "SecuredDataTransmission",
    0x85: "ControlDTCSetting", 0x86: "ResponseOnEvent", 0x87: "LinkControl",
    0xBA: "BA_ReadMemory  ★★", 0xBB: "BA_WriteMemory  ★★",
    0xB1: "BMW_B1  ★", 0xB2: "BMW_B2  ★", 0xB3: "BMW_B3  ★", 0xB4: "BMW_B4  ★",
}


def conn(t=4):
    return Hsfz(IP, 6801, sa=0xF4, ta=TA, timeout=t).connect()


def tx(h, uds, tmo=2.5):
    try:
        return h.request(bytes(uds), timeout=tmo)
    except Exception:
        return None


def classify(r, sid):
    if r is None:
        return "timeout", None
    if len(r) >= 3 and r[0] == 0x7F:
        code = r[2]
        return "NRC%02X" % code, code
    return "POS", None


def scan(h, sids, label):
    print("=" * 78)
    print(label)
    print("=" * 78)
    hits = []
    for sid in sids:
        # 最小载荷：SID + 1..3 个 0，让服务自己说长度不对
        best = None
        for payload in ([sid], [sid, 0x00], [sid, 0x00, 0x00], [sid, 0x00, 0x00, 0x00]):
            r = tx(h, payload, 2.0)
            tag, code = classify(r, sid)
            if tag == "POS":
                best = ("POS", r)
                break
            if code is not None and code not in (0x11,):
                if best is None:
                    best = (tag, r)
                # 继续试更长载荷，看能不能变 POS
            if code == 0x11:
                best = ("NRC11", r)
                break
            time.sleep(0.03)
        if best is None:
            print("  %02X %-38s -> [全超时]" % (sid, SID_NAMES.get(sid, "")))
            continue
        tag, r = best
        if tag == "POS":
            print("  %02X %-38s -> %s  ★★★ 可用" % (sid, SID_NAMES.get(sid, ""), fmt(r, 40)))
            hits.append((sid, "POS", r))
        elif tag == "NRC11":
            pass   # 不支持，不打印
        else:
            code = r[2]
            print("  %02X %-38s -> NRC 0x%02X %s  ★ 存在"
                  % (sid, SID_NAMES.get(sid, ""), code, NRC.get(code, "?")))
            hits.append((sid, tag, r))
        time.sleep(0.03)
    print()
    print("  命中 %d 个" % len(hits))
    return hits


def main():
    focus = "--focus" in sys.argv
    all_sids = list(range(0x00, 0x100))
    if focus:
        all_sids = [0x10, 0x11, 0x14, 0x19, 0x22, 0x23, 0x24, 0x27, 0x28, 0x2A,
                    0x2C, 0x2E, 0x2F, 0x31, 0x34, 0x35, 0x36, 0x37, 0x38, 0x3D,
                    0x3E, 0x83, 0x84, 0x85, 0x86, 0x87, 0xB1, 0xB2, 0xB3, 0xB4,
                    0xBA, 0xBB]
    h = conn(4)
    try:
        tx(h, [0x10, 0x03], 5)
        time.sleep(0.2)
        print("当前会话 0x03（扩展）\n")
        hits = scan(h, all_sids, "扩展会话 0x03 下的 UDS 服务扫描")
        # 再在默认会话扫一遍对比
        tx(h, [0x10, 0x01], 5)
        time.sleep(0.2)
        print()
        hits2 = scan(h, all_sids, "默认会话 0x01 下的 UDS 服务扫描")
        print()
        print("=" * 78)
        print("总结：扩展会话命中 %d，默认会话命中 %d" % (len(hits), len(hits2)))
        print("=" * 78)
    finally:
        try:
            tx(h, [0x10, 0x01], 4)
        except Exception:
            pass
        try:
            h.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()
