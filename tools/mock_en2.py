#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mock_en2.py — 模拟 HU_ENTRYNAV2 的 HSFZ 诊断端点

两种模式：
  默认（normal）  ：模拟一台**普通的** EN2 —— 不支持编程会话（10 02 → NRC 22），
                    没有 A0xx 的 SSH 例程（NRC 31）。用来验证 en2tool.py 的判读。
  --flashable     ：模拟一台**愿意进引导器**的 EN2 ——
                    10 02 成功、27 11 给种子、34/36/37 都能走通。
                    用来验证 en2_ssh_flash.py 的完整 SWDL 流程。

用法：
    终端 A:  python mock_en2.py                 # 普通模式
    终端 A:  python mock_en2.py --flashable     # 可刷写模式
    终端 B:  python en2tool.py ssh --ip 127.0.0.1
    终端 B:  python en2_ssh_flash.py --commit --stop-after progmode --ip 127.0.0.1
    终端 B:  python en2_ssh_flash.py --commit --ip 127.0.0.1        # 完整流程（对 mock 安全）
"""

import socket
import struct
import sys
import threading

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HOST = "127.0.0.1"
PORT = 6801
VIN = b"WBA0000000000000".ljust(17, b"\x00")   # placeholder, not a real VIN
FLASHABLE = False
CUR_SESSION = 0x01


def nrc(sid, code):
    return bytes([0x7F, sid, code])


def pos(svc, *rest):
    return bytes([svc + 0x40] + list(rest))


def handle_uds(req):
    global CUR_SESSION
    if not req:
        return None
    sid = req[0]

    # ---- 0x3E TesterPresent
    if sid == 0x3E:
        return bytes([0x7E, req[1] if len(req) > 1 else 0])

    # ---- 0x10 DiagnosticSessionControl
    if sid == 0x10:
        sub = req[1] if len(req) > 1 else 0
        if sub in (0x01, 0x03, 0x41):
            CUR_SESSION = sub
            return bytes([0x50, sub, 0x00, 0x32, 0x01, 0xF4])
        if sub == 0x02:
            if FLASHABLE:
                CUR_SESSION = 0x02
                return bytes([0x50, 0x02, 0x00, 0x32, 0x01, 0xF4])
            return nrc(0x10, 0x22)
        return nrc(0x10, 0x12)

    # ---- 0x11 ECUReset
    if sid == 0x11:
        return bytes([0x51, req[1] if len(req) > 1 else 0x01])

    # ---- 0x85 ControlDTCSetting
    if sid == 0x85:
        return bytes([0xC5, req[1] if len(req) > 1 else 0x02])

    # ---- 0x28 CommunicationControl
    if sid == 0x28:
        return bytes([0x68, req[1] if len(req) > 1 else 0x03])

    # ---- 0x22 ReadDataByIdentifier
    if sid == 0x22 and len(req) >= 3:
        did = (req[1] << 8) | req[2]
        table = {
            0xF190: bytes([0x62, 0xF1, 0x90]) + VIN,
            0xF101: bytes([0x62, 0xF1, 0x01, 0x01, 0x00, 0x00, 0x00]),
            0x100A: bytes([0x62, 0x10, 0x0A, 0x03 if FLASHABLE else 0x00]),
            0x100E: bytes([0x62, 0x10, 0x0E, 0x01 if FLASHABLE else 0x00]),
            0x172A: bytes([0x62, 0x17, 0x2A, 0x00]) + bytes([169, 254, 1, 0]),
            0x2504: bytes([0x62, 0x25, 0x04, 0x00, 0x00, 0x00, 0x00]),
            0xF186: bytes([0x62, 0xF1, 0x86, CUR_SESSION, 0x00, 0x00, 0x00]),
            0x37FE: bytes([0x62, 0x37, 0xFE, 0x00, 0x00, 0x00, 0x00]),
        }
        if did in table:
            return table[did]
        return nrc(0x22, 0x31)

    # ---- 0x19 ReadDTC
    if sid == 0x19:
        return bytes([0x59, req[1] if len(req) > 1 else 0x02, 0x00])

    # ---- 0x27 SecurityAccess
    if sid == 0x27 and len(req) >= 2:
        sub = req[1]
        if FLASHABLE:
            if sub == 0x11:
                # 给 8 字节种子
                return bytes([0x67, 0x11]) + bytes.fromhex("1122334455667788")
            if sub == 0x12:
                return bytes([0x67, 0x12])
        return nrc(0x27, 0x12)

    # ---- 0x2E WriteDataByIdentifier
    if sid == 0x2E and len(req) >= 3:
        did = (req[1] << 8) | req[2]
        return bytes([0x6E, req[1], req[2]])

    # ---- 0x34 RequestDownload
    if sid == 0x34:
        if not FLASHABLE:
            return nrc(0x34, 0x11)
        # 74 <lenFormat: nb=2> <maxBlock:2>
        return bytes([0x74, 0x20, 0x04, 0x00])

    # ---- 0x36 TransferData
    if sid == 0x36:
        if not FLASHABLE:
            return nrc(0x36, 0x11)
        return bytes([0x76, req[1] if len(req) > 1 else 0x01])

    # ---- 0x37 TransferExit
    if sid == 0x37:
        if not FLASHABLE:
            return nrc(0x37, 0x11)
        return bytes([0x77])

    # ---- 0x31 RoutineControl
    if sid == 0x31 and len(req) >= 4:
        rct = req[1]
        rid = (req[2] << 8) | req[3]

        # SWT 只读
        if rid == 0x0F1F:
            rco = req[4] if len(req) > 4 else 0
            if rco == 0x0E:
                return bytes([0x71, 0x01, 0x0F, 0x1F, 0x0E, 0x01, 0x02, 0x03])
            if rco == 0x0F:
                return bytes([0x71, 0x01, 0x0F, 0x1F, 0x0F, 0x00])
            if rco == 0x01:
                return bytes([0x71, 0x01, 0x0F, 0x1F, 0x01, 0x00])
            if rco == 0x0B:
                return bytes([0x71, 0x01, 0x0F, 0x1F, 0x0B, 0x00, 0x00])
            if rco == 0x07:
                return bytes([0x71, 0x01, 0x0F, 0x1F, 0x07, 0x00])
            if rco == 0x09:
                return bytes([0x71, 0x01, 0x0F, 0x1F, 0x09, 0x00])
            return nrc(0x31, 0x31)

        # SSH 例程：普通模式 = 不存在；可刷写模式 = 故意返回 NRC 33（需认证）
        if rid in (0xA0B0, 0xA0FD, 0xA0B1, 0xA0FE):
            if FLASHABLE:
                return nrc(0x31, 0x33)
            return nrc(0x31, 0x31)

        # PROG 层例程
        if rid in (0x0F0C, 0x1003, 0x100F, 0x100E, 0xFF00, 0x0202, 0xFF01,
                   0x1021, 0x1022, 0x1045, 0x0220):
            if FLASHABLE or rid in (0x0F0C, 0x1003, 0x100F):
                return bytes([0x71, rct, req[2], req[3]])
            return nrc(0x31, 0x22)

        return nrc(0x31, 0x13)

    # ---- 0xA6 challenge
    if sid == 0xA6:
        return nrc(0xA6, 0x11)

    # ---- 默认
    return nrc(sid, 0x11)


def serve_client(conn, addr):
    print("[+] 客户端接入: %s" % (addr,))
    try:
        while True:
            hdr = b""
            while len(hdr) < 8:
                c = conn.recv(8 - len(hdr))
                if not c:
                    return
                hdr += c
            ln = struct.unpack(">I", hdr[:4])[0]
            if ln < 2 or ln > 8192:
                print("[!] 帧长度异常: %d" % ln)
                break
            ctrl = hdr[5]
            sa, ta = hdr[6], hdr[7]
            ulen = ln - 2
            uds = b""
            while len(uds) < ulen:
                c = conn.recv(ulen - len(uds))
                if not c:
                    return
                uds += c
            if ctrl != 0x01:
                continue
            if len(uds) > 24:
                print("  <-- SA=0x%02X TA=0x%02X  %s ... (%d 字节)"
                      % (sa, ta, uds[:24].hex(" "), len(uds)))
            else:
                print("  <-- SA=0x%02X TA=0x%02X  %s" % (sa, ta, uds.hex(" ")))
            resp = handle_uds(uds)
            if resp is None:
                continue
            payload = bytes([ta, sa]) + resp
            frame = struct.pack(">I", len(payload)) + b"\x00\x01" + payload
            conn.sendall(frame)
            print("  --> %s" % (resp.hex(" ") if len(resp) <= 24 else resp[:24].hex(" ") + " ..."))
    except Exception as e:
        print("[!] 连接异常:", e)
    finally:
        try:
            conn.close()
        except Exception:
            pass
        print("[-] 客户端断开")


def main():
    global FLASHABLE
    if "--flashable" in sys.argv:
        FLASHABLE = True
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(4)
    print("=" * 62)
    print("模拟 EN2 HSFZ 端点  监听 %s:%d   模式: %s"
          % (HOST, PORT, "flashable（可进引导器）" if FLASHABLE else "normal（普通）"))
    print("=" * 62)
    print("测试：python en2tool.py id --ip 127.0.0.1")
    print("      python en2_ssh_flash.py --commit --stop-after progmode --ip 127.0.0.1")
    print("Ctrl+C 退出")
    print()
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=serve_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        print("\n退出")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
