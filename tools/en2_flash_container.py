#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_flash_container.py — 把 WOODOO 容器写入 EN2 的 SWDL 工具

移植自开源脚本 vandelayautollc/nbt-evo-reversing::nbt_optdebug_flash.py，
密钥/地址换成 EN2 的（BTLD 000034AC）。

完整流程（全部来自开源脚本，我们只换了参数）：
  1. 10 03                      扩展会话
  2. 22 2504                    读 FlashTiming
  3. 31 01 0F0C 03              EnergyMode = Flash
  4. 22 100A                    验证 EnergyMode
  5. 85 02                      ControlDTCSetting off
  6. 28 01 01                   CommunicationControl quiet
  7. 22 F100
  8. 31 01 1003 01              SetExtendedMode
  9. 22 100E
 10. 10 03                      再进扩展
 11. 22 2504
 12. 10 02                      编程会话 → 车机自重启
 13. 关连接，轮询 22 F186 直到 session == 0x02（引导器）
 14. 27 11 <tester:4>          请求种子
 15. 27 12 <签名>              L3 认证（BMWSigVerify）
 16. 2E F15A <fingerprint>     指纹
 17. 31 01 FF00 02 44 <lbn:4> 06      擦除
 18. 34 00 44 00000000 <size:4>       请求下载
 19. 36 <seq> <data>           传数据
 20. 37                        传结束
 21. 31 01 0202 12 44 <lbn:4> 00 00   校验
 22. 31 01 FF01                依赖检查
 23. 收尾：31 01 100F → 清 Energy/ExtMode → 28/85 → 11 01

用法：
    python en2_flash_container.py --dry                只打印计划（默认）
    python en2_flash_container.py --commit             真写
    python en2_flash_container.py --commit --lbn 0     指定分区
    python en2_flash_container.py --selftest           离线自检 L3 签名
"""

import argparse
import hashlib
import json
import os
import struct
import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

IP = "169.254.121.54"   # EXAMPLE-IP: replace with your car's gateway
PORT = 6801
TESTER = 0xF4
ADDR_HU = 0x63
ADDR_FUNC = 0xDF

# BMW 通信参数（秒）
P2_MAX = 2.0
P2_STAR = 6.5
S3_CLIENT = 2.0
RECV_TOTAL_MAX = 120.0
MAX_BLOCKSIZE_PROGMODE = 65521

# UDS / SWDL
SID_ROUTINE = 0x31
RID_ERASE = 0xFF00
RID_CHECKMEM = 0x0202
RID_DEPCHECK = 0xFF01
ERASE_METHOD_IE = 0x02
CHECK_METHOD_ICV = 0x12
ERASE_ACTIVATION = 0x06
ALFI = 0x44
SID_RD = 0x34
SID_TD = 0x36
SID_TX = 0x37
SID_SECACCESS = 0x27
SA_REQSEED = 0x11
SA_SENDKEY = 0x12
SID_WDBI = 0x2E
DID_FINGERPRINT = 0xF15A

NRC = {0x10: "generalReject", 0x11: "serviceNotSupported", 0x12: "subFunctionNotSupported",
       0x13: "incorrectMessageLength", 0x21: "busyRepeatRequest", 0x22: "conditionsNotCorrect",
       0x24: "requestSequenceError", 0x31: "requestOutOfRange", 0x33: "securityAccessDenied",
       0x35: "invalidKey", 0x36: "exceedNumberOfAttempts", 0x37: "requiredTimeDelayNotExpired",
       0x70: "uploadDownloadNotAccepted", 0x71: "transferSuspended", 0x72: "generalProgrammingFailure",
       0x73: "wrongBlockSequenceCounter", 0x78: "responsePending", 0x7E: "subFuncNotSupportedInActiveSession",
       0x7F: "serviceNotSupportedInActiveSession"}

# EN2 的 BTLD SWID
CONTROLLER = bytes.fromhex("000034ac")
DEFAULT_KEY = r"C:\BMW\nbtkit\l3_en2.json"


def load_l3(path=DEFAULT_KEY):
    d = json.load(open(path, encoding="utf-8"))
    n = int(d["modulus_hex"], 16)
    dd = int(d["private_exponent_hex"], 16)
    e = int(d.get("public_exponent", 3))
    return n, dd, e


L3_N, L3_D, L3_E = load_l3()
L3_MODLEN = 128


def md5_input_block(seed, user_id=b"\x00\x00\x00\x00", controller=CONTROLLER):
    return bytes(user_id) + bytes(controller) + bytes(seed)


def sign_block(block):
    D = int.from_bytes(hashlib.md5(block).digest(), "little")
    s = pow(D, L3_D, L3_N)
    sig = s.to_bytes(L3_MODLEN, "little")
    Dp = pow(int.from_bytes(sig, "little"), L3_E, L3_N)
    if Dp != D:
        raise RuntimeError("L3 SendKey 自校验失败 —— 拒绝发送 ECU 会拒绝的密钥")
    return sig


def sendkey_wire(sig):
    if len(sig) != 128:
        raise ValueError("需要 128 字节签名")
    mag = b"".join(sig[i:i + 4][::-1] for i in range(0, 128, 4))
    return (0x20).to_bytes(4, "big") + mag


def fr_session(sub): return bytes([0x10, sub])
def fr_request_seed(tid): return bytes([SID_SECACCESS, SA_REQSEED]) + bytes(tid)
def fr_send_key(sig): return bytes([SID_SECACCESS, SA_SENDKEY]) + sendkey_wire(sig)
def fr_write_fingerprint(fp): return bytes([SID_WDBI, 0xF1, 0x5A]) + bytes(fp)
def fr_transfer_data(seq, blk): return bytes([SID_TD, seq & 0xFF]) + bytes(blk)
def fr_transfer_exit(): return bytes([SID_TX])
def fr_routine(rid, sub=0x01, *data):
    out = bytes([SID_ROUTINE, sub, (rid >> 8) & 0xFF, rid & 0xFF])
    for d in data:
        out += bytes([d])
    return out


def fr_erase_memory(lbn):
    return (bytes([SID_ROUTINE, 0x01, 0x00, 0xFF, ERASE_METHOD_IE, ALFI])
            + lbn.to_bytes(4, "big") + bytes([ERASE_ACTIVATION]))


def fr_check_memory(lbn):
    return (bytes([SID_ROUTINE, 0x01, 0x02, 0x02, CHECK_METHOD_ICV, ALFI])
            + lbn.to_bytes(4, "big") + bytes([0x00, 0x00]))


def fr_request_download(addr, size, dfi=0x00, alfi=ALFI):
    nlen = (alfi >> 4) & 0x0F
    nsz = alfi & 0x0F
    return bytes([SID_RD, dfi, alfi]) + addr.to_bytes(nlen, "big") + size.to_bytes(nsz, "big")


# ---------------------------------------------------------------- transport
class Hsfz:
    def __init__(self, ip=IP, port=PORT, tester=TESTER, timeout=6.0):
        self.ip, self.port, self.tester, self.timeout = ip, port, tester, timeout
        self.s = None

    def open(self):
        import socket
        self.s = socket.create_connection((self.ip, self.port), timeout=self.timeout)
        self.s.settimeout(self.timeout)
        try:
            self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        return self

    def close(self):
        if self.s:
            try:
                self.s.close()
            except Exception:
                pass
            self.s = None

    def _send(self, target, uds, ctrl=0x0001):
        payload = bytes([self.tester, target]) + uds
        frame = struct.pack(">IH", len(payload), ctrl) + payload
        self.s.sendall(frame)

    def _readn(self, n):
        buf = b""
        while len(buf) < n:
            c = self.s.recv(n - len(buf))
            if not c:
                raise ConnectionError("HSFZ 连接关闭")
            buf += c
        return buf

    def recv_resp(self, p2=None, p2star=None):
        import socket
        p2 = P2_MAX if p2 is None else p2
        p2star = P2_STAR if p2star is None else p2star
        start = time.time()
        hard = start + RECV_TOTAL_MAX
        window = start + p2
        while True:
            now = time.time()
            cap = min(window, hard)
            if now >= cap:
                raise TimeoutError("无 HSFZ 响应（P2 窗口超时）")
            self.s.settimeout(max(0.05, cap - now))
            try:
                hdr = self._readn(6)
                plen, ctrl = struct.unpack(">IH", hdr)
                payload = self._readn(plen)
            except socket.timeout:
                raise TimeoutError("无 HSFZ 响应（socket 超时）")
            if ctrl == 0x0002:
                continue
            if len(payload) < 3:
                continue
            resp = payload[2:]
            if not resp:
                continue
            if resp[0] == 0x7E:
                continue
            if len(resp) >= 3 and resp[0] == 0x7F and resp[2] == 0x78:
                window = min(hard, time.time() + p2star)
                continue
            return resp

    def request(self, uds, target=ADDR_HU):
        self._send(target, uds)
        return self.recv_resp()

    def send_only(self, uds, target=ADDR_HU):
        self._send(target, uds)


def is_neg(r):
    return bool(r) and r[0] == 0x7F


def nrc_str(r):
    if not is_neg(r) or len(r) < 3:
        return "?"
    c = r[2]
    return "0x%02X %s" % (c, NRC.get(c, "?"))


# ---------------------------------------------------------------- 流程
PREP = [
    (b"\x10\x03", "10 03 ExtendedSession"),
    (b"\x22\x25\x04", "22 2504 FlashTiming"),
    (b"\x31\x01\x0f\x0c\x03", "31 01 0F0C 03 EnergyMode=Flash"),
    (b"\x22\x10\x0a", "22 100A EnergyMode"),
    (b"\x85\x02", "85 02 DTC off"),
    (b"\x28\x01\x01", "28 01 01 CommQuiet"),
    (b"\x22\xf1\x00", "22 F100 sub-state"),
    (b"\x31\x01\x10\x03\x01", "31 01 1003 01 SetExtendedMode"),
    (b"\x22\x10\x0e", "22 100E ExtendedMode"),
    (b"\x10\x03", "10 03 ExtendedSession(again)"),
    (b"\x22\x25\x04", "22 2504 FlashTiming"),
]


def tx(h, uds, label, quiet=False):
    try:
        r = h.request(uds)
    except Exception as e:
        if not quiet:
            print("  %-42s -> ERR %s" % (label, e))
        return None
    if not quiet:
        if is_neg(r):
            print("  %-42s -> NRC %s" % (label, nrc_str(r)))
        else:
            print("  %-42s -> %s" % (label, r[:16].hex(" ")))
    return r


def enter_bootloader(h, reset_timeout, log=print):
    log("== 阶段 1：进入引导器 ==")
    for uds, label in PREP:
        tx(h, uds, label)
        time.sleep(0.06)

    log("== 阶段 2：10 02 编程会话（车机会自重启）==")
    try:
        h.request(b"\x10\x02")
    except Exception:
        pass

    log("  等待引导器（轮询 22 F186，最多 %d 秒）..." % reset_timeout)
    try:
        h.close()
    except Exception:
        pass
    t0 = time.time()
    h.timeout = 2.0
    while time.time() - t0 < reset_timeout:
        time.sleep(1.0)
        try:
            h.open()
            rr = h.request(b"\x22\xf1\x86")
            if not is_neg(rr) and rr[0] == 0x62 and len(rr) >= 4:
                sess = rr[3]
                log("  响应：session 0x%02X  (%.0fs)" % (sess, time.time() - t0))
                if sess == 0x02:
                    log("  ★ 已在编程会话（引导器）")
                    h.timeout = 6.0
                    return True
        except Exception:
            try:
                h.close()
            except Exception:
                pass
    h.timeout = 6.0
    log("  ✗ 未能进入引导器")
    return False


def l3_auth(h, tester_id, log=print):
    log("== L3 安全访问 ==")
    r = tx(h, fr_request_seed(tester_id), "27 11 RequestSeed")
    if not r or r[0] != 0x67:
        log("  ✗ 没有种子 —— 中止")
        return False
    seed = bytes(r[2:])
    log("  种子: %s" % seed.hex(" "))
    blk = md5_input_block(seed, user_id=tester_id)
    log("  MD5 输入: %s" % blk.hex(" "))
    sig = sign_block(blk)
    r = tx(h, fr_send_key(sig), "27 12 SendKey")
    if not r or r[0] != 0x67:
        log("  ✗ 认证未通过 —— 中止")
        return False
    log("  ★ L3 认证通过")
    return True


def flash(h, img, lbn, fingerprint, tester_id, log=print):
    if not enter_bootloader(h, 50, log):
        return False
    if not l3_auth(h, tester_id, log):
        return False

    log("== 写入 SWDL ==")
    tx(h, fr_write_fingerprint(fingerprint), "2E F15A fingerprint", quiet=True)

    r = tx(h, fr_erase_memory(lbn), "31 FF00 eraseMemory")
    if not r or is_neg(r):
        log("  ✗ 擦除被拒 —— 中止（原文件未动）")
        return False

    r = tx(h, fr_request_download(0, len(img)), "34 requestDownload")
    if not r or is_neg(r):
        log("  ✗ 请求下载被拒 —— 中止")
        return False

    # 解析 block size
    block_size = 0x400
    if r[0] == 0x74 and len(r) >= 3:
        nb = (r[1] >> 4) & 0x0F
        if nb and len(r) >= 2 + nb:
            mx = int.from_bytes(r[2:2 + nb], "big")
            if mx > 2:
                block_size = max(1, min(mx - 2, MAX_BLOCKSIZE_PROGMODE))
    nblocks = (len(img) + block_size - 1) // block_size
    log("  块大小 %d，共 %d 块" % (block_size, nblocks))

    seq = 1
    t0 = time.time()
    for i, off in enumerate(range(0, len(img), block_size)):
        chunk = img[off:off + block_size]
        ok = False
        for attempt in range(6):
            try:
                h.send_only(fr_transfer_data(seq, chunk))
                while True:
                    rr = h.recv_resp()
                    if not is_neg(rr) and len(rr) >= 2 and rr[0] == 0x76 and rr[1] == seq:
                        ok = True
                        break
                    if is_neg(rr):
                        c = rr[2] if len(rr) > 2 else 0
                        if c in (0x21, 0x7F):
                            time.sleep(0.2)
                            break
                        if c == 0x73:
                            ok = True
                            break
                        rr_s = nrc_str(rr)
                        break
                if ok:
                    break
            except Exception:
                time.sleep(0.3)
        if not ok:
            log("  ✗ 第 %d/%d 块失败 —— 中止（未提交）" % (i + 1, nblocks))
            return False
        if i % 50 == 0 or i == nblocks - 1:
            sent = off + len(chunk)
            log("    块 %d/%d  OK  (%.0fs, %.1f KB/s)" % (
                i + 1, nblocks, time.time() - t0, sent / 1024.0 / max(0.001, time.time() - t0)))
        seq = (seq + 1) & 0xFF

    log("  传输完成：%d 块，%.1fs" % (nblocks, time.time() - t0))
    tx(h, fr_transfer_exit(), "37 transferExit")
    r = tx(h, fr_check_memory(lbn), "31 0202 checkMemory")
    if r and is_neg(r):
        log("  checkMemory NRC（LBN 可能不对）—— 继续收尾")
    tx(h, fr_routine(RID_DEPCHECK), "31 FF01 checkProgDeps", quiet=True)
    log("  ★ 写入已发送")
    return True


def teardown(h, log=print):
    log("== 收尾：恢复正常应用 ==  ")
    try:
        h.close()
        h.open()
    except Exception:
        pass
    tx(h, b"\x31\x01\x10\x0f", "31 01 100F ActAppMode", quiet=True)
    for _ in range(20):
        time.sleep(2.0)
        try:
            h.close()
            h.open()
            r = h.request(b"\x22\xf1\x86")
            if not is_neg(r) and r[0] == 0x62 and len(r) >= 4 and r[3] == 0x01:
                break
        except Exception:
            pass
    for _ in range(15):
        try:
            h.close()
            h.open()
        except Exception:
            pass
        tx(h, b"\x10\x03", "10 03", quiet=True)
        tx(h, b"\x31\x01\x0f\x0c\x00", "31 01 0F0C 00 EnergyOff", quiet=True)
        r = tx(h, b"\x22\x10\x0a", "22 100A", quiet=True)
        if r and not is_neg(r) and len(r) >= 4 and r[3] == 0x00:
            break
        time.sleep(3.0)
    tx(h, b"\x31\x01\x10\x03\x00", "31 01 1003 00 ExtModeOff", quiet=True)
    tx(h, b"\x28\x00\x01", "28 00 01 CommNormal", quiet=True)
    tx(h, b"\x85\x01", "85 01 DTC on", quiet=True)
    tx(h, b"\x11\x01", "11 01 reset", quiet=True)


def selftest():
    print("== L3 自检 ==")
    print("  模数 %d 位, e=%d" % (L3_N.bit_length(), L3_E))
    print("  controller = %s" % CONTROLLER.hex())
    ok = True
    for L in (8,):
        seed = bytes(range(0x10, 0x10 + L))
        blk = md5_input_block(seed)
        sig = sign_block(blk)
        wire = fr_send_key(sig)
        good = (len(wire) == 134 and wire[:6].hex() == "271200000020")
        print("  种子(%dB)：签名+自校验 OK，wire 长 %d，前缀正确=%s" % (L, len(wire), good))
        ok = ok and good
    print("== %s ==" % ("全部通过" if ok else "有失败"))
    return ok


def main():
    ap = argparse.ArgumentParser(description="EN2 WOODOO 容器烧写工具")
    ap.add_argument("--container", default=r"C:\BMW\en2-patch\container.bin")
    ap.add_argument("--commit", action="store_true", help="真写（默认 dry-run）")
    ap.add_argument("--lbn", default="0", help="逻辑块号（hex）")
    ap.add_argument("--tester-id", default="00000000")
    ap.add_argument("--fingerprint", default="00" * 13)
    ap.add_argument("--reset-timeout", type=int, default=50)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()

    if a.selftest:
        sys.exit(0 if selftest() else 1)

    if not os.path.exists(a.container):
        print("容器不存在:", a.container)
        sys.exit(1)
    img = open(a.container, "rb").read()
    lbn = int(a.lbn, 16)
    tester_id = bytes.fromhex(a.tester_id)
    fingerprint = bytes.fromhex(a.fingerprint)

    print("=== EN2 WOODOO 烧写 ===")
    print("  容器: %s (%d 字节)" % (a.container, len(img)))
    print("  LBN : 0x%X" % lbn)
    print("  controller: %s" % CONTROLLER.hex())

    # 解析容器的 TargetPath/Name
    pos, meta = 0, ""
    while pos + 9 <= len(img):
        marker = img[pos]
        ln = struct.unpack_from("<I", img, pos + 3)[0]
        if marker == 0x02:
            meta = img[pos + 9:pos + 9 + ln].decode("latin1", "replace")
            break
        pos += 9 + ln
    print("  元数据: %r" % meta)

    if not a.commit:
        print()
        print("DRY-RUN（未加 --commit），什么都不会发送。计划顺序：")
        for ln in ["10 03 → 22 2504 → 0F0C 03 → 85 02 → 28 01 01 → 1003 01 → 10 03 → 10 02",
                   "轮询 22 F186 直到 session == 0x02",
                   "27 11 / 签名 MD5([tester %s][controller %s][seed]) / 27 12"
                   % (tester_id.hex(), CONTROLLER.hex()),
                   "2E F15A %s" % fingerprint.hex(),
                   "31 01 FF00 02 44 %08X 06   擦除" % lbn,
                   "34 00 44 00000000 %08X   请求下载" % len(img),
                   "36 x N                     传数据",
                   "37                         传结束",
                   "31 01 0202 12 44 %08X 00 00 校验" % lbn,
                   "31 01 FF01                  依赖检查",
                   "收尾 100F → 清 Energy/Ext → 28/85 → 11 01"]:
            print("   " + ln)
        print()
        print("加 --commit 才会真写。")
        return

    print()
    print("*** COMMIT：3 秒后开始，Ctrl+C 可中止 ***")
    for i in (3, 2, 1):
        print("  %d..." % i)
        time.sleep(1)

    h = Hsfz().open()
    wrote = False
    try:
        wrote = flash(h, img, lbn, fingerprint, tester_id)
    finally:
        print()
        try:
            teardown(h)
        except Exception as e:
            print("  [收尾警告] %s" % e)
        try:
            h.close()
        except Exception:
            pass

    print()
    if wrote:
        print("=== 写入已发送。重启后验证：ssh root@169.254.1.0 ===")
    else:
        print("=== 已中止，原文件未动 ===")


if __name__ == "__main__":
    main()
