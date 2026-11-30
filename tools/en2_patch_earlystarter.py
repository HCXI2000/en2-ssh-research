#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_patch_earlystarter.py — 给 earlystarter 打「永久调试模式」补丁，并生成 WOODOO 容器

原理（全部来自固件逆向 + 开源脚本 nbt_optdebug_flash.py）：

  1) earlystarter 的 Get_DebugModeFlag() @0x0C478（文件偏移 0x4478，16 字节）：
         movw r3, #0x127c
         movt r3, #1
         ldr  r0, [r3, #0x200]      ; r0 = *(u32*)0x01147C
         bx   lr

  2) 全局 0x01147C 由 coding_init() 从 PCL 的 "m4/DebugModeFlag" 读入（4 字节大端）。

  3) 三处检查都拿它和魔数 0xBD4AC3A6 比较：
         0xA918  cmp r0, #0xBD4AC3A6 -> beq 0xADE0
         0xAA9C  cmp r0, #0xBD4AC3A6 -> 设置 sl
         0xAE70  cmp sl, #0xBD4AC3A6 -> beq 0xB20C

  4) 把 Get_DebugModeFlag 改成无条件返回 0xBD4AC3A6 即可。

WOODOO 容器格式（从开源脚本内联的 OPT_DEBUG 容器解码）：
    块0:  01 01 00 | len=1 LE:4 | 01 00 | 01
    块1:  02 02 00 | len LE:4   | 01 00 | "TargetPath=...;Name=...;Tag=FIL;CPU=Omap;"
    块2:  04 02 00 | len LE:4   | 01 00 | <文件内容>

用法：
    python en2_patch_earlystarter.py patch                生成补丁后的 earlystarter
    python en2_patch_earlystarter.py container --path /usr/bin/ --name earlystarter
    python en2_patch_earlystarter.py verify               验证补丁与容器
"""

import argparse
import os
import struct
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ROOT = r"C:\BMW\en2_rootfs"
SRC = os.path.join(ROOT, "usr", "bin", "earlystarter")
OUT_DIR = r"C:\BMW\en2-patch"

FUNC_VA = 0x0C478
FUNC_OFF = 0x4478          # 文件偏移（.text 起始 0x1E58 / vaddr 0x9E58 -> 差 0x8000）
FUNC_LEN = 16
MAGIC = 0xBD4AC3A6

# ------------------------------------------------------------------ ARM 编码
def arm_movw(rd, imm16):
    """MOVW Rd, #imm16"""
    imm4 = (imm16 >> 12) & 0xF
    imm12 = imm16 & 0xFFF
    return 0xE3000000 | (imm4 << 16) | ((rd & 0xF) << 12) | imm12

def arm_movt(rd, imm16):
    """MOVT Rd, #imm16"""
    imm4 = (imm16 >> 12) & 0xF
    imm12 = imm16 & 0xFFF
    return 0xE3400000 | (imm4 << 16) | ((rd & 0xF) << 12) | imm12

BX_LR = 0xE12FFF1E

def build_patch():
    lo = MAGIC & 0xFFFF
    hi = (MAGIC >> 16) & 0xFFFF
    return struct.pack("<III",
                       arm_movw(0, lo),
                       arm_movt(0, hi),
                       BX_LR)

# ------------------------------------------------------------------ 补丁
def do_patch(src=SRC, out=None):
    d = bytearray(open(src, "rb").read())
    orig = bytes(d[FUNC_OFF:FUNC_OFF + FUNC_LEN])
    print("原始 Get_DebugModeFlag @文件偏移 0x%X:" % FUNC_OFF)
    print("   ", orig.hex(" "))

    patch = build_patch()
    print()
    print("补丁（无条件返回 0x%08X）:" % MAGIC)
    print("   ", patch.hex(" "))

    # 校验原始内容
    expect = bytes.fromhex("7c3201e3" "013040e3" "000293e5" "1eff2fe1")
    if orig != expect:
        print()
        print("  [!] 原始字节与预期不符！")
        print("      预期:", expect.hex(" "))
        print("      实际:", orig.hex(" "))
        print("      仍然继续，但请确认。")

    d[FUNC_OFF:FUNC_OFF + 12] = patch
    # 第 4 个字保留原始 bx lr（永远不会执行到，但保持结构完整）
    out = out or os.path.join(OUT_DIR, "earlystarter.patched")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    open(out, "wb").write(d)
    print()
    print("已写出:", out)
    print("  文件大小:", len(d), "字节")
    return out

# ------------------------------------------------------------------ 验证
def do_verify(path=None):
    path = path or os.path.join(OUT_DIR, "earlystarter.patched")
    if not os.path.exists(path):
        print("缺:", path)
        return False
    d = open(path, "rb").read()
    seg = d[FUNC_OFF:FUNC_OFF + FUNC_LEN]
    print("验证 %s" % path)
    print("  补丁区字节:", seg.hex(" "))
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        print("  反汇编:")
        for ins in md.disasm(seg, FUNC_VA):
            print("    0x%06X  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))
    except ImportError:
        print("  (没装 capstone，跳过反汇编)")

    # 检查其余部分未变
    orig = open(SRC, "rb").read()
    same = sum(1 for a, b in zip(orig, d) if a == b)
    print()
    print("  与原始文件相同字节数: %d / %d (%.4f%%)" % (same, len(orig), 100.0 * same / len(orig)))
    diff = [i for i in range(min(len(orig), len(d))) if orig[i] != d[i]]
    print("  差异字节位置: %s" % [hex(x) for x in diff])
    return True

# ------------------------------------------------------------------ WOODOO 容器
def build_container(target_path, name, payload, out=None, tag="FIL", cpu="Omap"):
    """按 NBT 容器的块结构生成 WOODOO 文件拷贝容器"""
    meta = "TargetPath=%s;Name=%s;Tag=%s;CPU=%s;" % (target_path, name, tag, cpu)
    mb = meta.encode("latin1")

    blocks = b""
    # 块0: marker=01, b1=01, b2=00, len=1, b7=01, b8=00, payload=01
    blocks += bytes([0x01, 0x01, 0x00]) + struct.pack("<I", 1) + bytes([0x01, 0x00]) + b"\x01"
    # 块1: metadata
    blocks += bytes([0x02, 0x02, 0x00]) + struct.pack("<I", len(mb)) + bytes([0x01, 0x00]) + mb
    # 块2: file data
    blocks += bytes([0x04, 0x02, 0x00]) + struct.pack("<I", len(payload)) + bytes([0x01, 0x00]) + payload

    out = out or os.path.join(OUT_DIR, "container.bin")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    open(out, "wb").write(blocks)
    print("容器已生成:", out)
    print("  总长: %d 字节" % len(blocks))
    print("  TargetPath: %s" % target_path)
    print("  Name      : %s" % name)
    print("  载荷大小  : %d 字节" % len(payload))
    print("  元数据    : %r" % meta)
    return out

def parse_container(path):
    d = open(path, "rb").read()
    print("解析容器 %s (%d 字节)" % (path, len(d)))
    pos = 0
    i = 0
    while pos + 9 <= len(d) and i < 10:
        marker = d[pos]
        b1, b2 = d[pos + 1], d[pos + 2]
        ln = struct.unpack_from("<I", d, pos + 3)[0]
        b7, b8 = d[pos + 7], d[pos + 8]
        print("  块%d @0x%X marker=0x%02X b1=0x%02X b2=0x%02X len=%d b7=%02X b8=%02X"
              % (i, pos, marker, b1, b2, ln, b7, b8))
        if pos + 9 + ln > len(d):
            print("      越界，停止")
            break
        payload = d[pos + 9:pos + 9 + ln]
        if marker == 0x02:
            print("      meta: %r" % payload.decode("latin1"))
        elif marker == 0x04:
            print("      data: %d 字节, 前 16: %s" % (len(payload), payload[:16].hex(" ")))
        else:
            print("      data(hex): %s" % payload[:32].hex(" "))
        pos += 9 + ln
        i += 1
    print("  解析到 0x%X，剩余 %d 字节" % (pos, len(d) - pos))


def main():
    ap = argparse.ArgumentParser(description="earlystarter 补丁 + WOODOO 容器生成")
    ap.add_argument("cmd", choices=["patch", "verify", "container", "parse", "all"])
    ap.add_argument("--path", default="/usr/bin/")
    ap.add_argument("--name", default="earlystarter")
    ap.add_argument("--file", default=None)
    a = ap.parse_args()

    if a.cmd in ("patch", "all"):
        do_patch()
    if a.cmd in ("verify", "all"):
        do_verify()
    if a.cmd in ("container", "all"):
        p = os.path.join(OUT_DIR, "earlystarter.patched")
        if not os.path.exists(p):
            print("先跑 patch")
            return
        payload = open(p, "rb").read()
        build_container(a.path, a.name, payload)
    if a.cmd == "parse":
        parse_container(a.file or os.path.join(OUT_DIR, "container.bin"))


if __name__ == "__main__":
    main()
