#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en2_vlan73.py — 探测 HU 的 VLAN 73 网络（SOME/IP 所在）

背景（来自固件 /etc/sysconfig/iptables.rules）：
    -A INPUT -i vbr0.73 -p tcp --dport 30490:30491  -j ACCEPT
    -A INPUT -i vbr0.73 -p tcp --dport 30501:30502  -j ACCEPT
    -A INPUT -i vbr0.73 -p tcp --dport 30567        -j ACCEPT
    -A INPUT -i vbr0.73 -p tcp --dport 49152:65535  -j ACCEPT   ← 整个高端口段
    -A INPUT -i vbr0.73 -p udp --dport 49152:65535  -j ACCEPT

而 vbr0（无 VLAN）只放行 6801。

所以：如果能发 802.1Q VID=73 的帧，就能进入 SOME/IP 网络。

用法：
    python en2_vlan73.py check        检查本机网卡是否支持 VLAN 标记
    python en2_vlan73.py ports        扫 VLAN73 上的关键端口（需先配好 VLAN）
    python en2_vlan73.py someip       发 SOME/IP-SD 查询
"""

import os
import socket
import struct
import subprocess
import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HU = "169.254.121.54"   # EXAMPLE-IP: replace with your car's gateway
VLAN = 73

VLAN73_PORTS = [30490, 30491, 30501, 30502, 30567, 5353, 3490, 22, 23, 80, 8082]
HIGH_PORTS = [49152, 49153, 50000, 51966, 52000, 55000, 60000, 65535]


def check_nic():
    """列出网卡，看是否有 VLAN 支持"""
    print("=" * 74)
    print("本机网卡")
    print("=" * 74)
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,MacAddress | ConvertTo-Json -Compress"],
            capture_output=True, text=True, timeout=30, encoding="utf-8", errors="replace")
        print(out.stdout.strip() or out.stderr.strip())
    except Exception as e:
        print("  获取网卡失败:", e)

    print()
    print("=" * 74)
    print("当前 IP 配置")
    print("=" * 74)
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.IPAddress -ne '127.0.0.1'} | "
             "Select-Object InterfaceAlias,IPAddress,PrefixLength | ConvertTo-Json -Compress"],
            capture_output=True, text=True, timeout=30, encoding="utf-8", errors="replace")
        print(out.stdout.strip() or out.stderr.strip())
    except Exception as e:
        print("  失败:", e)

    print()
    print("=" * 74)
    print("Npcap / WinPcap 是否安装（发原始帧需要）")
    print("=" * 74)
    found = False
    for p in (r"C:\Windows\System32\Npcap", r"C:\Windows\System32\wpcap.dll",
              r"C:\Windows\System32\Packet.dll"):
        if os.path.exists(p):
            print("  有:", p)
            found = True
    if not found:
        print("  没找到 Npcap。")

    print()
    print("=" * 74)
    print("Intel 网卡的 VLAN 高级设置")
    print("=" * 74)
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-NetAdapterAdvancedProperty | Where-Object {$_.DisplayName -match 'VLAN|Vlan'} | "
             "Select-Object Name,DisplayName,DisplayValue | ConvertTo-Json -Compress"],
            capture_output=True, text=True, timeout=30, encoding="utf-8", errors="replace")
        t = out.stdout.strip()
        print(t if t and t != "null" else "  （没有暴露 VLAN 属性）")
    except Exception as e:
        print("  失败:", e)


def scan_ports(vlan_iface=None):
    """通过已配置的 VLAN 接口扫端口（不直接发标记帧）"""
    print("=" * 74)
    print("扫描 %s 的 VLAN73 相关端口（直连 socket，需要 VLAN 已在本机生效）" % HU)
    print("=" * 74)
    ports = VLAN73_PORTS + HIGH_PORTS
    for port in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.2)
        t0 = time.time()
        try:
            s.connect((HU, port))
            print("  TCP %5d  OPEN   (%.0f ms)" % (port, (time.time() - t0) * 1000))
        except Exception as e:
            msg = str(e)
            if "refused" in msg.lower():
                print("  TCP %5d  closed (RST)" % port)
            else:
                print("  TCP %5d  -      (%s)" % (port, msg[:40]))
        finally:
            s.close()


def someip_find():
    """发 SOME/IP-SD find 报文到 30490 组播/单播"""
    print("=" * 74)
    print("SOME/IP-SD 探测")
    print("=" * 74)
    # SOME/IP 头: ServiceID=0xFFFF(7), MethodID=0x8100(SD), Length, ClientID, SessionID, ProtoVer=1, IfaceVer=1, MsgType=0x02(NOTIFICATION), RetCode=0
    payload = struct.pack(">HHIHHBBBB", 0xFFFF, 0x8100, 12, 0x0001, 0x0001, 0x01, 0x01, 0x02, 0x00)
    # SD entry: FindService - Type=0x00, Index=0, NumOpts=0, ServiceID=0xFFFF, InstanceID=0xFFFF,
    #           MajorVer=0xFF, TTL=3, MinorVer=0xFFFFFFFF
    entry = struct.pack(">BBHHH", 0x00, 0x00, 0x00, 0xFFFF, 0xFFFF) + struct.pack(">BB", 0xFF, 3) + struct.pack(">I", 0xFFFFFFFF)
    msg = payload + entry

    for target, port in (("169.254.121.54", 30490), ("224.244.224.245", 30490)):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.0)
        try:
            s.sendto(msg, (target, port))
            print("  已发送 %d 字节 -> %s:%d" % (len(msg), target, port))
            try:
                data, addr = s.recvfrom(2048)
                print("  收到 %d 字节 来自 %s" % (len(data), addr))
                print("   ", data.hex(" ")[:200])
            except socket.timeout:
                print("  无响应")
        except Exception as e:
            print("  发送失败:", e)
        finally:
            s.close()


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    if cmd == "check":
        check_nic()
    elif cmd == "ports":
        scan_ports()
    elif cmd == "someip":
        someip_find()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()

