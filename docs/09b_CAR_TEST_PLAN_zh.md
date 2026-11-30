# 上车测试计划 — EntryEvo 开 SSH

> 生成时间：2026-12-01
> 目标：在车机上把**所有还没验证的假设**一次跑完，拿到「能不能自己开 SSH」的确定答案。
> 原则：**先只读，再写，最后才碰风险操作。** 每步都有「看到了什么 → 说明什么」的判断表。

---

# 第 0 部分：上车前必须准备好的东西

## 硬件

| 项 | 状态 | 说明 |
|---|---|---|
| ENET 线 | ？ | OBD 口到电脑 |
| 电脑网卡 | ✅ | 已确认能通 6801 |
| 车机装回车上 | ❌ | **必须**，这是所有测试的前提 |
| 点火/诊断模式 | ？ | 不踩刹车，快速按启动键 3 下 |

## 软件（都已就绪）

```
C:\Users\HCX\Desktop\BMWEVO\
  en2tool.py              HSFZ/UDS 客户端
  en2_sids.py             ★ 全服务扫描（最重要的一步）
  en2_surface.py          会话/DID/写DID/例程扫描
  en2_coding_trace.py     编码块 0x3004 读写
  en2_flash_container.py  SWDL（默认 dry-run）
  en2_patch_earlystarter.py  补丁生成
  mock_en2.py             离线模拟器

C:\BMW\featureinstaller\Feature_Installer.exe   120 MB  ← 拿到码就用这个
```

## ★ 一条命令跑完第 1、2 轮

```bash
python en2_quicktest.py
```

连通性 + 全服务扫描 + 安全级别探测 + 端口快照，一次跑完，生成
`en2_quicktest_<时间>.txt` 和 `.json`。最后一段是**中文结论**，可直接贴到 issue。

`--only a|b|c|d|e` 只跑某一阶段。

连不上 6801 时，它会按顺序列出 5 个要检查的地方，而不是抛异常。

## 一条命令的连通性自检

```powershell
Test-NetConnection 169.254.121.54 -Port 6801
# 必须 True
```

**如果不通**：换 `169.254.1.0`，或先跑 6811 广播发现：

```powershell
python en2tool.py id
```

---

# 第 1 部分：只读侦察（零风险，10 分钟）

## 1.1 身份确认

```bash
python en2tool.py id
```

**期望**：VIN = `WBA1A3102CE928348`，SVK，session 0x01

**⚠️ 核对 HWEL**：铭牌上是 `00005D1E 002.001.005`，和 `22 F186` 读到的对比 —— 确认是同一台。

## 1.2 ★ 全服务扫描（**本次最重要的测试**）

```bash
python en2_sids.py
```

**这一步回答：汽车里到底有没有 `0x23`（读内存）/ `0x3D`（写内存）/ `0xBA` / `0xBB`。**

| 结果 | 含义 | 下一步 |
|---|---|---|
| **`0x3D` 或 `0xBB` 存在** | **一击必杀**：直接写 `0x01147C = 0xBD4AC3A6` | 跳到 §4 |
| `0x23` 存在但 `0x3D` 不存在 | 能读内存，不能写 | 读 `0x01147C` 看当前值，找别的写入口 |
| 都不存在 | 这条路封死 | 继续 §2 |

**命令细节**：工具会对每个 SID 发最小载荷，`NRC 0x11` = 不存在，其他 NRC = 存在。

## 1.3 会话扫描

```bash
python en2_surface.py sessions
```

**期望**：`01` `02` `03` `41` 可用。

**如果发现 `0x40`–`0x5F` 里有别的会话**，记下来 —— 可能是隐藏的工程会话。

## 1.4 例程补扫

```bash
python en2_surface.py routines
```

**重点看**：`0x0100-0x01FF`、`0x0300-0x03FF`、`0x1100-0x17FF`、`0x2000-0x23FF`、`0x4100-0x4FFF`、`0x7100-0x7FFF`、`0xB000-0xB0FF`、`0xFE00-0xFFFF` 里有没有没见过的正响应。

---

# 第 2 部分：★ SecurityAccess 级别探测（零风险，5 分钟）

**这是唯一可能免费翻盘的地方。**

## 2.1 依次请求各种级别的种子

```bash
python en2tool.py raw --uds "10 03"
python en2tool.py raw --uds "27 13"     # 第 10 级
python en2tool.py raw --uds "27 15"     # 第 11 级 ← SSH 的关口
python en2tool.py raw --uds "27 1D"     # 第 15 级
python en2tool.py raw --uds "27 09"     # 第 5 级
```

## 2.2 结果判断表

| 返回 | 含义 | 行动 |
|---|---|---|
| `67 1x <8 字节非零>` | 级别存在，返回了种子 | **用 L3 密钥签名试 `27 1x+1`** |
| `67 1x 00 00 00 00 00 00 00 00` | 级别存在但**已解锁** | **直接做下一步操作**（可能已经能用 A0B0） |
| `7F 27 12` | 该子功能不存在 | 试下一个 |
| `7F 27 7F` | 当前会话不支持 | 换 `10 02` 或 `10 41` 再试 |
| `7F 27 33` | 尝试次数超限 | **等 10 分钟**，别再试 |
| `7F 27 22` | 条件不满足 | 可能需要先做某个前置例程 |

## 2.3 如果 `27 13` 或 `27 15` 返回种子

**用我们已有的 L3 密钥试签名：**

```bash
python en2tool.py sa --level 10    # 27 13 → 27 14
python en2tool.py sa --level 11    # 27 15 → 27 16
```

**⚠️ 注意**：`en2tool.py sa` 目前只支持 level 3（`27 11`）。**需要先改工具**（见第 6 部分）。

| 结果 | 含义 |
|---|---|
| `67 14` / `67 16` | **★★★ 密钥是级别无关的！** 立刻测 `31 01 A0 B0` |
| `7F 27 35` (invalidKey) | 每级密钥不同 → L11 是 VIN 绑定的，只能靠 FI |

## 2.4 如果 `27 15` 直接成功

**立刻：**

```bash
python en2tool.py raw --uds "31 01 A0 B0"
python en2tool.py raw --uds "31 03 A0 F6"
```

**然后查 DTC 和端口：**

```powershell
Test-NetConnection 169.254.1.0 -Port 22
Test-NetConnection 169.254.121.54 -Port 22
```

**如果 `31 01 A0 B0` 返回 `71 01 A0 B0`（正响应）→ **成功**。**

---

# 第 3 部分：★ 供应商菜单（零风险，20 分钟）

**你的车 `SERVICE_MENUE` 编码是开的，菜单实际存在。**

## 3.1 找菜单入口（试这几个）

```
1. iDrive 主菜单 → 设置 → 关于/版本 → 连点版本号 5~7 次
2. iDrive 控制器：按住 OPTION 键 3 秒以上
3. 主菜单 → 车辆信息 → 长按某处
4. 插入 U 盘后重启，看是否多出菜单项
```

**找到后**：**拍照记录整个菜单树**，这是这个项目缺的一块。

## 3.2 `DLT Setting`（重点）

**进菜单 → `DLT Setting` → 选 `External`（或 `Both`）**

**然后立刻：**

```powershell
Test-NetConnection 169.254.121.54 -Port 3490
```

| 结果 | 含义 | 后续 |
|---|---|---|
| **True** | DLT 端口开了 | 用 `dlt-receive` 或自写客户端连上去看日志 |
| False | 只开了 `vbr0.73`，ENET 到不了 | 需要 VLAN 73（见 §5） |

**⚠️ 如果 DLT 开了**：`/etc/dlt-system.conf` 里 `ShellEnable = 0`，所以很可能只能收日志。**但日志里可能有：**
- 其他进程的调试输出
- 持久化键值
- 内存地址

**值得抓一份完整日志。**

## 3.3 `UART Tool Setting`

**进菜单 → `UART Tool Setting`，把每一个可选项都截图。**

**如果它能把串口路由到某个已存在的接口**（比如 USB、诊断针脚），那就是直接的 root 通道。**但需要物理接触。**

## 3.4 `Debug Menu`

**进菜单 → `Debug Menu`，看有哪些项：**
```
DSP_DEBUG_MENU
DSP_SPEED_LOCK_SWITCH
DSP_NAVI_DB_UPDATE
PIM FBlock disable
Survey mode
```
**这些是 DSP 的，大概率不是 SSH 关口，但**免费**，试一下没损失。**

## 3.5 `A15 / M4 Trace Recorder`

**`A15 Trace Recorder → External`** —— 如果能把追踪写到 U 盘，说明：
- U 盘可写
- 追踪里有内存读取（`nubA15Dltm_SRAM_Read` 会读 `/dev/mem`）

**可能泄露出有用信息。**

---

# 第 4 部分：编码块写入（**有风险，谨慎**）

**⚠️ 前置：必须已备份当前编码。**

## 4.1 先读

```bash
python en2_coding_trace.py read
```

**如果 `22 3004` 读到数据** → 记下来，这是当前编码。
**如果读不到** → 跳过本节。

## 4.2 探长度

```bash
python en2_coding_trace.py probe
```

**看 `2E 3004` 在哪个长度下从 `NRC 13` 变成别的。**

## 4.3 如果可写

```bash
python en2_coding_trace.py write --trace ext --commit
```

**但这只开 DLT，不开 SSH。**

---

# 第 5 部分：VLAN 73（需要 Npcap，中等难度）

**只有 §3.2 失败时才需要。**

## 5.1 装 Npcap

```
https://npcap.com/  （Wireshark 自带）
```

## 5.2 试发 802.1Q 标记帧（VID=73）

**`en2_vlan73.py` 已写好但未跑过。**

```bash
python en2_vlan73.py check     # 检查网卡
python en2_vlan73.py ports     # 扫 VLAN73 上的端口
```

**⚠️ 这一步的价值不确定** —— ZGW 不一定会转发 VLAN 73 到诊断口。

---

# 第 6 部分：需要先补的工具

## 6.1 `en2tool.py sa` 需要支持任意级别

**当前只支持 `27 11`/`27 12`。改成：**

```
sa --level N   →  请求 2N-1，签名，发送 2N
```

## 6.2 ★ HSFZ 抓包解码（**为 FI 做准备**）

**拿到 FI 码跑的时候，用 Wireshark 抓包，就能看到：**
- `27 15` 的**种子**
- FI 发回的**密钥**
- `31 01 A0 B0` 的参数

**→ 如果种子是**固定的**，我们就能重放！**

**需要：**
1. 装 Npcap + Wireshark
2. 抓 `169.254.x.x:6801` 的流量
3. **用 `hsfz_pcap_decode.py` 解出 UDS 命令**（待写）

## 6.3 一键测试报告

**跑完所有测试，生成一份 JSON + TXT 报告，直接贴到 GitHub issue。**

---

# 第 7 部分：执行顺序（推荐）

```
┌─ 第 1 轮（10 分钟，零风险）────────────────────┐
│ ① Test-NetConnection 6801                      │
│ ② en2tool.py id（核对 HWEL）                    │
│ ③ en2_sids.py              ★ 最重要            │
│ ④ en2_surface.py sessions                      │
└────────────────────────────────────────────┘
              ↓ 结果决定下一步
┌─ 第 2 轮（5 分钟，零风险）─────────────────────┐
│ ⑤ 27 13 / 27 15 / 27 1D / 27 09  ★ 第二重要   │
└────────────────────────────────────────────┘
              ↓
┌─ 第 3 轮（20 分钟，零风险）────────────────────┐
│ ⑥ 找供应商菜单 → DLT Setting → 测 3490         │
│ ⑦ UART Tool Setting 截图                       │
└────────────────────────────────────────────┘
              ↓
┌─ 第 4 轮（等 FI 码）──────────────────────────┐
│ ⑧ 抓包 + 跑 FI + 立刻抢 SSH 窗口               │
└────────────────────────────────────────────┘
```

---

# 第 8 部分：恢复手册（出问题怎么办）

## 车机被搞乱状态

```bash
python en2tool.py raw --uds "10 03"
python en2tool.py raw --uds "31 01 0F0C 00"
python en2tool.py raw --uds "31 01 1003 00"
python en2tool.py raw --uds "28 00 01"
python en2tool.py raw --uds "85 01"
python en2tool.py raw --uds "10 01"
```

**`31 01 0F0C 00` 是最有效的单条恢复命令。**

## 连不上 6801

1. 等 30 秒
2. 拔插 ENET
3. 重启车机（长按音量键 30 秒）
4. 开车门再关（让总线重新唤醒）

## 编码写坏

**⚠️ 这是最危险的**。如果 `2E 3004` 写错：
- 用 `E-Sys` + ENET 重新编码（需要 CAFD + 正确 VO）
- 或者找专业店

**→ 所以 §4 之前一定要先 `read` 成功并备份。**

---

# 第 9 部分：还缺什么（诚实清单）

| 缺口 | 影响 | 能不能补 |
|---|---|---|
| **`27 15` 算法** | 决定能否免费开 | 只能靠抓 FI 的包 / 或找到 HU Engineering Tool |
| **供应商菜单入口** | 一条没走过的路 | **上车找** |
| **`0x23`/`0x3D` 是否存在** | 一击必杀的可能性 | **上车扫** |
| **WiFi 版 ALPS 模块料号** | 换模块升级 WiFi | 需要从带 WiFi 的板子上拍 |
| **FI 的 Endpoint 是否固定** | 能否复用 | 抓包看 |
| **`A0B0` 在 M4 里做什么** | 理解关口 | 反汇编 M4 `.text` |
| **`swe_validflag` 的确切语义** | 理解签名 | 反汇编 |

---

# 第 10 部分：一句话总结

**最有价值的两个测试：**

```
① en2_sids.py      → 有没有 0x3D / 0xBB（直接写内存）
② 27 15 / 27 13    → 密钥是不是级别无关
```

**这两个任意一个成立，就不用等 FI 码了。**

**都不成立的话，FI 码是唯一的路 —— 而且抓包能让我们**看到**它的算法，可能以后就不用再要码了。**
