# 08 — The supplier menu (untested attack surface)

This unit has a supplier/service menu, and on this car it is **enabled**
(`SERVICE_MENUE` coding is ON). The menu is a real, reachable surface that was
never exercised. This document maps it from the binary so the next person can go
straight at it.

---

## 1. Why this matters

Everything else we tried is blocked by one of:

- `A0B0` needs `27 15/16` (VIN-bound)
- the firewall drops port 22 until `/run/backdoor` exists
- SWDL needs a valid `.sal`

The supplier menu runs **inside the HMI process** with the HMI's privileges, and
it drives `a15_dlt_manager` and `PersistencyManager` over MOST — i.e. it reaches
services that the UDS surface cannot.

**If a menu action can set the debug flag or open the DLT firewall, it bypasses
the entire SecurityAccess problem.**

---

## 2. The menu item list

Extracted from `/usr/local/bin/suppliermenu` (1 042 873 bytes, strings in
`.rodata` around `0x0D7F00`–`0x0D8200`):

```
SWT Activation
DTC Clear
PIM
A15 Persistency Clear : 
M4 Persistency Clear : 
A15 Trace Recorder
   External : 
   Both : 
M4 Trace Recorder
   M4 Serial : 
   A15 : 
MBB/IBC Log : 
   Line Tool : 
   DLT : 
   RDS_Monitor : 
   DAB_Monitor : 
SWT Activation Switch : 
survey mode : 
Copy BT download file : 
GNSS Version
DB Information
SPeed Lock Switch
Debug Menu
Receiver OS : 
Client SW : 
Folder Total Size : 
Version : 
Model : 
SPeed Lock Switch : 
VIN
SWT Activation
Model Variant
SW Update History
VIN : 
A4A : 
Navigation Appli : 
Navigation Map : 
SDARS
SVS : 
TTS : 
Last / Second to Last / Third to Last
Version: 
[Last] Date: 
HMI
EXBOX
AUDIO_TUNER_TRAFFIC
TELEFON_TELEMATIK_ONLINE
SYSTEM_EINSTELLUNGEN
DISPLAY_PIP_CONFIG
NAVIGATION
LANGUAGE
FES
EFFICIENT_DYNAMICS
SARAH
TOUCH_COMMAND
HUD
KOMBI
CAF_ID
Primary DTC
Secondary DTC
Navi DB Update

DLT Setting
UART Tool Setting
```

And, near `DebugMenuList` (`0x0D9680`):

```
Survey mode OFF -> ON
Survey mode ON: Ignore
Send command completed
Send command already completed
PIM FBlock disable
DSP_SPEED_LOCK_SWITCH:
DSP_DEBUG_MENU:
DSP_NAVI_DB_UPDATE:
DebugMenuList
Not Supported
SPeedLockSwitchList
DBInformationList
```

---

## 3. The three items worth trying first

### 3.1 `DLT Setting`

Chain, confirmed by disassembly of `a15_dlt_manager`:

```
menu selection (LoggingMode)
   0 = off        → close
   1 = external   → control-dlt-firewall.sh open        ← firewall opens
   2 = internal   → close  (writes eMMC only)
   3 = both       → control-dlt-firewall.sh open
```

`control-dlt-firewall.sh open [debug]` runs:

```sh
iptables -A INPUT -i vbr0.73 -p tcp --dport 3490 -j ACCEPT
[ "$2" = debug ] && iptables -A INPUT -i vbr0 -p tcp --dport 3490 -j ACCEPT
```

**LoggingMode 1 or 3 is enough to open at least `vbr0.73:3490`.** Whether `vbr0`
(the ENET interface) is also opened depends on the second argument, which we
believe tracks debug mode.

**Untested: whether the tester can actually reach 3490 over the ENET cable, and
whether DLT then yields anything useful** (`/etc/dlt-system.conf` has
`ShellEnable = 0`; `a15_dlt_manager` registers its own injection callback whose
only `system()` call is a fixed `rm`).

### 3.2 `UART Tool Setting`

Purpose inferred from the name and from the cross-reference list: routes or
enables the debug UART. On this board the M4 (Cortex-M4 IPU) and the A15 both
have UARTs; `m4.bin` references `/uart5`, `/uart2`.

**Untested.** If this menu routes a console to a test point or to an existing
connector, it is a direct root shell — but it needs physical access to the pads.

### 3.3 `Debug Menu` (`DebugMenuList`)

Contains DSP-side switches:

```
DSP_DEBUG_MENU
DSP_SPEED_LOCK_SWITCH
DSP_NAVI_DB_UPDATE
PIM FBlock disable
Survey mode
```

These are radio-DSP (SAF775x) features. Almost certainly **not** the SSH gate —
but `DSP_DEBUG_MENU` is worth toggling to see what it changes, and it costs
nothing.

---

## 4. The persistence items

```
A15 Persistency Clear :
M4 Persistency Clear :
```

`PersistencyManager` handles MOST function-block commands named
`CheckHeader_WriteLinux_DevClear`, `CheckHeader_CSM4_UpdatePersistency`,
`CheckHeader_SUP_System`, `CheckHeader_Diag_System`.

**"Clear" is not "set".** There is no evidence a menu action can write an
arbitrary key, and `m4/DebugModeFlag` is only read via
`plugin_get_data("m4/DebugModeFlag", …)`. Still: if a clear operation *rewrites*
the database, it might leave the key absent, and absent ≠ `0xBD4AC3A6`, so it
would not help. **Low priority.**

---

## 5. The trace recorders

```
A15 Trace Recorder  → External : / Both :
M4 Trace Recorder   → M4 Serial : / A15 :
```

The supplier menu contains `nubA15Dltm_SRAM_Read`, which opens **`/dev/mem`** and
reads SRAM:

```
nubA15Dltm_SRAM_Read: Start
nubA15Dltm_SRAM_Read: Invalid Read Address
nubA15Dltm_SRAM_Read: Not open /dev/mem
nubA15Dltm_SRAM_Read: Not Close /dev/mem
```

**A `/dev/mem` read primitive inside the HMI.** If the read address is influenced
by the menu (or by a reply from the M4), this could become an arbitrary physical
memory read. It is a read, not a write, so it would not set the flag — but it
could leak keys.

**Untested.** Worth a look if you want to chase it.

---

## 6. How to get to the menu

We never confirmed the on-screen path on this car. Known BMW conventions for
`SERVICE_MENUE`:

- Controller: hold/press a sequence on the iDrive controller while entering a
  hidden area of Settings
- Some units: press and hold the "Option" button on the controller, then a
  service item appears
- Some: `MENU` → `Settings` → scroll to the bottom → a hidden entry

Because the coding bit is ON, the item exists somewhere. **Photographing the
menu tree once you find it is itself a useful contribution** — no one has
published it for EntryEvo.

---

## 7. What to look for once inside

| Menu item | What would make it valuable |
| --- | --- |
| `DLT Setting` | any mode that opens `vbr0:3490` |
| `UART Tool Setting` | any mode that enables a console |
| `Debug Menu` | any `DSP_DEBUG_MENU` side effect on the A15 |
| `A15 Trace Recorder → External` | writes to USB — shows whether USB storage is writable and executed |
| `SW Update` | whether it accepts a USB package without a signature |

**Anything that opens a port or a console is a win. Anything that writes a file
we control is a bigger win.**
