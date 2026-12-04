# 12 — The Feature Installer activation, measured

This document is about the **paid** path: what is bought, what it does to the
unit, and what we could measure afterwards. It is written so that a future
reader can decide whether to pay, and so that someone with a captured FI session
can map their traffic onto a known-good result.

Everything below was measured on a Magneti Marelli **EE0002**
(BMW P/N 9875929, HWEL `00005D1E`, SWFL `00003BB8`, framework `R2144B1R`,
build `202111011321`, hostname `xse-j6-apn-entryevo`).

---

## 1. What is actually sold

Two different things get confused in community threads. Keep them apart:

| Thing | What it is | Free? |
| --- | --- | --- |
| **The debug gate** (`m4/DebugModeFlag = 0xBD4AC3A6`) | The flag the free tools write | **Yes** — a community tool can set this |
| **Feature Installer code** | A short code, e.g. `XXXXX-XXXXX`, entered into the Feature Installer app | **No** — VIN-bound, sold per car |

The free Bavarian SSH Client can open the debug gate. On the cars where it
works, that is enough. **On EntryNav2 it is not**, because the gate is only step
one and the client then cannot get past step two.

Step two is `31 01 A0 B0` on ECU `0x63`, and that routine requires
**SecurityAccess level 11 (`27 15`)**. Nothing public unlocks `27 15`.

So the honest summary is:

> The debug gate is free. Getting `A0B0` to actually run is not.

---

## 2. What the code does, step by step

Reconstructed from our own before/after measurements plus the chain in
[`03_THE_SSH_GATE.md`](03_THE_SSH_GATE.md).

```
 1.  Feature Installer connects to the head unit over ENET
     (169.254.1.0, NOT the gateway 169.254.121.54)

 2.  It performs SecurityAccess level 11
         27 15  ->  67 15 <seed>
         27 16  ->  67 16
     This is the step we could never do. With the wrong payload length you get
     NRC 0x13; with the right length and no code you get NRC 0x7E.

 3.  It calls the SSH enable routine
         31 01 A0 B0  ->  71 01 A0 B0
     Before activation, on the same unit and the same session:
         31 01 A0 B0  ->  7F 31 33    (securityAccessDenied)

 4.  The M4 firmware writes the magic into the SPI NOR
     /dev/mtdblock257, offset 0xA5100:
         bd 4a c3 a6      magic, big-endian 0xBD4AC3A6
         46 30 32 30      "F020"
         13 0b 02 1a      date / revision bytes
         ff ff ff ff      erased tail

 5.  The unit reboots (FI does this itself as part of the flow)

 6.  earlystarter reads the flag at boot and says so in dmesg:
         EA(1):DebugModeFlag: BD4AC3A6
         EA(1):create Debug Mode file

 7.  shadow-odp sees /tmp/.DebugModeFlag, creates /run/backdoor

 8.  The firewall service notices /run/backdoor and adds:
         ACCEPT tcp -- * * 0.0.0.0/0 0.0.0.0/0 tcp dpt:3125
         ACCEPT tcp -- * * 0.0.0.0/0 0.0.0.0/0 state NEW tcp dpt:22

 9.  sshd.socket activates. Log in:
         ssh root@169.254.1.0
         Entry0?Evo!1
```

---

## 3. Before / after, side by side

Measured on the same unit, same car, same cable.

| Probe | Before activation | After activation |
| --- | --- | --- |
| `31 03 A0 F6` | `71 03 a0 f6 00` | `71 03 a0 f6 00` (still 0 — see note) |
| `31 01 A0 B0` | `7F 31 33` | accepted (via FI) |
| `27 15` | `7F 27 7E` | unlocked (via FI) |
| `tcp/22` on `169.254.1.0` | closed | **open**, banner `SSH-2.0-OpenSSH_6.2` |
| `/tmp/.DebugModeFlag` | absent | present, 0 bytes, mode `------xr-x` |
| `/run/backdoor` | absent | present, directory, mode `dr--r--r--` |
| NOR `0xA5100` | `ff ff ff ff …` | `bd 4a c3 a6 46 30 32 30 13 0b 02 1a` |

**Note on `A0F6`.** It reports a *different* status than you might expect, and it
did not change after activation on our unit. Do not use it as your success
indicator — **use `tcp/22` and `dmesg`.**

---

## 4. Persistence

Verified by rebooting the unit several times after activation:

- `/tmp` and `/run` are tmpfs, so `/tmp/.DebugModeFlag` and `/run/backdoor` are
  recreated from scratch at every boot.
- The *input* to that recreation is the NOR record, which is on persistent flash.
- Therefore **the activation is permanent for that unit**, until the NOR record
  is erased.

The NOR record is at offset `0xA5100` of `/dev/mtdblock257`. Details, and how to
back it up, in [`13_NOR_PERSISTENCE.md`](13_NOR_PERSISTENCE.md).

**Practical consequence:** you do not need to keep the code around to keep SSH.
You need it only if the NOR record is ever lost — for example a reflash, an eMMC
swap, or an OTA that rewrites the persistence partition.

---

## 5. Reuse and reversibility, from the vendor

Asked directly, and answered in writing:

> "Code is bound to your VIN navigation. You can use the same code as much as you
> can, you don't need to buy another code to open ssh on your unit. SSH cannot be
> closed."

Translated into engineering terms:

| Property | Value |
| --- | --- |
| Bound to | **VIN** (not the unit serial) |
| Reuse | **unlimited** |
| Direction | **one-way** — opens, never closes |
| Expiry | none reported |

That matches what we see on the unit: the NOR record has no counter and no
timestamp validation that we could find, and the boot path just compares the
magic.

---

## 6. What we could NOT get out of it

Being explicit about the limits of this document:

| Missing | Why |
| --- | --- |
| The exact `27 15` seed/key algorithm | FI does it internally. We never captured the wire traffic, because Npcap could not be installed on the workstation (needs admin) |
| A pcap of a real FI run | Same reason |
| Whether `31 01 A0 FC` (debug off) works after activation | Never tried; we did not want to risk the working state |
| Whether a second unit's code behaves the same | Only one unit available |

If you can capture an FI session (`hsfz_pcap_decode.py` is in `tools/`), that
would close the biggest remaining gap in this repository.

---

## 7. Buying it — practical notes

Not a recommendation, just what happened, so the next person knows what to
expect.

| Item | Detail |
| --- | --- |
| Typical price | ~€20–25 / ~100–120 RON |
| Delivery time | Minutes to about half an hour |
| What you supply | VIN, and confirmation that the head unit is EntryEvo |
| What you get | A code in `XXXXX-XXXXX` form, plus a guide |
| Tool needed | Feature Installer (the vendor supplied it) |

### The retrofit trap

If the head unit was **swapped** into an older car, the VIN lookup will show the
**factory** unit, not what is physically installed. That gets you refused, because
on paper you "do not have EntryEvo".

What worked: send the vendor

- a photo of the hardware label on the unit that is actually installed
  (`P/N 9875929`, `Model EE0002`, `Date 24/05/2019`, `HWEL 00005D1E`), and
- two raw diagnostic readings:
  - `22 F101` — the full SVK, which shows `SWFL 00003BB8` / `BTLD 000034AC`
  - `31 01 A0 B0` returning `7F 31 33`, which proves the SSH routine **exists**
    on this unit (an old non-Evo Entry has no such routine at all)

With that, the retrofit is uncontroversial and the code gets issued.

---

## 8. Checklist before you spend money

Run these first. If any of them fails, stop and fix it before paying, because FI
needs all of them.

```bash
# 1. Is the head unit reachable directly? FI wants the HU, not the gateway.
python tools/en2tool.py --ip 169.254.1.0 id

# 2. Does the SSH routine exist on this unit?
python tools/en2tool.py --ip 169.254.1.0 raw "31 01 A0 B0"
#    expect 7F 31 33  -> routine exists, security refuses. Good.
#    expect 7F 31 11  -> service not supported. Stop, wrong unit.
#    no answer        -> wrong address, or the unit is asleep. Wake it and retry.

# 3. Does level 11 exist?
python tools/en2tool.py --ip 169.254.1.0 raw "27 15 00 01 00 02"
#    expect 7F 27 7E  -> exists, not available in this session. Good.
#    expect 7F 27 12  -> does not exist. Stop.

# 4. Baseline
python tools/en2tool.py --ip 169.254.1.0 raw "31 03 A0 F6"
```

Then, and only then, buy the code.

---

## 9. After the code arrives

1. Park, ignition on, iDrive awake, ENET connected, PC also online (FI talks to
   the vendor server).
2. Leave the laptop connected for the whole run. Do not pull ENET.
3. Run Feature Installer, enter the code, let it finish.
4. The first thing to check is **not** the screen — it is:

```bash
# from the PC
Test-NetConnection 169.254.1.0 -Port 22
# or on Linux
nc -vz 169.254.1.0 22
```

5. Then log in:

```bash
ssh root@169.254.1.0
# Entry0?Evo!1
```

6. Then confirm persistence before you celebrate:

```bash
python tools/en2_backup.py --only nor
# and check the magic is at 0xA5100
```

The full after-activation routine is in
[`13_NOR_PERSISTENCE.md`](13_NOR_PERSISTENCE.md).
