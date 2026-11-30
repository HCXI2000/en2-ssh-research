# Hardware photographs and component map

Two photographs of a **Magneti Marelli EE0002** EntryNav2 head unit, taken on a
bench with the case off, plus six enlarged detail crops.

Everything in this directory was photographed by the project author on their own
unit. The board was **not** modified.

---

## Files

| File | What it shows |
| --- | --- |
| `pcb-top.jpg` | whole board, component side (the side that faces the front panel) |
| `pcb-bottom.jpg` | whole board, the other side — this is where the SoC, eMMC, NOR and radio DSP sit |
| `bot_emmc.png` | 4× zoom: the Toshiba eMMC **and** the Spansion NOR next to it |
| `bot_saf.png` | 3× zoom: the NXP radio DSP |
| `bot_pmic.png` | 4× zoom: the TI PMIC |
| `bot_black_chips.png` | 4× zoom: the two large unmarked parts near the PCB silk (power inductors, not flash) |
| `top_shield.png` | 3× zoom: the shielded module on the component side — **no antenna connector** |
| `top_connectors.png` | 3× zoom: the dual coax antenna connector and the display FPC |

---

## Confirmed markings

| Part | Marking read off the board | Notes |
| --- | --- | --- |
| **eMMC** | `TGBMHGCAL8ABAR` / `U05283 JAPAN` / `1910KEE` | Toshiba, BGA-153 |
| **SPI NOR** | `S25FL512SAGBHI…` / `SPANSION` / `90690104 A` | 512 Mbit = **64 MB**, SOIC-16 |
| **PMIC** | `TPS659039A2D…` | TI |
| **Radio DSP** | `NXP SAF7751HV/205` / `KSJ39112` / `NXK27J.00` / `QC` | NXP, BGA |
| **SoC** | *covered* | copper spreader + black thermal compound; DRA72x |
| **PCB silk** | `84-37625201-D  MAIN L8` | board revision |
| **Board number** | `4597615D` (vertical, left edge) | |
| **Panel mark** | `1/4` | |

---

## Layout, component side (`pcb-top.jpg`)

Top edge, left to right:

```
[FAKRA black] [FAKRA beige]   …gap…   [FAKRA magenta] [FAKRA blue] [FAKRA beige]
                                       [black 4-pin header]        [FAKRA beige, far right]
```

- Five FAKRA positions plus one black connector on the top edge.
- Left edge, upper: a flat-flex connector.
- Right side, middle: an octagonal **shielded module** (~13 mm) with pads on all
  four sides. **No antenna connector is fitted to it.**
- Bottom left: a **dual coax** connector in a metal housing (AM/FM diversity).
- Bottom centre: a **40-pin FPC** connector (display link).
- Orange-ringed mounting holes at the four corners.

## Layout, other side (`pcb-bottom.jpg`)

```
                          [shielded module footprint area appears on this side too]

[TPS659039 PMIC]                                   [NXP SAF7751HV/205]

[Toshiba eMMC]  [Spansion S25FL512S]

              [DRA72x SoC, under copper spreader]

       [two large unmarked parts — power inductors]
```

- The SoC is the large square under a copper spreader with black compound. It is
  **not** removable without hot air; do not try to read it.
- The NOR sits immediately to the right of the eMMC, SOIC-16.

---

## Three observations that matter for the SSH work

### 1. There is no UART header

Neither side has a 4-pin (TX/RX/GND/VCC) unpopulated header, and neither side has
silkscreen test points marked `TP`, `UART`, `CON`, or similar. The only
copper-ringed circles are mounting holes.

**Consequence:** a UART console requires removing a shield and flying a wire to a
BGA pad, or finding the pads on the hidden inner layers. Not practical without
schematics, and the author ruled it out for that reason.

`m4.bin` does reference `/uart5` and `/uart2`, so the M4's UARTs are configured —
they just are not brought out to a convenient pad on these faces.

### 2. The NOR is SOIC-16 and therefore clip-able

`S25FL512SAGBHI` in a 16-pin SOP package is reachable with a CH341A clip.

**But this does not solve the problem.** The NOR holds the persistence mirror
(see `docs/03_THE_SSH_GATE.md`), not the bootloader. The M4 verifies per-SWE
SHA-256 values held in **RAM** (`hash_Data0..21`) and sets `swe_validflag` only
after a match (see `docs/05_FLASH_ANALYSIS.md`). Editing the NOR offline produces
a unit that fails its own integrity check.

### 3. The WiFi module is present but has no antenna connector

The octagonal shielded module on the component side is almost certainly the
Wi-Fi/Bluetooth combo. It has a full pad array and is populated — but **there is
no U.FL or FAKRA antenna connector on or next to it.**

This matches the widely reported "blanking plate where the WiFi connector should
be" on non-WiFi EE0002 units. It suggests the antenna connector could be added
(solder a U.FL/FAKRA pigtail to the module's antenna pad) rather than replacing
the whole head unit — **but that is a guess from photographs, not verified.**

---

## Caveats

- Every identification above is from photographs. The SoC, and the two unmarked
  parts near the silk, were **not** positively identified — the SoC is under a
  spreader, the two large parts have no legible marking.
- Crop regions were chosen by eye; a position given as "left" or "middle" is
  approximate.
- These are 2-megapixel phone photos. If you need a pin-level identification,
  take a macro shot with the shield removed and in raking light.
