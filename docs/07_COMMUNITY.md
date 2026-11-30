# 07 — Prior art, and who is actually helping

A map of everything already public, so you do not redo it.

---

## Code / tools

| Project | Platform | What it does | Usable here? |
| --- | --- | --- | --- |
| [vandelayautollc/nbt-evo-reversing](https://github.com/vandelayautollc/nbt-evo-reversing) | NBT-Evo | `nbt_optdebug_flash.py` — the original: enter bootloader, L3, SWDL file-copy of a patched `starter.cfg`, reboot → sshd/telnetd/qconn | ❌ container format not supported |
| [Xayanix/nbt-evo-ssh-unlocker](https://github.com/Xayanix/nbt-evo-ssh-unlocker) | NBT-Evo | GUI wrapper around the above, with an offline self-test | ❌ same reason (but the **teardown sequence** is worth copying) |
| [Jiraiya43/EntryNav2-Android-Auto](https://github.com/Jiraiya43/EntryNav2-Android-Auto) | **EntryNav2** | entry-aad: wireless/wired Android Auto, installed **over SSH** | ✅ the reason you want root |
| [Jiraiya43/entry-aad](https://github.com/Jiraiya43/entry-aad) | **EntryNav2** | same project after the rename | ✅ |
| [Sq00ky/Supra-iDrive6-Android-Auto](https://github.com/Sq00ky/Supra-iDrive6-Android-Auto) | EntryNav2 | Supra/Mini variant; **issue #86 is the main SSH thread** | ✅ read it |
| [tom-pryor/nbtapps](https://github.com/tom-pryor/nbtapps) | NBT-Evo | NBTApps app store. The **Agent needs root already** | ❌ requires SSH first |
| [bavarian-aa.uk](https://ssh.bavarian-aa.uk/) | claimed both | `bavarian-ssh-client` — free, "opens SSH until reboot" | ❌ **reported not to work on EntryNav2** |

### `bavarian-ssh-client` — the honest status

The binary carries no UDS commands (no `10 03`, `27 11`, `6801`), so it is not
driving the diagnostic stack the way Feature Installer does. A user in issue #86
reports:

> *"I tried SSH unlock with **Bavarian SSH Client but it didn't work for
> Entrynav2** and there is no free SW."*

The official page does say *"This is free software! Selling it… is not
permitted. If you paid for it, you were scammed."* — worth knowing before you buy
anything from a reseller.

---

## Forums and threads

| Where | What |
| --- | --- |
| [Sq00ky issue #86](https://github.com/Sq00ky/Supra-iDrive6-Android-Auto/issues/86) | **the** SSH thread: 141+ comments, free code offers, the real UDS sequence |
| [Jiraiya43 discussion #30](https://github.com/Jiraiya43/EntryNav2-Android-Auto/discussions/30) | "connection refused" — diagnosis mode, correct IP, Feature Installer quirks |
| [bbs.bmwche.cn thread-1700](https://bbs.bmwche.cn/thread-1700-1-1.html) | 2022, "how to open SSH on the small unit — the big-unit method doesn't work" |
| [bbs.bmwche.cn thread-2916](https://bbs.bmwche.cn/thread-2916-1-1.html) | free "EVO open SSH tool.zip" (a repack of `nbt_optdebug_flash.py`) |
| [bbs.bmwche.cn thread-818](https://bbs.bmwche.cn/thread-818-1-1.html) | CarPlay flashing service, not SSH. Useful fact: WiFi-equipped units get CarPlay+CarLife, non-WiFi only CarLife |
| [Car1337 "Open SSH for NBT/NBT EVO"](https://car1337.com/threads/open-ssh-for-bmw-nbt-nbt-evo-unit.171) | the **QNX** method (`sysetshell` → `setk SYS_DEBUG=true` → `store`) — does not apply to Linux units |

---

## Who is giving codes away

| Person | Channel | Requirements | Status |
| --- | --- | --- | --- |
| **DayvG79** (David Griffiths) | Telegram `@dayvg1979`, or the issue | **full VIN**, private message | active, "helped over 20 users" |
| **kedzior12** (issue author) | comment in issue #86, asks for email | VIN | **limit 5 codes/week** |
| **skha-max** | issue | — | **stopped** (see below) |

Following the community convention: post **model, year, SWFL, BTLD, ENET status**
publicly, and send the **VIN privately**. In 141 comments on that issue, **no one
posted a full 17-character VIN** — only the last 7 digits (`BN79403`).

### skha-max quit

Worth reading before asking someone for free work:

> *"a few weeks in and I've generated **well over 75 codes** for the community,
> and received maybe **50% "thank you"** and only **1 person offered to buy me a
> coffee**. Wasn't here to make money, but gratitude is something that is basic
> human decency… **So sadly, I'm out.**"*

So: say thank you, and report back what worked. That is the whole currency here.

---

## Commercial options

| Seller | Price seen | Notes |
| --- | --- | --- |
| Feature Installer code, resold | €15–35 | VIN-bound, server-driven; **CarPlay code ≠ SSH code** |
| [Codix Solutions](https://www.codixsolutions.com/products/ssh-activation-evo) | 109 RON (~€21) | Shopify store; returns 403 to plain fetch |
| BNT2 EVO ENTRYNAV2 Tool v1.3.01 | paid | has **OpenSSH / CloseSSH** buttons; reportedly uses a non-public "L5" key |
| Smart Bimmer Tools | paid | has `ENTRYEVO: activate SSH` as a feature row |

**None of these publish the algorithm**, and the L5 key is not public (see
`06_SECURITY_LEVELS.md`).

---

## What the community does *not* have

- A public key for `27 15`/`27 16` (the SSH gate). It is VIN-bound by design.
- A working free tool for EntryNav2 as of 2026-11.
- A published L5 / level-15 key.

## What the community *does* have

- The full `27 11`/`27 12` flash key (public in the NBT projects, and it works
  on EntryEvo with controller `000034AC`).
- The exact FI sequence including `27 15/16` + `31 01 A0 B0`.
- The root password: `Entry0?Evo!1`.
