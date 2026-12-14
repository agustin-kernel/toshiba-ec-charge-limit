# toshiba-ec-charge-limit

Hardware battery charge limiter for Linux on **Toshiba / Inventec ODM laptops** (`TOSINV` / `TsbOdm` ACPI firmware, such as the Satellite C55 / C55D / C55Dt series) — ideal for repurposed laptops running 24/7 as homelab servers.

Zero external dependencies (Python 3.8+ standard library only).

---

## Why This Exists

Repurposing an older Toshiba Satellite laptop as a 24/7 Linux homelab server (AlmaLinux, Rocky, RHEL, Debian, Proxmox) runs into two common blockers when trying to cap battery charging at 80%:

1. Enterprise kernels (such as RHEL / AlmaLinux 9, kernel 5.14) do not ship `CONFIG_ACPI_TOSHIBA` (`toshiba_acpi`), and `charge_control_end_threshold` support in `toshiba_acpi` was only added in Linux 6.1.
2. Even on newer kernels, Inventec-ODM Toshiba Insyde BIOS tables (`TOSINV` / `TsbOdm`) often evaluate `\_SB.VALZ._STA` (`TOS1900`) to `0`, preventing `toshiba_acpi` and tools like `tlp` from binding.

Decompiling the platform's ACPI `SSDT1` (`TOSINV / TsbOdm`) reveals that the **Winbond/Nuvoton Embedded Controller** exposes native hardware charging controls directly in its memory-mapped shared RAM (`WNBD`).

---

## Safety First

> **Warning:** Writing to `/dev/mem` on unverified hardware can hang or crash your system.

To prevent accidental writes on incompatible hardware, `toshiba-charge-limit` enforces **four layers of automatic verification** before touching a single byte:

1. **DMI check:** verifies `/sys/class/dmi/id/sys_vendor` is `TOSHIBA`.
2. **ACPI table discovery:** inspects `/sys/firmware/acpi/tables/{DSDT,SSDT*}` for `TOSINV` / `TsbOdm` and **auto-discovers** the exact physical base address of `OperationRegion (WNBD, SystemMemory, ...)`.
3. **EC live cross-check:** confirms battery presence (`EC94`), matches the EC battery model string (`BCM1+BCM2`) and charge percentage (`ECA4`) against `/sys/class/power_supply/BAT0/`.
4. **Eco support check:** verifies `ECE2` bit 6 (`0x40`) is `1` before enabling Eco Charge Mode.

Always run `probe` and `--dry-run` first on a new machine.

---

## Requirements

- Linux with Python 3.8+
- Root privileges (`sudo`) for reading `/sys/firmware/acpi/tables/` and accessing `/dev/mem`
- **Kernel Lockdown disabled** (`cat /sys/kernel/security/lockdown` shows `[none]`; Secure Boot must be disabled so `/dev/mem` MMIO access is permitted)

### Tested Hardware

| Model | BIOS | ACPI OEM | Battery | OS / Kernel | Status |
|---|---|---|---|---|---|
| Toshiba Satellite C55Dt-A | Insyde 1.60 | `TOSINV` / `TsbOdm` | `PA5109U-1BRS` | AlmaLinux 9.9 (`5.14.0`) | Verified (`BLFM=1` switches `BAT0` to `Not charging`) |

*(Pull requests adding verified models are welcome!)*

---

## Quick Start

### 1. Probe compatibility (strictly read-only)

```bash
sudo python3 src/toshiba_charge_limit.py probe
```

### 2. Preview writes without modifying hardware

```bash
sudo python3 src/toshiba_charge_limit.py eco --dry-run
```

### 3. Enable 80% hardware Eco Charge Mode

```bash
sudo python3 src/toshiba_charge_limit.py eco
```

### 4. Install permanently with `systemd`

```bash
sudo make enable
```

This installs `/usr/local/sbin/toshiba-charge-limit` and enables `toshiba-charge-limit.service` so Eco Charge Mode is enforced automatically on every boot.

To uninstall:

```bash
sudo make uninstall
```

---

## CLI Usage

```text
toshiba-charge-limit [global flags] <command>

Commands:
  probe                 Read-only DMI, ACPI, and EC compatibility check
  status                Read-only EC and sysfs BAT0 status
  eco | 80              Enable native Toshiba Eco Charge Mode (80% hardware limit)
  full | 100            Disable Eco Charge Mode (100% normal charging)
  charge-stop on|off    Toggle Peak Shift BCS0 bit (pause/resume charging while on AC)

Flags:
  --json                Output machine-readable JSON (useful for monitoring / Home Assistant)
  --dry-run             Show planned EC writes without modifying hardware
  --force               Send EC mailbox command even if BLFM already matches target state
  --bat BAT0            Linux power_supply battery name (default: BAT0)
  --ec-addr 0xFF800100  Override auto-detected WNBD physical address
  --unsafe-skip-checks  Bypass DMI/ACPI/EC guards (not recommended)
```

### Note on Initial 100% Battery State

If your battery is already at `100%` when you enable `eco`, the charger stops immediately (`BAT0/status` transitions from `Full` to `Not charging`), but the battery will remain near `98–100%` until discharged once. Unplug AC briefly until it drops below `~75%` and plug it back in — the EC will charge it up to `80%` and stop automatically.

---

## Technical Details (ACPI Reverse Engineering)

Disassembling `SSDT1` (`OEM ID: "TOSINV"`, `OEM Table ID: "TsbOdm"`) with `iasl -d` reveals a 256-byte `ByteAcc` `SystemMemory` region for the Winbond EC:

```asl
OperationRegion (WNBD, SystemMemory, 0xFF800100, 0x0100)
Field (WNBD, ByteAcc, Lock, Preserve)
{
    ...
    Offset (0x0D), , 3, BLFM, 1,   // Battery Life Mode (Eco Charge 80%)
    Offset (0x11), BCM1, 40,       // Battery model prefix (5 bytes)
    Offset (0x40), EC92, 8,        // bit 3: AC online
                   EC93, 8,
                   EC94, 8,        // bit 0: present, bit 4: charging
                   EC95, 8,        // bit 0: discharging
    Offset (0x4E), ECA4, 8,        // Battery capacity (%)
    Offset (0x6C), ECE2, 8,        // bit 6: Eco Charge supported
    Offset (0x76), BCM2, 64,       // Battery model suffix (8 bytes)
    Offset (0xA6), EWRB, 32,       // EC write mailbox (WRSM)
                   ERDB, 32,       // EC read mailbox (RDSM / CKSM)
    Offset (0xDB), FCBT, 1,        // Peak Shift: Force Battery
                   BCS0, 1,        // Peak Shift: Battery Charge Stop
                   BCSX, 1,        // Peak Shift: Battery Charge Stop X
}
```

### 1. Eco Charge Mode (`GRPA Case 0x0D / 0x0E`)

Enabling or disabling Eco Charge Mode performs two steps:

1. Set or clear `BLFM` (`WNBD + 0x0D`, bit 3).
2. Issue `WRSM(0x94, 0x05, 0x89, enable)` through the 32-bit `EWRB` mailbox (`WNBD + 0xA6`), packed as:
   ```text
   EWRB = (0x05 << 24) | (enable << 16) | (0x89 << 8) | 0x94
        = 0x05018994  (enable 80% Eco Charge)
        = 0x05008994  (disable / 100% normal)
   ```
   Because `WNBD` is declared `ByteAcc`, bytes are written in ascending order (`0xA6..0xA9`), triggering the EC when the non-zero channel byte (`0x05`) lands at `0xA9`. The EC clears `EWRB` to `0x00000000` and writes an acknowledgement (`0x05000000`) to `ERDB` (`0xAA`), which is then cleared back to `0` (matching ACPI `CKSM`).

### 2. Peak Shift Charge Stop (`GRPC Case 0x1E / 0x1F`)

`WNBD + 0xDB` bit 1 (`BCS0`) pauses battery charging while keeping the laptop powered from AC. This is exposed via `charge-stop on|off` for users who want custom threshold hysteresis via a cron/systemd timer.

---

## Running Tests

Unit tests use an in-memory mock EC and synthetic ACPI tables (no root required):

```bash
make test
```

---

## License

[MIT](LICENSE)
