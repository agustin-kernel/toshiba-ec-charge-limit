#!/usr/bin/env python3
"""
toshiba-ec-charge-limit: Hardware battery charge limiter for Toshiba/Inventec ODM
laptops (TOSINV / TsbOdm) via Winbond EC shared RAM (WNBD).

Controls two firmware mechanisms documented in the Toshiba ACPI SSDT1 (TsbOdm):
  1. Eco Charge Mode (BLFM, 80% hardware limit):
       WNBD + 0x0D bit 3 + EC mailbox WRSM(0x94, 0x05, 0x89, 1/0) via EWRB (0xA6)
  2. Peak Shift Charge Stop (BCS0, stop charging while on AC):
       WNBD + 0xDB bit 1

Zero external dependencies (Python 3.8+ standard library only).
"""

from __future__ import annotations

import argparse
import glob
import json
import mmap
import os
import struct
import sys
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple

__version__ = "1.0.0"

PAGE_SIZE = 4096
DEFAULT_WNBD_PHYS = 0xFF800100
DEFAULT_WNBD_LEN = 0x100

ACPI_TABLES_DIR = "/sys/firmware/acpi/tables"
DMI_DIR = "/sys/class/dmi/id"
POWER_SUPPLY_DIR = "/sys/class/power_supply"
LOCKDOWN_PATH = "/sys/kernel/security/lockdown"

# WNBD EC RAM offsets (from ACPI SSDT1 TOSINV/TsbOdm)
REG_BLFM = 0x0D        # bit 3: Battery Life Mode (Eco Charge 80%)
REG_BCM1 = 0x11        # 5 bytes: Battery model prefix
REG_EC92 = 0x40        # bit 3: AC adapter online
REG_EC94 = 0x42        # bit 0: battery present, bit 4: charging
REG_EC95 = 0x43        # bit 0: discharging
REG_ECA4 = 0x4E        # 8-bit: battery charge percentage (0..100)
REG_ECE2 = 0x6C        # bit 6: Eco Charge Mode supported flag
REG_BCM2 = 0x76        # 8 bytes: Battery model suffix
REG_EWRB = 0xA6        # 32-bit LE: EC write mailbox (WRSM)
REG_ERDB = 0xAA        # 32-bit LE: EC read mailbox (RDSM / CKSM)
REG_PEAK = 0xDB        # bit 0: FCBT, bit 1: BCS0, bit 2: BCSX

# WRSM(0x94, 0x05, 0x89, enable) packed into 32-bit EWRB
WRSM_CMD_ECO = 0x94
WRSM_CHAN_ECO = 0x05
WRSM_SUB_ECO = 0x89


class SafetyCheckError(RuntimeError):
    """Raised when hardware/DMI/ACPI/EC verification fails."""


class ECCommandError(RuntimeError):
    """Raised when the Embedded Controller mailbox fails or times out."""


@dataclass
class DmiInfo:
    sys_vendor: str = ""
    product_name: str = ""
    product_family: str = ""
    bios_vendor: str = ""
    bios_version: str = ""


@dataclass
class AcpiProbeResult:
    tables_checked: int = 0
    permission_error: bool = False
    tosinv_found: bool = False
    tsbodm_found: bool = False
    wnbd_table: Optional[str] = None
    wnbd_phys: Optional[int] = None
    wnbd_len: Optional[int] = None


def _read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return ""


def read_dmi(dmi_dir: str = DMI_DIR) -> DmiInfo:
    return DmiInfo(
        sys_vendor=_read_text(os.path.join(dmi_dir, "sys_vendor")),
        product_name=_read_text(os.path.join(dmi_dir, "product_name")),
        product_family=_read_text(os.path.join(dmi_dir, "product_family")),
        bios_vendor=_read_text(os.path.join(dmi_dir, "bios_vendor")),
        bios_version=_read_text(os.path.join(dmi_dir, "bios_version")),
    )


def read_kernel_lockdown(lockdown_path: str = LOCKDOWN_PATH) -> str:
    return _read_text(lockdown_path) or "unknown"


def read_sysfs_battery(
    power_supply_dir: str = POWER_SUPPLY_DIR, bat: str = "BAT0"
) -> Dict[str, Any]:
    bat_dir = os.path.join(power_supply_dir, bat)
    info: Dict[str, Any] = {"name": bat, "exists": os.path.isdir(bat_dir)}
    if not info["exists"]:
        return info

    for key in (
        "capacity",
        "status",
        "model_name",
        "energy_now",
        "energy_full",
        "energy_full_design",
    ):
        val = _read_text(os.path.join(bat_dir, key))
        if val != "":
            info[key] = int(val) if val.isdigit() else val

    if isinstance(info.get("energy_full"), int) and isinstance(
        info.get("energy_full_design"), int
    ):
        if info["energy_full_design"] > 0:
            info["health_pct"] = round(
                100.0 * info["energy_full"] / info["energy_full_design"], 1
            )
    return info


def parse_acpi_table_header(data: bytes) -> Optional[Dict[str, str]]:
    """Parse standard 36-byte ACPI SDT header."""
    if len(data) < 36:
        return None
    sig = data[0:4].decode("ascii", errors="replace")
    oem_id = data[10:16].rstrip(b" \x00").decode("ascii", errors="replace")
    oem_table_id = data[16:24].rstrip(b" \x00").decode("ascii", errors="replace")
    return {
        "signature": sig,
        "oem_id": oem_id,
        "oem_table_id": oem_table_id,
    }


def _parse_aml_int(aml: bytes, pos: int) -> Optional[Tuple[int, int]]:
    """Parse a constant AML integer (Zero/One/Byte/Word/DWord/QWord)."""
    if pos >= len(aml):
        return None
    op = aml[pos]
    if op == 0x00:
        return 0, pos + 1
    if op == 0x01:
        return 1, pos + 1
    if op == 0x0A and pos + 2 <= len(aml):
        return aml[pos + 1], pos + 2
    if op == 0x0B and pos + 3 <= len(aml):
        return struct.unpack_from("<H", aml, pos + 1)[0], pos + 3
    if op == 0x0C and pos + 5 <= len(aml):
        return struct.unpack_from("<I", aml, pos + 1)[0], pos + 5
    if op == 0x0E and pos + 9 <= len(aml):
        return struct.unpack_from("<Q", aml, pos + 1)[0], pos + 9
    return None


def parse_wnbd_opregion(aml: bytes) -> Optional[Tuple[int, int]]:
    """
    Locate `OperationRegion (WNBD, SystemMemory, <addr>, <len>)` in raw AML bytes.

    AML encoding:
      5B 80              OpRegionOp
      57 4E 42 44        NameSeg "WNBD"
      00                 RegionSpace = SystemMemory
      <int>              RegionOffset (physical base address)
      <int>              RegionLen
    """
    marker = b"\x5b\x80WNBD\x00"
    start = 0
    while True:
        idx = aml.find(marker, start)
        if idx == -1:
            return None
        pos = idx + len(marker)
        off_res = _parse_aml_int(aml, pos)
        if off_res is not None:
            addr, next_pos = off_res
            len_res = _parse_aml_int(aml, next_pos)
            if len_res is not None:
                length, _ = len_res
                if addr != 0 and length >= 0xE0:
                    return addr, length
        start = idx + 1


def discover_acpi_wnbd(acpi_dir: str = ACPI_TABLES_DIR) -> AcpiProbeResult:
    """Inspect DSDT and SSDT* tables to confirm TOSINV/TsbOdm and locate WNBD."""
    result = AcpiProbeResult()
    if not os.path.isdir(acpi_dir):
        return result

    candidates = []
    dsdt_path = os.path.join(acpi_dir, "DSDT")
    if os.path.isfile(dsdt_path):
        candidates.append(dsdt_path)
    candidates.extend(sorted(glob.glob(os.path.join(acpi_dir, "SSDT*"))))

    for path in candidates:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as f:
                data = f.read()
        except PermissionError:
            result.permission_error = True
            continue
        except OSError:
            continue

        result.tables_checked += 1
        hdr = parse_acpi_table_header(data)
        if not hdr:
            continue

        if hdr["oem_id"] == "TOSINV":
            result.tosinv_found = True
        if hdr["oem_table_id"] == "TsbOdm":
            result.tsbodm_found = True

        wnbd = parse_wnbd_opregion(data)
        if wnbd is not None:
            result.wnbd_table = os.path.basename(path)
            result.wnbd_phys, result.wnbd_len = wnbd

    return result


class ECMemory:
    """Abstract interface for Winbond EC shared RAM access."""

    def read8(self, offset: int) -> int:
        raise NotImplementedError

    def write8(self, offset: int, value: int) -> None:
        raise NotImplementedError

    def read_bytes(self, offset: int, length: int) -> bytes:
        return bytes(self.read8(offset + i) for i in range(length))

    def read32(self, offset: int) -> int:
        return struct.unpack("<I", self.read_bytes(offset, 4))[0]

    def write32_byteacc(self, offset: int, value: int) -> None:
        # Match ACPI `Field (WNBD, ByteAcc, Lock, Preserve)` LSB -> MSB write order
        for i in range(4):
            self.write8(offset + i, (value >> (8 * i)) & 0xFF)

    def close(self) -> None:
        pass

    def __enter__(self) -> "ECMemory":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class DevMemEC(ECMemory):
    """Real `/dev/mem` MMIO backend for WNBD EC RAM."""

    def __init__(
        self,
        phys_addr: int = DEFAULT_WNBD_PHYS,
        length: int = DEFAULT_WNBD_LEN,
        writable: bool = False,
        dev_path: str = "/dev/mem",
    ) -> None:
        self.phys_addr = phys_addr
        self.length = length
        self.writable = writable

        base = phys_addr & ~(PAGE_SIZE - 1)
        self._page_off = phys_addr - base
        map_len = ((self._page_off + length + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE

        flags = (os.O_RDWR if writable else os.O_RDONLY) | os.O_SYNC
        prot = (mmap.PROT_READ | mmap.PROT_WRITE) if writable else mmap.PROT_READ
        self._fd = os.open(dev_path, flags)
        try:
            self._mm = mmap.mmap(self._fd, map_len, mmap.MAP_SHARED, prot, offset=base)
        except Exception:
            os.close(self._fd)
            raise

    def read8(self, offset: int) -> int:
        if not (0 <= offset < self.length):
            raise IndexError(f"EC offset out of range: 0x{offset:02x}")
        return self._mm[self._page_off + offset]

    def write8(self, offset: int, value: int) -> None:
        if not self.writable:
            raise PermissionError("EC opened read-only")
        if not (0 <= offset < self.length):
            raise IndexError(f"EC offset out of range: 0x{offset:02x}")
        self._mm[self._page_off + offset] = value & 0xFF

    def close(self) -> None:
        if getattr(self, "_mm", None) is not None:
            self._mm.close()
            self._mm = None
        if getattr(self, "_fd", None) is not None:
            os.close(self._fd)
            self._fd = None


class BufferEC(ECMemory):
    """In-memory EC backend for testing."""

    def __init__(self, initial: Optional[bytes] = None, size: int = DEFAULT_WNBD_LEN):
        self.buf = bytearray(size)
        if initial:
            self.buf[: len(initial)] = initial[:size]
        self.writes: List[Tuple[int, int]] = []
        self.on_ewrb_write = None

    def read8(self, offset: int) -> int:
        return self.buf[offset]

    def write8(self, offset: int, value: int) -> None:
        v = value & 0xFF
        self.buf[offset] = v
        self.writes.append((offset, v))
        if offset == REG_EWRB + 3 and v != 0 and self.on_ewrb_write is not None:
            cmd = self.read32(REG_EWRB)
            self.on_ewrb_write(self, cmd)


def pack_wrsm_eco_cmd(enable: bool) -> int:
    """Pack ACPI WRSM(0x94, 0x05, 0x89, 1/0) into the 32-bit EWRB word."""
    return (
        (WRSM_CHAN_ECO << 24)
        | ((1 if enable else 0) << 16)
        | (WRSM_SUB_ECO << 8)
        | WRSM_CMD_ECO
    )


class ToshibaECController:
    """High-level controller for Toshiba Winbond EC battery charge modes."""

    def __init__(
        self,
        ec: ECMemory,
        sysfs_bat: Optional[Dict[str, Any]] = None,
        sleep_fn=time.sleep,
    ) -> None:
        self.ec = ec
        self.sysfs_bat = sysfs_bat or {}
        self._sleep = sleep_fn

    def read_battery_model(self) -> str:
        raw = self.ec.read_bytes(REG_BCM1, 5) + self.ec.read_bytes(REG_BCM2, 8)
        return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()

    def read_status(self) -> Dict[str, Any]:
        model = self.read_battery_model()
        cap = self.ec.read8(REG_ECA4)
        ec92 = self.ec.read8(REG_EC92)
        ec94 = self.ec.read8(REG_EC94)
        ec95 = self.ec.read8(REG_EC95)
        reg0d = self.ec.read8(REG_BLFM)
        ece2 = self.ec.read8(REG_ECE2)
        ewrb = self.ec.read32(REG_EWRB)
        erdb = self.ec.read32(REG_ERDB)
        regdb = self.ec.read8(REG_PEAK)

        return {
            "battery_model": model,
            "ec_capacity": cap,
            "ac_online": bool((ec92 >> 3) & 1),
            "battery_present": bool(ec94 & 1),
            "charging": bool((ec94 >> 4) & 1),
            "discharging": bool(ec95 & 1),
            "eco_supported": bool((ece2 >> 6) & 1),
            "eco_enabled": bool((reg0d >> 3) & 1),
            "charge_stop": bool((regdb >> 1) & 1),
            "force_battery": bool(regdb & 1),
            "bcsx": bool((regdb >> 2) & 1),
            "ewrb": ewrb,
            "erdb": erdb,
            "raw_registers": {
                "0x0d": reg0d,
                "0x40": ec92,
                "0x42": ec94,
                "0x43": ec95,
                "0x4e": cap,
                "0x6c": ece2,
                "0xdb": regdb,
            },
            "sysfs": self.sysfs_bat,
        }

    def verify_ec(self) -> Dict[str, Any]:
        """Cross-check EC RAM against expected bounds and Linux sysfs BAT0."""
        st = self.read_status()
        if not (0 <= st["ec_capacity"] <= 100):
            raise SafetyCheckError(
                f"EC capacity out of range ({st['ec_capacity']}); refusing to write."
            )
        if not st["battery_present"]:
            raise SafetyCheckError("EC reports no battery present (EC94 bit 0 == 0).")

        sysfs_model = str(self.sysfs_bat.get("model_name", "")).strip()
        if sysfs_model and st["battery_model"] != sysfs_model:
            raise SafetyCheckError(
                f"Battery model mismatch: EC={st['battery_model']!r} vs sysfs={sysfs_model!r}."
            )
        if not sysfs_model and not st["battery_model"].isprintable():
            raise SafetyCheckError(
                f"EC battery model looks invalid: {st['battery_model']!r}."
            )

        sysfs_cap = self.sysfs_bat.get("capacity")
        if isinstance(sysfs_cap, int) and abs(st["ec_capacity"] - sysfs_cap) > 3:
            raise SafetyCheckError(
                f"Battery capacity mismatch: EC={st['ec_capacity']}% vs sysfs={sysfs_cap}%."
            )
        return st

    def set_eco_mode(
        self,
        enable: bool,
        force: bool = False,
        dry_run: bool = False,
        skip_checks: bool = False,
    ) -> Dict[str, Any]:
        st = self.read_status() if skip_checks else self.verify_ec()
        if not skip_checks and not st["eco_supported"]:
            raise SafetyCheckError(
                f"EC reports Eco Charge Mode unsupported (ECE2=0x{st['raw_registers']['0x6c']:02x}, bit 6 == 0)."
            )

        old_0d = self.ec.read8(REG_BLFM)
        new_0d = (old_0d | 0x08) if enable else (old_0d & ~0x08)
        cmd = pack_wrsm_eco_cmd(enable)

        if st["eco_enabled"] == enable and not force:
            return {
                "changed": False,
                "dry_run": dry_run,
                "target": "eco" if enable else "full",
                "message": f"Eco Charge Mode is already {'ON (80%)' if enable else 'OFF (100%)'}.",
                "status": st,
            }

        if dry_run:
            return {
                "changed": False,
                "dry_run": True,
                "target": "eco" if enable else "full",
                "planned_writes": {
                    "reg_0x0d": f"0x{old_0d:02x} -> 0x{new_0d:02x}",
                    "ewrb_0xa6": f"0x{cmd:08x}",
                },
                "status": st,
            }

        # 1. Update BLFM bit (offset 0x0D, bit 3)
        self.ec.write8(REG_BLFM, new_0d)

        # 2. Clear any stale ERDB response and wait for EWRB == 0
        if self.ec.read32(REG_ERDB) != 0:
            self.ec.write32_byteacc(REG_ERDB, 0)
        for _ in range(50):
            if self.ec.read32(REG_EWRB) == 0:
                break
            self._sleep(0.02)
        else:
            raise ECCommandError(
                f"EC mailbox EWRB stayed busy: 0x{self.ec.read32(REG_EWRB):08x}"
            )

        # 3. Issue WRSM(0x94, 0x05, 0x89, 1/0) via EWRB (ByteAcc LSB->MSB)
        self.ec.write32_byteacc(REG_EWRB, cmd)

        # 4. Wait for EC acknowledgement (EWRB -> 0, response in ERDB)
        erdb_resp = 0
        for _ in range(100):
            ewrb = self.ec.read32(REG_EWRB)
            erdb = self.ec.read32(REG_ERDB)
            if ewrb == 0 and erdb != 0:
                erdb_resp = erdb
                self.ec.write32_byteacc(REG_ERDB, 0)  # clear like ACPI CKSM
                break
            self._sleep(0.02)

        ewrb_after = self.ec.read32(REG_EWRB)
        if ewrb_after != 0:
            raise ECCommandError(
                f"EC did not acknowledge EWRB command (still 0x{ewrb_after:08x})."
            )

        return {
            "changed": True,
            "dry_run": False,
            "target": "eco" if enable else "full",
            "ec_ack": f"0x{erdb_resp:08x}",
            "status": self.read_status(),
        }

    def set_charge_stop(
        self,
        stop: bool,
        dry_run: bool = False,
        skip_checks: bool = False,
    ) -> Dict[str, Any]:
        st = self.read_status() if skip_checks else self.verify_ec()
        old_db = self.ec.read8(REG_PEAK)
        new_db = (old_db | 0x02) if stop else (old_db & ~0x02)

        if dry_run:
            return {
                "changed": False,
                "dry_run": True,
                "target": "charge-stop on" if stop else "charge-stop off",
                "planned_writes": {"reg_0xdb": f"0x{old_db:02x} -> 0x{new_db:02x}"},
                "status": st,
            }

        self.ec.write8(REG_PEAK, new_db)
        self._sleep(0.1)
        return {
            "changed": old_db != new_db,
            "dry_run": False,
            "target": "charge-stop on" if stop else "charge-stop off",
            "status": self.read_status(),
        }


def resolve_ec_address(
    dmi: DmiInfo,
    acpi: AcpiProbeResult,
    explicit_addr: Optional[int],
    skip_checks: bool,
) -> Tuple[int, int]:
    """Validate DMI/ACPI compatibility and return (wnbd_phys, wnbd_len)."""
    if not skip_checks:
        if "TOSHIBA" not in dmi.sys_vendor.upper():
            raise SafetyCheckError(
                f"Unsupported DMI sys_vendor={dmi.sys_vendor!r} (expected TOSHIBA). "
                "Use --unsafe-skip-checks only if you have verified your ACPI SSDT."
            )

    if explicit_addr is not None:
        return explicit_addr, DEFAULT_WNBD_LEN

    if acpi.wnbd_phys is not None and acpi.wnbd_len is not None:
        if not skip_checks and not (acpi.tosinv_found or acpi.tsbodm_found):
            raise SafetyCheckError(
                "Found WNBD OpRegion, but ACPI OEM ID is not TOSINV/TsbOdm. "
                "Verify your SSDT or pass --unsafe-skip-checks."
            )
        return acpi.wnbd_phys, acpi.wnbd_len

    if acpi.permission_error:
        raise SafetyCheckError(
            "Cannot read /sys/firmware/acpi/tables/ (permission denied). Run with sudo."
        )

    if skip_checks:
        return DEFAULT_WNBD_PHYS, DEFAULT_WNBD_LEN

    raise SafetyCheckError(
        "Could not locate TOSINV/TsbOdm WNBD OperationRegion in ACPI tables. "
        "This laptop does not appear to use the Toshiba/Inventec Winbond EC interface."
    )


def format_status_human(st: Dict[str, Any], phys_addr: int) -> str:
    sysfs = st.get("sysfs", {})
    sysfs_str = (
        f"{sysfs.get('capacity', '?')}% ({sysfs.get('status', '?')})"
        if sysfs.get("exists")
        else "unavailable"
    )
    health = f" | health={sysfs['health_pct']}%" if "health_pct" in sysfs else ""
    lines = [
        f"EC Region    : WNBD @ 0x{phys_addr:08x}",
        f"Battery      : {st['battery_model']} | EC={st['ec_capacity']}% | sysfs={sysfs_str}{health}",
        (
            f"Power state  : AC={int(st['ac_online'])}, present={int(st['battery_present'])}, "
            f"charging={int(st['charging'])}, discharging={int(st['discharging'])}"
        ),
        (
            f"Eco support  : ECE2=0x{st['raw_registers']['0x6c']:02x} "
            f"(supported={int(st['eco_supported'])})"
        ),
        (
            f"Eco Charge   : BLFM={int(st['eco_enabled'])} -> "
            f"{'80% limit ON' if st['eco_enabled'] else '100% normal'}"
        ),
        (
            f"Charge Stop  : BCS0={int(st['charge_stop'])} "
            f"(FCBT={int(st['force_battery'])}, BCSX={int(st['bcsx'])})"
        ),
    ]
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="toshiba-charge-limit",
        description=(
            "Hardware battery charge limiter for Toshiba/Inventec ODM laptops "
            "(TOSINV / TsbOdm) via Winbond EC shared RAM (WNBD)."
        ),
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument(
        "--bat",
        default="BAT0",
        help="Linux power_supply battery name (default: BAT0)",
    )
    p.add_argument(
        "--ec-addr",
        type=lambda s: int(s, 0),
        default=None,
        help="Override WNBD physical address (default: auto-detected from ACPI SSDT)",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON",
    )
    p.add_argument(
        "--unsafe-skip-checks",
        action="store_true",
        help="Bypass DMI/ACPI/EC safety checks (DANGEROUS on unverified hardware)",
    )

    sub = p.add_subparsers(dest="command")
    sub.add_parser("probe", help="Read-only hardware, DMI, ACPI, and EC compatibility check")
    sub.add_parser("status", help="Read-only EC and sysfs battery status")

    for name, hlp in (
        ("eco", "Enable native Toshiba Eco Charge Mode (80%% hardware limit)"),
        ("80", "Alias for 'eco'"),
        ("full", "Disable Eco Charge Mode (100%% normal charging)"),
        ("100", "Alias for 'full'"),
    ):
        sp = sub.add_parser(name, help=hlp)
        sp.add_argument(
            "--force",
            action="store_true",
            help="Send EC mailbox command even if BLFM already matches target state",
        )
        sp.add_argument(
            "--dry-run",
            action="store_true",
            help="Show planned EC writes without modifying hardware",
        )

    cs = sub.add_parser(
        "charge-stop",
        help="Toggle Peak Shift BCS0 bit (pause/resume charging while on AC)",
    )
    cs.add_argument("state", choices=("on", "off"))
    cs.add_argument(
        "--dry-run",
        action="store_true",
        help="Show planned EC writes without modifying hardware",
    )
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.command or "status"

    dmi = read_dmi()
    acpi = discover_acpi_wnbd()
    sysfs_bat = read_sysfs_battery(bat=args.bat)
    lockdown = read_kernel_lockdown()

    if cmd == "probe":
        report: Dict[str, Any] = {
            "dmi": asdict(dmi),
            "acpi": asdict(acpi),
            "lockdown": lockdown,
            "sysfs_battery": sysfs_bat,
            "compatible": False,
        }
        try:
            phys, length = resolve_ec_address(
                dmi, acpi, args.ec_addr, args.unsafe_skip_checks
            )
            with DevMemEC(phys, length, writable=False) as ec:
                ctrl = ToshibaECController(ec, sysfs_bat=sysfs_bat)
                st = ctrl.verify_ec()
                report["ec_status"] = st
                report["compatible"] = bool(st["eco_supported"])
        except (SafetyCheckError, PermissionError, OSError) as exc:
            report["probe_error"] = str(exc)

        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"DMI Vendor   : {dmi.sys_vendor or '(unknown)'}")
            print(f"DMI Product  : {dmi.product_name or '(unknown)'} (BIOS {dmi.bios_vendor} {dmi.bios_version})")
            print(f"Kernel Lock  : {lockdown}")
            print(
                f"ACPI Tables  : checked={acpi.tables_checked}, TOSINV={acpi.tosinv_found}, "
                f"TsbOdm={acpi.tsbodm_found}"
            )
            if acpi.wnbd_phys is not None:
                print(
                    f"ACPI WNBD    : 0x{acpi.wnbd_phys:08x} (len=0x{acpi.wnbd_len:x}, table={acpi.wnbd_table})"
                )
            else:
                print("ACPI WNBD    : not found")
            if "ec_status" in report:
                print(format_status_human(report["ec_status"], acpi.wnbd_phys or DEFAULT_WNBD_PHYS))
            if "probe_error" in report:
                print(f"Probe note   : {report['probe_error']}")
            print(f"Compatible   : {'YES' if report['compatible'] else 'NO'}")
        return 0 if report["compatible"] else 1

    try:
        phys, length = resolve_ec_address(
            dmi, acpi, args.ec_addr, args.unsafe_skip_checks
        )
        dry_run = bool(getattr(args, "dry_run", False))
        writable = cmd in ("eco", "80", "full", "100", "charge-stop") and not dry_run

        with DevMemEC(phys, length, writable=writable) as ec:
            ctrl = ToshibaECController(ec, sysfs_bat=sysfs_bat)

            if cmd == "status":
                st = ctrl.read_status()
                if args.json:
                    print(json.dumps({"ec_addr": hex(phys), **st}, indent=2))
                else:
                    print(format_status_human(st, phys))
                return 0

            if cmd in ("eco", "80", "full", "100"):
                enable = cmd in ("eco", "80")
                res = ctrl.set_eco_mode(
                    enable=enable,
                    force=args.force,
                    dry_run=dry_run,
                    skip_checks=args.unsafe_skip_checks,
                )
            elif cmd == "charge-stop":
                res = ctrl.set_charge_stop(
                    stop=(args.state == "on"),
                    dry_run=dry_run,
                    skip_checks=args.unsafe_skip_checks,
                )
            else:
                parser.error(f"Unknown command: {cmd}")
                return 2

            if args.json:
                print(json.dumps(res, indent=2))
            else:
                if res.get("dry_run"):
                    print(f"[DRY-RUN] Target: {res['target']}")
                    for k, v in res.get("planned_writes", {}).items():
                        print(f"  would write {k}: {v}")
                elif res.get("changed"):
                    ack = f" (EC ack={res['ec_ack']})" if "ec_ack" in res else ""
                    print(f"Applied {res['target']}{ack}.")
                else:
                    print(res.get("message", f"No changes needed ({res['target']})."))
                print(format_status_human(res["status"], phys))
            return 0

    except PermissionError as exc:
        print(f"Permission error: {exc}. Run with sudo / root privileges.", file=sys.stderr)
        return 1
    except (SafetyCheckError, ECCommandError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
