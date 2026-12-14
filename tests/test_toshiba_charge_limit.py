import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import toshiba_charge_limit as tcl


def make_fake_ec(
    model: bytes = b"PA5109U-1BRS\x00",
    capacity: int = 98,
    ac: bool = True,
    present: bool = True,
    charging: bool = False,
    blfm: bool = False,
    eco_supported: bool = True,
    bcs0: bool = False,
    auto_ack: bool = True,
) -> tcl.BufferEC:
    buf = bytearray(0x100)
    buf[0x11:0x16] = model[:5].ljust(5, b"\x00")
    buf[0x76:0x7E] = model[5:13].ljust(8, b"\x00")
    buf[tcl.REG_ECA4] = capacity
    buf[tcl.REG_EC92] = 0xA9 if ac else 0xA1
    buf[tcl.REG_EC94] = (1 if present else 0) | ((1 << 4) if charging else 0)
    buf[tcl.REG_EC95] = 0x10
    buf[tcl.REG_BLFM] = 0x0F if blfm else 0x07
    buf[tcl.REG_ECE2] = 0xC1 if eco_supported else 0x81
    buf[tcl.REG_PEAK] = 0x02 if bcs0 else 0x00

    ec = tcl.BufferEC(bytes(buf))
    if auto_ack:

        def _ack(mem: tcl.BufferEC, cmd: int) -> None:
            # Simulate EC consuming EWRB and writing 0x05000000 to ERDB
            chan = (cmd >> 24) & 0xFF
            struct.pack_into("<I", mem.buf, tcl.REG_EWRB, 0)
            struct.pack_into("<I", mem.buf, tcl.REG_ERDB, chan << 24)

        ec.on_ewrb_write = _ack
    return ec


def make_fake_acpi_table(
    sig: bytes = b"SSDT",
    oem_id: bytes = b"TOSINV",
    oem_table_id: bytes = b"TsbOdm  ",
    body: bytes = b"",
) -> bytes:
    header = bytearray(36)
    header[0:4] = sig
    struct.pack_into("<I", header, 4, 36 + len(body))
    header[10:16] = oem_id.ljust(6, b" ")[:6]
    header[16:24] = oem_table_id.ljust(8, b" ")[:8]
    return bytes(header) + body


class TestAcpiParsing(unittest.TestCase):
    def test_parse_wnbd_opregion_dword_word(self):
        # OperationRegion (WNBD, SystemMemory, 0xFF800100, 0x0100)
        aml = b"\x00\x01\x5b\x80WNBD\x00\x0c\x00\x01\x80\xff\x0b\x00\x01\xff"
        self.assertEqual(tcl.parse_wnbd_opregion(aml), (0xFF800100, 0x0100))

    def test_parse_wnbd_opregion_missing(self):
        self.assertIsNone(tcl.parse_wnbd_opregion(b"\x5b\x80EC0_\x03\x00\x0a\xff"))

    def test_discover_acpi_wnbd(self):
        body = b"\x10\x20\x5b\x80WNBD\x00\x0c\x00\x01\x80\xff\x0b\x00\x01"
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "DSDT"), "wb") as f:
                f.write(make_fake_acpi_table(b"DSDT", b"TOSINV", b"TOSINV00"))
            with open(os.path.join(d, "SSDT1"), "wb") as f:
                f.write(make_fake_acpi_table(b"SSDT", b"TOSINV", b"TsbOdm  ", body))

            res = tcl.discover_acpi_wnbd(d)
            self.assertEqual(res.tables_checked, 2)
            self.assertTrue(res.tosinv_found)
            self.assertTrue(res.tsbodm_found)
            self.assertEqual(res.wnbd_table, "SSDT1")
            self.assertEqual(res.wnbd_phys, 0xFF800100)
            self.assertEqual(res.wnbd_len, 0x0100)


class TestSafetyGuards(unittest.TestCase):
    def test_rejects_non_toshiba_dmi(self):
        dmi = tcl.DmiInfo(sys_vendor="LENOVO", product_name="ThinkPad T480")
        acpi = tcl.AcpiProbeResult(
            tosinv_found=True, tsbodm_found=True, wnbd_phys=0xFF800100, wnbd_len=0x100
        )
        with self.assertRaises(tcl.SafetyCheckError):
            tcl.resolve_ec_address(dmi, acpi, None, skip_checks=False)

    def test_rejects_missing_wnbd(self):
        dmi = tcl.DmiInfo(sys_vendor="TOSHIBA", product_name="Portege Z30")
        acpi = tcl.AcpiProbeResult(tables_checked=2, tosinv_found=False, tsbodm_found=False)
        with self.assertRaises(tcl.SafetyCheckError):
            tcl.resolve_ec_address(dmi, acpi, None, skip_checks=False)

    def test_accepts_valid_toshiba_tosinv(self):
        dmi = tcl.DmiInfo(sys_vendor="TOSHIBA", product_name="Satellite C55Dt-A")
        acpi = tcl.AcpiProbeResult(
            tables_checked=2,
            tosinv_found=True,
            tsbodm_found=True,
            wnbd_table="SSDT1",
            wnbd_phys=0xFF800100,
            wnbd_len=0x100,
        )
        self.assertEqual(
            tcl.resolve_ec_address(dmi, acpi, None, skip_checks=False),
            (0xFF800100, 0x100),
        )

    def test_verify_ec_rejects_model_mismatch(self):
        ec = make_fake_ec(model=b"PA5109U-1BRS\x00", capacity=80)
        ctrl = tcl.ToshibaECController(
            ec, sysfs_bat={"exists": True, "model_name": "OTHER-BAT", "capacity": 80}
        )
        with self.assertRaises(tcl.SafetyCheckError):
            ctrl.verify_ec()

    def test_verify_ec_rejects_capacity_mismatch(self):
        ec = make_fake_ec(model=b"PA5109U-1BRS\x00", capacity=80)
        ctrl = tcl.ToshibaECController(
            ec, sysfs_bat={"exists": True, "model_name": "PA5109U-1BRS", "capacity": 50}
        )
        with self.assertRaises(tcl.SafetyCheckError):
            ctrl.verify_ec()


class TestEcoChargeProtocol(unittest.TestCase):
    def setUp(self):
        self.sysfs = {
            "exists": True,
            "model_name": "PA5109U-1BRS",
            "capacity": 98,
            "status": "Full",
        }

    def test_enable_eco_writes_blfm_and_wrsm_byteacc(self):
        ec = make_fake_ec(capacity=98, blfm=False)
        ctrl = tcl.ToshibaECController(ec, sysfs_bat=self.sysfs, sleep_fn=lambda _: None)

        res = ctrl.set_eco_mode(enable=True)
        self.assertTrue(res["changed"])
        self.assertEqual(res["ec_ack"], "0x05000000")
        self.assertTrue(res["status"]["eco_enabled"])
        self.assertEqual(ec.read8(tcl.REG_BLFM), 0x0F)
        self.assertEqual(ec.read32(tcl.REG_EWRB), 0)
        self.assertEqual(ec.read32(tcl.REG_ERDB), 0)

        # Verify ByteAcc LSB->MSB order for EWRB = 0x05018994
        ewrb_writes = [(off, val) for off, val in ec.writes if tcl.REG_EWRB <= off < tcl.REG_EWRB + 4]
        self.assertEqual(
            ewrb_writes,
            [(0xA6, 0x94), (0xA7, 0x89), (0xA8, 0x01), (0xA9, 0x05)],
        )

    def test_disable_eco_writes_wrsm_zero(self):
        ec = make_fake_ec(capacity=98, blfm=True)
        ctrl = tcl.ToshibaECController(ec, sysfs_bat=self.sysfs, sleep_fn=lambda _: None)

        res = ctrl.set_eco_mode(enable=False)
        self.assertTrue(res["changed"])
        self.assertFalse(res["status"]["eco_enabled"])
        self.assertEqual(ec.read8(tcl.REG_BLFM), 0x07)

        ewrb_writes = [(off, val) for off, val in ec.writes if tcl.REG_EWRB <= off < tcl.REG_EWRB + 4]
        self.assertEqual(
            ewrb_writes,
            [(0xA6, 0x94), (0xA7, 0x89), (0xA8, 0x00), (0xA9, 0x05)],
        )

    def test_idempotent_without_force(self):
        ec = make_fake_ec(capacity=98, blfm=True)
        ctrl = tcl.ToshibaECController(ec, sysfs_bat=self.sysfs, sleep_fn=lambda _: None)

        res = ctrl.set_eco_mode(enable=True, force=False)
        self.assertFalse(res["changed"])
        self.assertEqual(ec.writes, [])

    def test_dry_run_makes_no_writes(self):
        ec = make_fake_ec(capacity=98, blfm=False)
        ctrl = tcl.ToshibaECController(ec, sysfs_bat=self.sysfs, sleep_fn=lambda _: None)

        res = ctrl.set_eco_mode(enable=True, dry_run=True)
        self.assertTrue(res["dry_run"])
        self.assertFalse(res["changed"])
        self.assertEqual(ec.writes, [])
        self.assertEqual(res["planned_writes"]["ewrb_0xa6"], "0x05018994")

    def test_unsupported_ece2_refuses_write(self):
        ec = make_fake_ec(capacity=98, eco_supported=False)
        ctrl = tcl.ToshibaECController(ec, sysfs_bat=self.sysfs, sleep_fn=lambda _: None)

        with self.assertRaises(tcl.SafetyCheckError):
            ctrl.set_eco_mode(enable=True)
        self.assertEqual(ec.writes, [])

    def test_ec_timeout_raises_error(self):
        ec = make_fake_ec(capacity=98, blfm=False, auto_ack=False)
        ctrl = tcl.ToshibaECController(ec, sysfs_bat=self.sysfs, sleep_fn=lambda _: None)

        with self.assertRaises(tcl.ECCommandError):
            ctrl.set_eco_mode(enable=True)

    def test_charge_stop_bcs0_toggle(self):
        ec = make_fake_ec(capacity=98, bcs0=False)
        ctrl = tcl.ToshibaECController(ec, sysfs_bat=self.sysfs, sleep_fn=lambda _: None)

        res_on = ctrl.set_charge_stop(stop=True)
        self.assertTrue(res_on["changed"])
        self.assertTrue(res_on["status"]["charge_stop"])
        self.assertEqual(ec.read8(tcl.REG_PEAK), 0x02)

        res_off = ctrl.set_charge_stop(stop=False)
        self.assertTrue(res_off["changed"])
        self.assertFalse(res_off["status"]["charge_stop"])
        self.assertEqual(ec.read8(tcl.REG_PEAK), 0x00)


if __name__ == "__main__":
    unittest.main()
