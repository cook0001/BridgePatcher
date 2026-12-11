"""Unit tests for bridgepatcher.support.t2_preflight."""

from __future__ import annotations

from types import SimpleNamespace
import json
import subprocess
import unittest
from unittest import mock

from bridgepatcher.datasets import os_data
from bridgepatcher.support import t2_preflight, utilities


def _clean_t2_state(host_model: str = "Macmini8,1", **overrides) -> t2_preflight.T2HostState:
    base = {
        "host_model": host_model,
        "coprocessor_version": t2_preflight.T2_COPROCESSOR_VERSION,
        "secure_boot_policy": 0,
        "external_boot_allowed": True,
        "hardware_model": "J174AP",
        "bridge_build": "22P6105",
        "boot_rom_version": "22.16.15391.0.0,0",
        "bos_update_started": False,
        "ignition_failure_present": False,
        "failed_boot_policy": None,
        "failed_boot_volume_uuid": None,
        "activation_lock_present": False,
        "apple_vtd_attached": True,
        "wifi_firmware_staged": None,
    }
    base.update(overrides)
    return t2_preflight.T2HostState(**base)


class TestParseBridgeTrain(unittest.TestCase):
    def test_parses_build_and_boot_rom_formats(self) -> None:
        self.assertEqual(t2_preflight.parse_bridge_train("17P6610"), 17)
        self.assertEqual(t2_preflight.parse_bridge_train("22P6105"), 22)
        self.assertEqual(t2_preflight.parse_bridge_train("23P2048"), 23)
        self.assertEqual(t2_preflight.parse_bridge_train("24P6005"), 24)
        self.assertEqual(t2_preflight.parse_bridge_train("22.16.15391.0.0,0"), 22)
        self.assertEqual(t2_preflight.parse_bridge_train(None, "22.16.15391.0.0,0"), 22)
        self.assertEqual(t2_preflight.parse_bridge_train(None, "2075.140.4.0.0 (iBridge: 23.16.10306.0.0,0)"), 23)
        self.assertEqual(t2_preflight.parse_bridge_train(None, "24.16.16005.0.0,0"), 24)
        self.assertIsNone(t2_preflight.parse_bridge_train(None, None))
        self.assertIsNone(t2_preflight.parse_bridge_train("unknown", "none"))


class TestProbeSpIbridge(unittest.TestCase):
    def test_parses_json_fields(self) -> None:
        payload = {
            "SPiBridgeDataType": [
                {
                    "ibridge_build": "22P6105",
                    "ibridge_boot_rom_version": "22.16.15391.0.0,0",
                    "ibridge_external_boot": "ibridge_external_boot_disallowed",
                }
            ]
        }
        fake_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout=json.dumps(payload), stderr="")
        with mock.patch("bridgepatcher.support.t2_preflight.subprocess.run", return_value=fake_proc):
            build, rom, ext = t2_preflight._probe_sp_ibridge()
        self.assertEqual(build, "22P6105")
        self.assertEqual(rom, "22.16.15391.0.0,0")
        self.assertFalse(ext)


class TestEvaluateT2Preflight(unittest.TestCase):
    def test_not_applicable_for_non_t2_cross_model_or_t1(self) -> None:
        res_non_t2 = t2_preflight.evaluate_t2_preflight(_clean_t2_state("iMac19,1"), "iMac19,1")
        self.assertEqual(res_non_t2.status, "not_applicable")

        res_cross = t2_preflight.evaluate_t2_preflight(_clean_t2_state("Macmini8,1"), "MacBookPro15,1")
        self.assertEqual(res_cross.status, "not_applicable")

        res_t1 = t2_preflight.evaluate_t2_preflight(
            _clean_t2_state("Macmini8,1", coprocessor_version=0x10000), "Macmini8,1"
        )
        self.assertEqual(res_t1.status, "not_applicable")

    def test_clean_sequoia_22p_and_tahoe_23p_pass_without_warnings(self) -> None:
        for build, rom, train in (
            ("22P6105", "22.16.15391.0.0,0", 22),
            (None, "22.16.15391.0.0,0", 22),
            ("23P2048", "23.16.10306.0.0,0", 23),
        ):
            res = t2_preflight.evaluate_t2_preflight(
                _clean_t2_state("Macmini8,1", bridge_build=build, boot_rom_version=rom),
                "Macmini8,1",
            )
            self.assertEqual(res.status, "pass")
            self.assertEqual(res.blocks, [])
            self.assertEqual(res.warnings, [])
            self.assertEqual(res.bridge_train, train)

    def test_pre_22p_catalina_and_sonoma_bridgeos_blocks(self) -> None:
        for build, rom in (("17P6610", "17.16.16610.0.0,0"), (None, "21.16.6074.0.0,0")):
            res = t2_preflight.evaluate_t2_preflight(
                _clean_t2_state("MacBookAir9,1", bridge_build=build, boot_rom_version=rom, wifi_firmware_staged=True),
                "MacBookAir9,1",
            )
            self.assertEqual(res.status, "block")
            self.assertTrue(res.blocked)
            self.assertTrue(any("older than macOS 15 Sequoia" in b for b in res.blocks))

    def test_secure_boot_vtd_nvram_and_activation_lock_warn_without_blocking(self) -> None:
        state = _clean_t2_state(
            "MacBookPro15,1",
            secure_boot_policy=2,
            hardware_model="x86legacyap",
            bos_update_started=True,
            failed_boot_policy=1,
            apple_vtd_attached=False,
            activation_lock_present=True,
        )
        res = t2_preflight.evaluate_t2_preflight(state, "MacBookPro15,1")
        self.assertEqual(res.status, "warn")
        self.assertFalse(res.blocked)
        self.assertEqual(res.blocks, [])
        self.assertGreaterEqual(len(res.warnings), 6)
        summary = t2_preflight.format_preflight_summary(res)
        self.assertIn("Notes & warnings:", summary)
        self.assertNotIn("Required before continuing:", summary)

    def test_external_boot_disallowed_warns_when_no_security_set(self) -> None:
        state = _clean_t2_state("Macmini8,1", secure_boot_policy=0, external_boot_allowed=False)
        res = t2_preflight.evaluate_t2_preflight(state, "Macmini8,1")
        self.assertEqual(res.status, "warn")
        self.assertTrue(any("External boot is disallowed" in w for w in res.warnings))

    def test_ssv_safe_wifi_staging_warning_for_bcm4355_and_bcm4377b(self) -> None:
        for model, chip in (("MacBookAir8,2", "BCM4355"), ("MacBookAir9,1", "BCM4377b"), ("MacBookPro16,3", "BCM4377b")):
            unstaged = t2_preflight.evaluate_t2_preflight(
                _clean_t2_state(model, wifi_firmware_staged=False), model
            )
            self.assertEqual(unstaged.status, "warn")
            self.assertTrue(any(chip in w and "Stage T2 Wi-Fi Firmware" in w for w in unstaged.warnings))

            staged = t2_preflight.evaluate_t2_preflight(
                _clean_t2_state(model, wifi_firmware_staged=True), model
            )
            self.assertEqual(staged.status, "pass")
            self.assertEqual(staged.warnings, [])

    def test_tahoe_24p_bridgeos_passes_without_warnings(self) -> None:
        res = t2_preflight.evaluate_t2_preflight(
            _clean_t2_state("Macmini8,1", bridge_build="24P6005", boot_rom_version="24.16.16005.0.0,0"),
            "Macmini8,1",
        )
        self.assertEqual(res.status, "pass")
        self.assertEqual(res.blocks, [])
        self.assertEqual(res.warnings, [])
        self.assertEqual(res.bridge_train, 24)

    def test_unreadable_bridgeos_warning_suppression(self) -> None:
        state = _clean_t2_state("Macmini8,1", bridge_build=None, boot_rom_version=None)
        default_res = t2_preflight.evaluate_t2_preflight(state, "Macmini8,1")
        self.assertEqual(default_res.status, "warn")
        self.assertIsNone(default_res.bridge_train)
        self.assertTrue(any("SPiBridgeDataType" in w for w in default_res.warnings))

        suppressed_res = t2_preflight.evaluate_t2_preflight(
            state, "Macmini8,1", include_unreadable_bridge_warning=False
        )
        self.assertEqual(suppressed_res.status, "pass")
        self.assertIsNone(suppressed_res.bridge_train)
        self.assertEqual(suppressed_res.warnings, [])

        with_other_warning = t2_preflight.evaluate_t2_preflight(
            _clean_t2_state("Macmini8,1", bridge_build=None, boot_rom_version=None, secure_boot_policy=2),
            "Macmini8,1",
            include_unreadable_bridge_warning=False,
        )
        self.assertEqual(with_other_warning.status, "warn")
        self.assertFalse(any("SPiBridgeDataType" in w for w in with_other_warning.warnings))
        self.assertTrue(any("Full Security" in w for w in with_other_warning.warnings))

    def test_hackintosh_host_skips_preflight_and_probe(self) -> None:
        eval_res = t2_preflight.evaluate_t2_preflight(
            _clean_t2_state("Macmini8,1", bridge_build="21P6074"),
            "Macmini8,1",
            host_is_hackintosh=True,
        )
        self.assertEqual(eval_res.status, "not_applicable")

        with mock.patch("bridgepatcher.support.t2_preflight.probe_t2_host_state") as probe_mock:
            run_res = t2_preflight.run_t2_preflight("Macmini8,1", "Macmini8,1", host_is_hackintosh=True)
        self.assertEqual(run_res.status, "not_applicable")
        probe_mock.assert_not_called()


class TestOutdatedHostOsWarningT2Dedupe(unittest.TestCase):
    def test_include_t2_bridgeos_note_controls_t2_paragraph(self) -> None:
        fake_constants = SimpleNamespace(
            host_is_hackintosh=False,
            computer=SimpleNamespace(real_model="MacBookPro15,1"),
            custom_model=None,
            detected_os=os_data.os_data.sonoma,
        )
        with_note, link_with = utilities.outdated_host_os_warning(fake_constants)
        self.assertIn("macOS Sonoma 14", with_note)
        self.assertIn("macOS Sequoia 15", with_note)
        self.assertIn("update T2 bridgeOS firmware", with_note)
        self.assertEqual(link_with, os_data.app_store_installer_links[os_data.os_data.sequoia])

        without_note, link_without = utilities.outdated_host_os_warning(
            fake_constants, include_t2_bridgeos_note=False
        )
        self.assertIn("macOS Sonoma 14", without_note)
        self.assertIn("macOS Sequoia 15", without_note)
        self.assertNotIn("update T2 bridgeOS firmware", without_note)
        self.assertNotIn("SPiBridgeDataType", without_note)
        self.assertEqual(link_without, link_with)


if __name__ == "__main__":
    unittest.main()
