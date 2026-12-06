"""
security.py: Class for handling macOS Security Patches, invocation from build.py
"""

import logging
import binascii
import sys

from . import support
from .. import constants
from ..support import utilities
from ..detections import device_probe
from ..datasets import (
    model_array,
    smbios_data,
    os_data
)

# T2 Mac models that use Intel UHD 630 and require connector-less
# ig-platform-id injection to avoid APFS volume group race condition
# on macOS Tahoe and later. (Coffee Lake GT2)
_T2_UHD630_MODELS = {
    "MacBookPro15,1",  # 15-inch 2018 Intel UHD Graphics 630 + AMD Radeon Pro 555X
    "MacBookPro15,3",  # 15-inch 2019 Intel UHD Graphics 630 + AMD Radeon Pro Vega 16/20
    "MacBookPro16,1",  # 16-inch 2019, Intel UHD Graphics 630 + AMD Radeon Pro 5300M
    "MacBookPro16,4",  # 16-inch 2019 CTO, Intel UHD Graphics 630 + AMD Radeon Pro 5600M
    "Macmini8,1",      # Mac mini 2018 (Intel UHD Graphics 630)
}

# T2 Mac models with Intel Iris Plus Graphics (U-Series)
# Required for logic isolation (iGPU-only).
_T2_IRIS_PLUS_MODELS = {
    "MacBookPro15,2",  # 13-inch 2018 (4 TB3) - Intel Iris Plus Graphics 655
    "MacBookPro15,4",  # 13-inch 2019 (2 TB3) - Intel Iris Plus Graphics 645
}

# T2 Mac models that use Intel UHD 617 / Ice Lake LP and require graphics injection for stability
_T2_LOW_POWER_MODELS = {
    "MacBookAir8,1",   # Air 2018, Intel UHD Graphics 617
    "MacBookAir8,2",   # Air 2019, Intel UHD Graphics 617
    "MacBookAir9,1",   # Air 2020 Intel, Intel Iris Plus
    "MacBookPro16,3",  # 13-inch 2020 (2 TB3), Intel Iris Plus Graphics 645
}

# T2 Mac models that do not have an Intel iGPU, or where iGPU injection is not required/recommended.
_T2_NO_IGPU_MODELS = {
    "iMacPro1,1",      # iMac Pro 2017
}

# T2 Macs macOS Tahoe supports natively.
_TAHOE_NATIVE_T2_MODELS = ("MacBookPro16,1", "MacBookPro16,2", "MacBookPro16,4", "iMac20,1", "iMac20,2", "MacPro7,1")

# T2 Macs whose own firmware already gives the Intel iGPU AAPL,ig-platform-id/device-id values
# macOS Tahoe's Coffee Lake framebuffer handles, so they get no framebuffer DeviceProperties:
# - Macmini8,1: reports device-id 0x3E9B / AAPL,ig-platform-id 0x3E9B0007 natively.
# - MacBookPro15,1 / 15,3: Tahoe's AppleIntelCFLGraphicsFramebuffer handles their native
#   0x3E9B0009 eDP platform-id; injecting connector-less 0x3E9B0006 + con0-type=0 turns off
#   display outputs and stalls WindowServer at the Apple logo.
# - Models Tahoe supports natively boot with their firmware's values. The "connector-less"
#   platform-id injected for MacBookPro16,1/16,4 turned off the iGPU's display outputs.
_T2_NATIVE_FRAMEBUFFER_MODELS = {"Macmini8,1", "MacBookPro15,1", "MacBookPro15,3"} | set(_TAHOE_NATIVE_T2_MODELS)


def is_unsupported_t2_mac(model: str) -> bool:
    """
    True if `model` is a T2 Mac that Apple does not support on macOS Tahoe
    (e.g. Macmini8,1, MacBookPro16,3, iMacPro1,1). Such models only ever use
    BridgePatcher to run Tahoe and newer, so they must always be treated as a Tahoe target,
    regardless of which macOS the build host is currently running.

    Indexes smbios_dictionary directly on purpose: every model in T2Macs must have
    an entry, and a missing one should fail loudly instead of being silently
    classified as "natively supported".
    """
    if model not in model_array.T2Macs:
        return False
    return smbios_data.smbios_dictionary[model]["Max OS Supported"] < os_data.os_data.tahoe


class BuildSecurity:
    """
    Build Library for Security Patch Support
    Invoke from build.py
    """

    def __init__(self, model: str, global_constants: constants.Constants, config: dict) -> None:
        self.model: str = model
        self.config: dict = config
        self.constants: constants.Constants = global_constants
        self.computer: device_probe.Computer = self.constants.computer

        # ── Global Hardware & OS Targets Scopes ───────────────────────
        # Tahoe target detection.
        # detected_os is the macOS the build host is running, not the build target, so an
        # unsupported T2 Mac building from native Sequoia must be caught via the model.
        self.is_tahoe_target: bool = (
            self.constants.detected_os >= os_data.os_data.tahoe
            or is_unsupported_t2_mac(self.model)
        )
        self.is_ice_lake: bool = (self.model == "MacBookAir9,1")

        self._build()

    # ------------------------------------------------------------------
    # NVRAM helpers
    # ------------------------------------------------------------------

    def _read_nvram_string(self, uuid: str, key: str) -> str:
        """Utility helper to read an existing NVRAM string safely."""
        if uuid in self.config.get("NVRAM", {}).get("Add", {}):
            return self.config["NVRAM"]["Add"][uuid].get(key, "")
        return ""

    def _update_nvram_string(self, uuid: str, key: str, value: str) -> None:
        """
        Merges boot-arg tokens into an NVRAM string variable. Flags are only
        added once; key=value tokens replace an existing token with the same key.
        """
        if "NVRAM" not in self.config:
            self.config["NVRAM"] = {"Add": {}}
        if "Add" not in self.config["NVRAM"]:
            self.config["NVRAM"]["Add"] = {}
        if uuid not in self.config["NVRAM"]["Add"]:
            self.config["NVRAM"]["Add"][uuid] = {}

        current_value = self.config["NVRAM"]["Add"][uuid].get(key, "")
        merged = utilities.merge_boot_args(current_value, value)
        if merged or key in self.config["NVRAM"]["Add"][uuid]:
            self.config["NVRAM"]["Add"][uuid][key] = merged

    def _set_nvram_value(self, uuid: str, key: str, value: any, overwrite: bool = False) -> None:
        """
        Sets an NVRAM variable. If overwrite is False, only sets if the
        key is absent.
        """
        if "NVRAM" not in self.config:
            self.config["NVRAM"] = {"Add": {}}
        if "Add" not in self.config["NVRAM"]:
            self.config["NVRAM"]["Add"] = {}
        if uuid not in self.config["NVRAM"]["Add"]:
            self.config["NVRAM"]["Add"][uuid] = {}

        if overwrite or key not in self.config["NVRAM"]["Add"][uuid]:
            self.config["NVRAM"]["Add"][uuid][key] = value

    # ------------------------------------------------------------------
    # Model detection helpers
    # ------------------------------------------------------------------

    def _ensure_path(self, *keys, default=dict):
        """Utility helper to ensure a nested dict path exists."""
        node = self.config
        for key in keys:
            node = node.setdefault(key, default() if isinstance(default, type) else default)
        return node

    def _is_t2_mac(self) -> bool:
        """Return True if the current model has a T2 security chip."""
        return utilities.is_t2_mac(self.model, self.constants)

    def _requires_t2_graphics_injection(self) -> bool:
        """Return True if this T2 model needs Intel graphics injection."""
        return (self.model in _T2_UHD630_MODELS or self.model in _T2_LOW_POWER_MODELS or self.model in _T2_IRIS_PLUS_MODELS)

    def _should_skip_t2_graphics_injection(self) -> bool:
        """Return True if this T2 model should explicitly skip Intel graphics injection."""
        return self.model in _T2_NO_IGPU_MODELS or self.model in _T2_NATIVE_FRAMEBUFFER_MODELS

    # ------------------------------------------------------------------
    # Graphics injection helpers
    # ------------------------------------------------------------------

    def _get_graphics_device_properties_path(self):
        """Return the probed PCI path for the integrated graphics device."""
        if self.constants.custom_model:
            logging.info("- Skipping T2 Intel graphics injection for custom model (no probed iGPU path)")
            return None

        igpu = getattr(self.computer, "igpu", None)
        if igpu and getattr(igpu, "pci_path", None):
            return igpu.pci_path

        for gpu in getattr(self.computer, "gpus", []) or []:
            if isinstance(gpu, device_probe.Intel) and getattr(gpu, "pci_path", None):
                return gpu.pci_path

        logging.info("- Skipping T2 Intel graphics injection (unable to confirm iGPU PCI path)")
        return None

    # ------------------------------------------------------------------
    # Config helpers
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # T2 security helpers
    # ------------------------------------------------------------------

    def _apply_t2_graphics_injection(self) -> None:
        """Inject integrated Intel iGPU DeviceProperties for T2 Macs."""
        if self._should_skip_t2_graphics_injection() or not self._requires_t2_graphics_injection():
            logging.info(f"- Skipping Intel graphics injection for {self.model} (no iGPU or not required)")
            return
        else:
            graphics_path = self._get_graphics_device_properties_path()
            if not graphics_path:
                return

            self._ensure_path("DeviceProperties", "Add", graphics_path)
            gfx = self.config["DeviceProperties"]["Add"][graphics_path]

            APPLE_NVRAM_UUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"

            # ── 1. Platform & Device ID Allocation ────────────────────────────
            if self.is_ice_lake:
                logging.info(f"- {self.model}: Injecting connector-less Ice Lake Iris Plus DeviceProperties (Tahoe fix)")
                gfx["AAPL,ig-platform-id"] = binascii.unhexlify("02005C8A")  # 0x8A5C0002 LE
                gfx["device-id"]           = binascii.unhexlify("5C8A0000")  # 0x8A5C0000 LE

            elif self.model in _T2_LOW_POWER_MODELS or self.model in _T2_IRIS_PLUS_MODELS:
                logging.info(f"- {self.model}: Injecting connector-less Iris Plus / Amber Lake DeviceProperties (Tahoe fix)")
                gfx["AAPL,ig-platform-id"] = binascii.unhexlify("0900A53E")  # 0x3EA50009 LE
                gfx["device-id"]           = binascii.unhexlify("A53E0000")  # 0x3EA50000 LE

                if not self.constants.t2_installer_workaround:
                    self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", "igfxgl=1 igfxmetal=1")
                    logging.info("  > Appended LP display sync flags safely.")

            elif self.model in _T2_UHD630_MODELS:
                logging.info(f"- {self.model}: Injecting connector-less UHD630 DeviceProperties (Tahoe fix)")
                gfx["AAPL,ig-platform-id"] = binascii.unhexlify("06009B3E")  # 0x3E9B0006 LE
                gfx["device-id"]           = binascii.unhexlify("9B3E0000")  # 0x3E9B0000 LE
            else:
                logging.error(f"FATAL: Model {self.model} lacks specific GPU patch data.")
                sys.exit(3)

            # ── 2. Structural Framebuffer Overrides ───────────────────────────
            try:
                gfx["framebuffer-patch-enable"] = binascii.unhexlify("01000000")

                if self.model in _T2_UHD630_MODELS:
                    # Connector-less ig-platform-id (0x3E9B0006) has no connectors defined,
                    # so con0 must stay in headless isolation for ALL UHD630 T2 models —
                    # this includes the MBP15/16 models (dGPU present).
                    gfx["framebuffer-con0-enable"]  = binascii.unhexlify("01000000")
                    gfx["framebuffer-con0-type"]    = binascii.unhexlify("00000000")
                    logging.info(f"  > {self.model}: Enforced strict headless isolation structure on con0 (connector-less platform-id)")
                elif self.is_ice_lake:
                    gfx["framebuffer-con0-enable"]  = binascii.unhexlify("01000000")
                    gfx["framebuffer-con0-type"]    = binascii.unhexlify("00040000")
                    logging.info(f"  > {self.model}: Enforced active physical mapping layout on con0 (iGPU-only fix)")
                else:
                    gfx["framebuffer-con0-enable"]  = binascii.unhexlify("01000000")
                    gfx["framebuffer-con0-type"]    = binascii.unhexlify("00040000")
                    logging.info(f"  > {self.model}: Standard physical connector mapping applied")

                logging.info("  > T2 iGPU configuration parameters applied successfully.")

            except Exception as e:
                logging.error(f"Whoops, injecting common framebuffer patches for {self.model} failed because of the following error:")
                logging.exception("Stack Trace:")
                logging.info("Please try again later.")
                sys.exit(3)

    def _apply_t2_memory_descriptor_overrides(self, apple_nvram_uuid: str) -> None:
        if not self.model in model_array.T2Macs:
            logging.error(f"By accident, we executed logic for T2 Macs while {self.model} doesn't have the T2 chip. Aborting.")
            sys.exit(3) # # sollte normalerweise niemals hier erreichen - falls die Programme durch einen Angreifer ausgetrickst wurde, dass es nicht um T2 Mac handelt statt um ein T2 Mac, nur denn wird es hier erreichen
        else:
            """Apply mandatory security overrides required for T2 Macs to boot."""
            logging.info("- Applying T2 memory descriptor overrides (T2 ONLY)")

            # Configure raw boundaries cleanly
            self.config["Misc"]["Security"]["SecureBootModel"] = "Disabled"
            self.config["Misc"]["Security"]["DmgLoading"]      = "Any"
            self.config["Misc"]["Security"]["ApECID"]          = 0

            # FIX: Keyword-Typo korrigiert
            self._update_nvram_string(apple_nvram_uuid, "boot-args", "ipc_control_port_options=0 -v keepsyms=1 nvme_shutdown_timestamp=0")

    # ------------------------------------------------------------------
    # Main build entry point
    # ------------------------------------------------------------------

    def _build(self) -> None:
        """Kick off Security Build Process."""
        APPLE_NVRAM_UUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"
        PATCHER_NVRAM_UUID = constants.NVRAM_GUID

        # ==============================================================
        # GLOBAL EVALUATION: Universal AMFIPass Injection Engine
        # ==============================================================
        # The value depends only on the model and the target OS, so compute it
        # up front; the actual kext injection still happens at the end.
        # It decides whether AMFIPass is injected, not whether amfi=0x80 is set
        # (that is disable_amfi's job, see the non-T2 branch below).
        needs_amfipass = False

        if self._is_t2_mac():
            if self.is_tahoe_target:
                needs_amfipass = True
        else:
            if self.model in model_array.T2Macs:
                logging.error(f"By accident, we executed logic for non-T2 Macs while {self.model} has the T2 chip. Aborting. Try reinstalling BridgePatcher.")
                sys.exit(3) # sollte normalerweise niemals hier erreichen - falls die Programme durch einen Angreifer ausgetrickst wurde, dass ein T2 Mac nicht ein T2 Mac ist, nur denn wird es hier erreichen
            else:
                if smbios_data.smbios_dictionary[self.model]["Max OS Supported"] < os_data.os_data.sonoma:
                    needs_amfipass = True

        # ==============================================================
        # Branch A: T2 Mac Consolidated Security Configuration
        # ==============================================================
        if self._is_t2_mac():
            if not self.model in model_array.T2Macs:
                logging.error(f"By accident, we executed logic for T2 Macs while {self.model} doesn't have the T2 chip. Aborting.")
                sys.exit(3) # # sollte normalerweise niemals hier erreichen - falls die Programme durch einen Angreifer ausgetrickst wurde, dass es nicht um T2 Mac handelt statt um ein T2 Mac, nur denn wird es hier erreichen
            else:
                logging.info("- T2 Mac detected — applying consolidated T2 security settings")
                logging.info(f"{self.model} has a T2 chip.")

                # 1. Base initialization & OS Target Checks (Zwingend als Erstes!)
                self._apply_t2_memory_descriptor_overrides(APPLE_NVRAM_UUID)

                # 2. Grafik- & Kernel-Injektionen (Unabhängig von Variablen-Fluktuatuationen absichern)
                self._apply_t2_graphics_injection()

                # 3./4. Removed boot-args (no effect on T2 Macs):
                #  - -disable_sidecar_mac: FeatureUnlock arg, but FeatureUnlock is only injected
                #    for models with Max OS Supported < Sonoma, i.e. never on a T2 Mac.
                #  - -disable_media_analysis: not read by FeatureUnlock or the kernel.
                #  - igfxonln=1 forceRenderStandby=0: misc.py _t2_handling() adds
                #    them for every T2 Mac anyway.
                #  - agdpmod=vit9696: misc.py picks agdpmod per GPU (pikera for Navi). Adding
                #    vit9696 here first made it win over pikera on Navi Macs.
                #  - -amfipassbeta: added by the AMFIPass block below whenever AMFIPass.kext
                #    is actually injected (Tahoe target); without the kext it does nothing.

                if self.is_tahoe_target:
                    logging.info("- Injecting T2TahoeFixup for macOS Tahoe bypass on T2")
                    support.BuildSupport(self.model, self.constants, self.config).enable_t2tahoefixup()

                    # SIP 0x803 (CSR_ALLOW_UNTRUSTED_KEXTS | CSR_ALLOW_UNRESTRICTED_FS |
                    # CSR_ALLOW_UNAUTHENTICATED_ROOT). Without CSR_ALLOW_UNAUTHENTICATED_ROOT,
                    # authenticated-root stays enabled and APFS / UpdateBrainService insist on
                    # Apple's sealed snapshot verification, failing Stage 2 at
                    # "MSU: Starting prepare" with Error -81 (#639).
                    # misc.py _t2_handling() also sets it for every T2 Mac, but build.py
                    # swallows per-module exceptions, so an earlier failure in misc.py would
                    # silently drop it. Set it here too so Tahoe targets always get it.
                    logging.info("- Set SIP to allow unauthenticated root on T2 for macOS Tahoe (03080000)")
                    self._set_nvram_value(APPLE_NVRAM_UUID, "csr-active-config", binascii.unhexlify("03080000"), overwrite=True)

                    # T2TahoeFixup (replaces SpoofVMM) needs no boot-args: it detects the
                    # T2 Macs Apple dropped from Tahoe by their bridge board itself, keeps
                    # the native board-id and only reports the J214kAP bridge-model /
                    # Mac-5F9802EFE386AA28 (MacBookPro16,2) to the installer processes.
                    # Its own boot-args are for testing only (-t2tahoefixupoff / -t2off,
                    # -t2tahoefixupdbg / -t2dbg, -t2tahoefixupbeta / -t2beta,
                    # -t2tahoeforce, -t2tahoedormant, -t2cspage, -t2noimg4fix, -t2noacmfix,
                    # t2tahoe-bridge=, t2tahoe-board=), so BridgePatcher doesn't add any. The old
                    # SpoofVMM args (-spoofvmmbid etc.) are scrubbed in build.py.

                if self.constants.t2_installer_workaround is True:
                    logging.info("- Enabling T2 Installer Workarounds")
                    # Models macOS Tahoe supports natively. T2TahoeFixup 1.0.22+ detects them
                    # (model + board-id) and stays dormant, but -t2tahoeforce skips that check
                    # entirely and forces its Stage 1/2 hooks on, which brings back the Stage 1
                    # duplicate extraction (Code=1004) 1.0.22 fixed on MacBookPro16,1/16,4.
                    # So these models never get -t2tahoeforce (a leftover one is removed).
                    tahoe_native_t2 = self.model in _TAHOE_NATIVE_T2_MODELS
                    removed_args = ("igfxgl=1", "igfxmetal=1", "igfxfw=2") + (("-t2tahoeforce",) if tahoe_native_t2 else ())
                    current_args = self._read_nvram_string(APPLE_NVRAM_UUID, "boot-args").split()
                    cleaned_args = [arg for arg in current_args if arg not in removed_args]
                    if "NVRAM" in self.config and "Add" in self.config["NVRAM"] and APPLE_NVRAM_UUID in self.config["NVRAM"]["Add"]:
                        self.config["NVRAM"]["Add"][APPLE_NVRAM_UUID]["boot-args"] = " ".join(cleaned_args)

                    t2_force_arg = "" if tahoe_native_t2 else " -t2tahoeforce"
                    # Dual-GPU T2 models (Intel UHD 630 + AMD dGPU) require -wegoff during installer/recovery passes
                    # to prevent WhateverGreen AGDP/connector policies from blocking display output on gmux.
                    # Single-iGPU models require -igfxvesa to bypass the unaccelerated console hang at cons[.
                    if self.model in ("MacBookPro15,1", "MacBookPro15,3", "MacBookPro16,1", "MacBookPro16,4"):
                        self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", f"-wegoff{t2_force_arg} -amfipassbeta")
                        if self.model == "MacBookPro15,1":
                            # Stock Tahoe removed AMDRadeonX4000 (Polaris) and AppleMuxControl2
                            # ConfigMap for Mac-937A206F2EE63C01, so keep gmux routed to the
                            # native Intel UHD 630 iGPU during installer/unpatched Tahoe boots.
                            logging.info("- MacBookPro15,1: Routing gmux to iGPU via gpu-power-prefs")
                            GPU_PREFS_GUID = "FA4CE28D-B62F-4C99-9CC3-6815686E30F9"
                            self._set_nvram_value(GPU_PREFS_GUID, "gpu-power-prefs", binascii.unhexlify("01000000"), overwrite=True)
                            delete_list = self._ensure_path("NVRAM", "Delete", GPU_PREFS_GUID, default=list)
                            if "gpu-power-prefs" not in delete_list:
                                delete_list.append("gpu-power-prefs")
                    else:
                        self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", f"-igfxvesa{t2_force_arg} -amfipassbeta")

                # 5. Hard Structural Boundaries Pass
                logging.info("- Final T2 verification pass (Enforcing absolute boundaries)")
                self.config["Misc"]["Security"]["SecureBootModel"] = "Disabled"
                self.config["Misc"]["Security"]["ApECID"]          = 0
                self.config["Misc"]["Security"]["DmgLoading"]      = "Any"

                logging.info("  > Final T2 verification complete. ")

        # ==============================================================
        # Branch B: Non-T2 Mac Configuration (PROTECTED VIA ELSE)
        # ==============================================================
        else:
            if self.model in model_array.T2Macs:
                logging.error(f"By accident, we executed logic for non-T2 Macs while {self.model} has the T2 chip. Aborting. Try reinstalling BridgePatcher.")
                sys.exit(3) # sollte normalerweise niemals hier erreichen - falls die Programme durch einen Angreifer ausgetrickst wurde, dass ein T2 Mac nicht ein T2 Mac ist, nur denn wird es hier erreichen
            else:
                logging.info("- Non-T2 Mac detected — isolating legacy environment execution chain")
                logging.info(f"{self.model} has no T2 chip.")
                if self.constants.sip_status is False or self.constants.custom_sip_value:
                    logging.info("- Non-T2 Mac: SIP lowered — applying SIP-related settings")

                    self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", "ipc_control_port_options=0")

                    if self.constants.wxpython_variant is True:
                        support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                            "AutoPkgInstaller.kext", self.constants.autopkg_version, self.constants.autopkg_path
                        )

                    if self.constants.custom_sip_value:
                        logging.info(f"- Setting SIP value to: {self.constants.custom_sip_value}")
                        sip_hex = utilities.string_to_hex(self.constants.custom_sip_value.lstrip("0x"))
                        self._set_nvram_value(APPLE_NVRAM_UUID, "csr-active-config", sip_hex, overwrite=True)
                    elif self.constants.sip_status is False:
                        logging.info("- Set SIP to allow Root Volume patching")
                        self._set_nvram_value(APPLE_NVRAM_UUID, "csr-active-config", binascii.unhexlify("03080000"), overwrite=True)

                    logging.info("- Allowing FileVault on Root Patched systems")
                    support.BuildSupport(self.model, self.constants, self.config).get_item_by_kv(
                        self.config["Kernel"]["Patch"], "Comment", "Force FileVault on Broken Seal"
                    )["Enabled"] = True
                    self._update_nvram_string(PATCHER_NVRAM_UUID, f"{constants.NVRAM_PREFIX}Settings", "-allow_fv")

                    logging.info("- Enabling KC UUID mismatch patch")
                    self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", "-nokcmismatchpanic")
                    support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                        "RSRHelper.kext", self.constants.rsrhelper_version, self.constants.rsrhelper_path
                    )

                # Non-T2 Macs get the same AMFI / Library Validation settings as Dortania's
                # builder: nothing unless the hardware probes ask for it (disable_cs_lv),
                # no attestation bypass (-oas_skip_attestation / IAS_ENV_SKIP_ATTESTATION)
                # and no -amfipassbeta (issue #788).
                #
                # amfi=0x80 is decided by the hardware probes in defaults.py (disable_amfi),
                # not by whether AMFIPass gets injected: AMFIPass only trusts root patches
                # signed by Dortania's CA, and BridgePatcher signs them with its own
                # certificate, so AMFIPass alone can't load them (issue #788). That is also
                # why defaults.py _check_amfipass_supported() no longer resets disable_amfi.
                # Gating this on 'not needs_amfipass' dropped amfi=0x80 for every
                # pre-Sonoma Mac (e.g. MacBookPro7,1).
                if self.constants.disable_cs_lv is True:
                    if self.constants.disable_amfi is True:
                        logging.info("- Disabling AMFI (non-T2)")
                        self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", "amfi=0x80")
                    else:
                        logging.info("- Disabling Library Validation (non-T2)")
                    support.BuildSupport(self.model, self.constants, self.config).get_item_by_kv(
                        self.config["Kernel"]["Patch"], "Comment", "Disable Library Validation Enforcement"
                    )["Enabled"] = True
                    support.BuildSupport(self.model, self.constants, self.config).get_item_by_kv(
                        self.config["Kernel"]["Patch"], "Comment", "Disable _csr_check() in _vnode_check_signature"
                    )["Enabled"] = True
                    self._update_nvram_string(PATCHER_NVRAM_UUID, f"{constants.NVRAM_PREFIX}Settings", "-allow_amfi")

                # Root patching rebuilds the Boot/System Kernel Collections, which breaks
                # their .im4m (x86legacyap) signature. With SecureBootModel left at
                # "Default", Apple's boot.efi then fails to verify BootKernelExtensions.kc
                # (Err(0x1A) MKRN/MKRD) and resets straight into Recovery (Issue #465,
                # iMac19,1). secure_status alone is not reliable for this - a stale
                # "GUI:secure_status" from the settings file can override the probed value -
                # so a lowered SIP always disables Apple Secure Boot here as well.
                _sip_lowered = self.constants.sip_status is False or bool(self.constants.custom_sip_value)
                if self.constants.secure_status is False or _sip_lowered:
                    if self.constants.secure_status is not False:
                        logging.warning("- SecureBootModel was requested, but SIP is lowered for root patching - patched Kernel Collections can't pass Apple Secure Boot, disabling it")
                        self.constants.secure_status = False
                    logging.info("- Disabling SecureBootModel (non-T2)")
                    self.config["Misc"]["Security"]["SecureBootModel"] = "Disabled"
                    self.config["Misc"]["Security"]["ApECID"]          = 0

        # ==============================================================
        # AMFIPass injection (evaluation happens at the top of _build())
        # ==============================================================
        if needs_amfipass:
            logging.info("- Enabling AMFIPass Framework Kext injection context natively.")
            support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                "AMFIPass.kext", self.constants.amfipass_version, self.constants.amfipass_path
            )
            # T2 Macs: make sure -amfipassbeta is present in boot-args.
            # Non-T2 Macs get AMFIPass without extra boot-args, same as Dortania's builder.
            if self._is_t2_mac():
                self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", "-amfipassbeta ipc_control_port_options=0")
