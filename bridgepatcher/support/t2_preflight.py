"""
t2_preflight.py: Read-only pre-flight checks for Apple T2 Macs before macOS Tahoe
OpenCore builds and installations.
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
from dataclasses import dataclass, field

from ..detections import ioreg
from . import utilities

logger = logging.getLogger(__name__)

APPLE_SECURE_BOOT_GUID = "94B73556-2197-4702-82A8-3E1337DAFBFB"
APPLE_STARTUP_MGR_GUID = "5EEB160F-45FB-4CE9-B4E3-610359ABF6F8"
APPLE_IGNITION_GUID = "40A0DDD2-77F8-4392-B4A3-1E7304206516"
APPLE_BOOT_GUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"

T2_COPROCESSOR_VERSION = 0x20000
BCM4355_DROPPED_MODELS = frozenset({"MacBookAir8,1", "MacBookAir8,2"})

_BRIDGE_BUILD_RE = re.compile(r"^(\d+)[A-Z]")
_IBRIDGE_ROM_RE = re.compile(r"iBridge:\s*(\d+)\.")


@dataclass(frozen=True)
class T2HostState:
    """Snapshot of read-only T2 hardware, firmware, and NVRAM state."""

    host_model: str
    coprocessor_version: int | None = None
    secure_boot_policy: int | None = None
    hardware_model: str | None = None
    bridge_build: str | None = None
    boot_rom_version: str | None = None
    bos_update_started: bool = False
    ignition_failure_present: bool = False
    failed_boot_policy: int | None = None
    failed_boot_volume_uuid: str | None = None
    activation_lock_present: bool = False
    filevault_enabled: bool | None = None
    apple_vtd_attached: bool | None = None


@dataclass
class T2PreflightResult:
    """Evaluated T2 pre-flight status with hard blockers and warnings."""

    status: str  # "not_applicable", "pass", "warn", "block"
    blocks: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    bridge_train: int | None = None

    @property
    def blocked(self) -> bool:
        return self.status == "block" or bool(self.blocks)


def parse_bridge_train(bridge_build: str | None, boot_rom_version: str | None = None) -> int | None:
    """Extract numeric bridgeOS major train (e.g. 23 from '23P2048' or 'iBridge: 23.16...')."""
    if bridge_build:
        match = _BRIDGE_BUILD_RE.match(bridge_build.strip())
        if match:
            return int(match.group(1))
    if boot_rom_version:
        match = _IBRIDGE_ROM_RE.search(boot_rom_version)
        if match:
            return int(match.group(1))
    return None


def _nvram_int(variable: str, guid: str) -> int | None:
    raw = utilities.get_nvram(variable, guid, decode=False)
    if isinstance(raw, bytes) and raw:
        return int.from_bytes(raw, byteorder="little")
    if isinstance(raw, int):
        return raw
    return None


def _read_coprocessor_version() -> int | None:
    entry = ioreg.IORegistryEntryFromPath(ioreg.kIOMasterPortDefault, b"IODeviceTree:/efi/platform")
    if not entry:
        return None
    try:
        value = ioreg.IORegistryEntryCreateCFProperty(
            entry, "apple-coprocessor-version", ioreg.kCFAllocatorDefault, ioreg.kNilOptions
        )
        if not value:
            return None
        native = ioreg.corefoundation_to_native(value)
        if isinstance(native, bytes) and native:
            return int.from_bytes(native, byteorder="little")
        if isinstance(native, int):
            return native
        return None
    finally:
        ioreg.IOObjectRelease(entry)


def _probe_sp_ibridge() -> tuple[str | None, str | None]:
    try:
        proc = subprocess.run(
            ["/usr/sbin/system_profiler", "SPiBridgeDataType", "-json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None, None
        entries = json.loads(proc.stdout).get("SPiBridgeDataType") or []
        if not entries:
            return None, None
        rec = entries[0]
        bridge_build = rec.get("ibridge_build") or None
        boot_rom = rec.get("ibridge_boot_rom_version") or None
        return bridge_build, boot_rom
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError, ValueError) as exc:
        logger.debug("t2_preflight: SPiBridgeDataType probe failed: %s", exc)
        return None, None


def _probe_filevault() -> bool | None:
    try:
        proc = subprocess.run(
            ["/usr/bin/fdesetup", "status"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        if "FileVault is On" in out:
            return True
        if "FileVault is Off" in out:
            return False
    except (subprocess.SubprocessError, OSError) as exc:
        logger.debug("t2_preflight: fdesetup probe failed: %s", exc)
    return None


def _probe_apple_vtd_attached() -> bool | None:
    try:
        proc = subprocess.run(
            ["/usr/sbin/ioreg", "-c", "AppleVTD", "-d", "1"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0:
            return "<class AppleVTD," in proc.stdout
    except (subprocess.SubprocessError, OSError) as exc:
        logger.debug("t2_preflight: AppleVTD probe failed: %s", exc)
    return None


def probe_t2_host_state(host_model: str) -> T2HostState:
    """Collect read-only T2 hardware, NVRAM, bridgeOS, FileVault, and IOMMU state from the live host."""
    coproc = _read_coprocessor_version()
    sb_policy = _nvram_int("AppleSecureBootPolicy", APPLE_SECURE_BOOT_GUID)
    hw_model = utilities.get_nvram("HardwareModel", APPLE_SECURE_BOOT_GUID, decode=True)
    bos_started = (
        utilities.get_nvram("BOSUpdateStarted", APPLE_BOOT_GUID, decode=False) is not None
        or utilities.get_nvram("BOSUpdateStarted", APPLE_IGNITION_GUID, decode=False) is not None
    )
    ignition_failure = any(
        utilities.get_nvram(key, APPLE_IGNITION_GUID, decode=False) is not None
        for key in (
            "ignition-failure-boot",
            "ignition-failure-code",
            "ignition-failure-reason",
            "ignition-failure-stage",
        )
    )
    failed_policy = _nvram_int("AppleFailedBootPolicy", APPLE_STARTUP_MGR_GUID)
    failed_uuid = utilities.get_nvram("AppleFailedBootVolumeUUID", APPLE_STARTUP_MGR_GUID, decode=True)
    activation_lock = (
        utilities.get_nvram("fmm-mobileme-token-FMM-BridgeHasAccount", APPLE_BOOT_GUID, decode=False) is not None
    )
    bridge_build, boot_rom = _probe_sp_ibridge()
    fv_enabled = _probe_filevault()
    vtd_attached = _probe_apple_vtd_attached()

    return T2HostState(
        host_model=host_model,
        coprocessor_version=coproc,
        secure_boot_policy=sb_policy,
        hardware_model=hw_model if isinstance(hw_model, str) else None,
        bridge_build=bridge_build,
        boot_rom_version=boot_rom,
        bos_update_started=bos_started,
        ignition_failure_present=ignition_failure,
        failed_boot_policy=failed_policy,
        failed_boot_volume_uuid=failed_uuid if isinstance(failed_uuid, str) else None,
        activation_lock_present=activation_lock,
        filevault_enabled=fv_enabled,
        apple_vtd_attached=vtd_attached,
    )


def evaluate_t2_preflight(
    state: T2HostState,
    target_model: str,
    *,
    wifi_root_patch: bool = False,
) -> T2PreflightResult:
    """Evaluate T2 pre-install gates for a target model against probed host state."""
    if not utilities.is_t2_mac(target_model) or target_model != state.host_model:
        return T2PreflightResult(status="not_applicable")

    if state.coprocessor_version is not None and state.coprocessor_version != T2_COPROCESSOR_VERSION:
        return T2PreflightResult(status="not_applicable")

    blocks: list[str] = []
    warnings: list[str] = []

    if state.secure_boot_policy is None:
        blocks.append(
            "AppleSecureBootPolicy is missing under 94B73556-... on this T2 Mac. "
            "Do not delete 94B73556-... in NVRAM and keep OpenCore SecureBootModel set to Disabled."
        )
    elif state.secure_boot_policy != 0:
        policy_label = {1: "Medium Security", 2: "Full Security"}.get(
            state.secure_boot_policy, f"0x{state.secure_boot_policy:02x}"
        )
        blocks.append(
            f"Startup Security Utility is set to {policy_label}. Boot native macOS Recovery, "
            "open Startup Security Utility, set Secure Boot to No Security, and allow booting "
            "from external media before installing macOS Tahoe."
        )

    if state.hardware_model and "x86legacy" in state.hardware_model.lower() and state.secure_boot_policy != 0:
        blocks.append(
            "HardwareModel reports x86legacyap without No Security (0x00), indicating OpenCore "
            "SecureBootModel is overriding real T2 Secure Boot. Set SecureBootModel to Disabled."
        )

    if state.bos_update_started or state.ignition_failure_present:
        blocks.append(
            "Interrupted bridgeOS update state (BOSUpdateStarted / ignition-failure) is present in NVRAM. "
            "Finish updating your last supported macOS or perform a DFU Revive (not Restore) before proceeding."
        )

    if state.failed_boot_policy is not None:
        blocks.append(
            f"Startup Manager recorded AppleFailedBootPolicy=0x{state.failed_boot_policy:02x} under "
            "5EEB160F-... (triggers Boot Recovery Assistant's software update prompt). Update bridgeOS "
            "via your last supported OS / DFU Revive or clear 5EEB160F-... before booting the installer."
        )

    if state.apple_vtd_attached is False:
        blocks.append(
            "AppleVTD IOMMU is not attached. Ensure both DisableIoMapper and DisableIoMapperMapping "
            "are false in OpenCore so T2 SEPM, BCE, Audio, and ANS2 DMA remain intact."
        )

    bridge_train = parse_bridge_train(state.bridge_build, state.boot_rom_version)
    if bridge_train is not None:
        label = state.bridge_build or f"{bridge_train}P"
        if bridge_train < 22:
            blocks.append(
                f"T2 bridgeOS ({label}) is pre-22P. Install the latest updates on your last supported "
                "native macOS or perform a DFU Revive (never DFU Restore) before installing macOS Tahoe."
            )
        elif bridge_train == 22:
            warnings.append(
                f"T2 bridgeOS ({label}) is older than 23P/24P. Update your last supported native macOS "
                "first, or perform a DFU Revive (never DFU Restore) if BridgeAudio or VHCI fails on Tahoe."
            )
        elif bridge_train == 23:
            warnings.append(
                f"T2 bridgeOS ({label}) is below Tahoe's 24P target. If you encounter BridgeAudio v3 or "
                "AppleUSBVHCI 0x0071 errors after installing Tahoe, perform a DFU Revive (never DFU Restore)."
            )
    else:
        warnings.append(
            "Could not read live bridgeOS build from SPiBridgeDataType. Make sure the latest updates "
            "for your last supported native macOS are installed before upgrading to Tahoe."
        )

    if state.activation_lock_present:
        warnings.append(
            "Find My Mac / Activation Lock is active on this T2 chip. If you ever need to update "
            "bridgeOS from a second Mac, use DFU Revive only — never DFU Restore, which erases the "
            "internal SSD/SEP keys and triggers Activation Lock."
        )

    if target_model in BCM4355_DROPPED_MODELS:
        if wifi_root_patch:
            if state.filevault_enabled is True:
                blocks.append(
                    f"FileVault is enabled on {target_model}. Backporting Sonoma BCM4355 Wi-Fi unseals "
                    "the system volume and blocks FileVault; turn off FileVault first or stay on Sealed "
                    "Security Mode with external Wi-Fi/Ethernet."
                )
            else:
                warnings.append(
                    f"{target_model} Internal Wi-Fi Mode (BCM4355 backport) unseals SSV and lowers SIP, "
                    "which disables FileVault and degrades Touch ID, Apple Pay, and SEP Keychain ACLs."
                )
        else:
            warnings.append(
                f"{target_model} lost stock BCM4355 Wi-Fi in macOS Tahoe. Keep SSV sealed with external "
                "Wi-Fi/Ethernet to preserve FileVault and Touch ID, or disable FileVault before root-patching Wi-Fi."
            )

    if blocks:
        status = "block"
    elif warnings:
        status = "warn"
    else:
        status = "pass"

    return T2PreflightResult(
        status=status,
        blocks=blocks,
        warnings=warnings,
        bridge_train=bridge_train,
    )


def run_t2_preflight(
    target_model: str,
    host_model: str,
    *,
    wifi_root_patch: bool = False,
) -> T2PreflightResult:
    """Probe the live host (only when targeting the same T2 model) and evaluate pre-flight gates."""
    if not utilities.is_t2_mac(target_model) or target_model != host_model:
        return T2PreflightResult(status="not_applicable")
    state = probe_t2_host_state(host_model)
    return evaluate_t2_preflight(state, target_model, wifi_root_patch=wifi_root_patch)


def format_preflight_summary(result: T2PreflightResult) -> str:
    """Render blockers and warnings into concise plain text for logs and dialogs."""
    lines: list[str] = []
    if result.blocks:
        lines.append("Required before continuing:")
        for item in result.blocks:
            lines.append(f"- {item}")
    if result.warnings:
        if lines:
            lines.append("")
        lines.append("Notes & warnings:")
        for item in result.warnings:
            lines.append(f"- {item}")
    return "\n".join(lines)
