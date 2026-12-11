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
from . import t2_wifi_firmware, utilities

logger = logging.getLogger(__name__)

APPLE_SECURE_BOOT_GUID = "94B73556-2197-4702-82A8-3E1337DAFBFB"
APPLE_STARTUP_MGR_GUID = "5EEB160F-45FB-4CE9-B4E3-610359ABF6F8"
APPLE_IGNITION_GUID = "40A0DDD2-77F8-4392-B4A3-1E7304206516"
APPLE_BOOT_GUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"

T2_COPROCESSOR_VERSION = 0x20000
# 22P = macOS 15 Sequoia (latest native bridgeOS for Tahoe-dropped T2 Macs),
# 23P/24P (e.g. 24P6005) = macOS 26 Tahoe. Pre-22P bridgeOS (Catalina 17P
# through Sonoma 21P) breaks Tahoe LocalAuthentication / AppleCredentialManager GUI auth.
MIN_SUPPORTED_BRIDGE_TRAIN = 22

_BRIDGE_BUILD_RE = re.compile(r"^(\d+)[A-Z]")
_IBRIDGE_PREFIX_RE = re.compile(r"iBridge:\s*(\d+)\.\d+")
_DOTTED_VERSION_RE = re.compile(r"^(\d+)\.\d+")


@dataclass(frozen=True)
class T2HostState:
    """Snapshot of read-only T2 hardware, firmware, and NVRAM state."""

    host_model: str
    coprocessor_version: int | None = None
    secure_boot_policy: int | None = None
    external_boot_allowed: bool | None = None
    hardware_model: str | None = None
    bridge_build: str | None = None
    boot_rom_version: str | None = None
    bos_update_started: bool = False
    ignition_failure_present: bool = False
    failed_boot_policy: int | None = None
    failed_boot_volume_uuid: str | None = None
    activation_lock_present: bool = False
    apple_vtd_attached: bool | None = None
    wifi_firmware_staged: bool | None = None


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
    """Extract numeric bridgeOS major train from build or Boot ROM version strings.

    Handles '22P6105', '24P6005', '22.16.15391.0.0,0', and '2075.140.4.0.0 (iBridge: 22.16.15391.0.0,0)'.
    """
    for raw in (bridge_build, boot_rom_version):
        if not raw:
            continue
        text = raw.strip()
        match = _BRIDGE_BUILD_RE.match(text)
        if match:
            return int(match.group(1))
        match = _IBRIDGE_PREFIX_RE.search(text)
        if match:
            return int(match.group(1))
        match = _DOTTED_VERSION_RE.match(text)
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


def _parse_external_boot(raw: object) -> bool | None:
    if not isinstance(raw, str):
        return None
    lowered = raw.strip().lower()
    if "disallow" in lowered or "disabled" in lowered:
        return False
    if "allow" in lowered or "enabled" in lowered:
        return True
    return None


def _probe_sp_ibridge() -> tuple[str | None, str | None, bool | None]:
    try:
        proc = subprocess.run(
            ["/usr/sbin/system_profiler", "SPiBridgeDataType", "-json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None, None, None
        entries = json.loads(proc.stdout).get("SPiBridgeDataType") or []
        if not entries:
            return None, None, None
        rec = entries[0]
        bridge_build = rec.get("ibridge_build") or None
        boot_rom = rec.get("ibridge_boot_rom_version") or None
        ext_boot = _parse_external_boot(rec.get("ibridge_external_boot"))
        return bridge_build, boot_rom, ext_boot
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError, ValueError) as exc:
        logger.debug("t2_preflight: SPiBridgeDataType probe failed: %s", exc)
        return None, None, None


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
    """Collect read-only T2 hardware, NVRAM, bridgeOS, Wi-Fi staging, and IOMMU state."""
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
    bridge_build, boot_rom, ext_boot = _probe_sp_ibridge()
    vtd_attached = _probe_apple_vtd_attached()

    wifi_staged: bool | None = None
    if t2_wifi_firmware.get_model_wifi_spec(host_model) is not None:
        wifi_staged = t2_wifi_firmware.is_firmware_staged(host_model)

    return T2HostState(
        host_model=host_model,
        coprocessor_version=coproc,
        secure_boot_policy=sb_policy,
        external_boot_allowed=ext_boot,
        hardware_model=hw_model if isinstance(hw_model, str) else None,
        bridge_build=bridge_build,
        boot_rom_version=boot_rom,
        bos_update_started=bos_started,
        ignition_failure_present=ignition_failure,
        failed_boot_policy=failed_policy,
        failed_boot_volume_uuid=failed_uuid if isinstance(failed_uuid, str) else None,
        activation_lock_present=activation_lock,
        apple_vtd_attached=vtd_attached,
        wifi_firmware_staged=wifi_staged,
    )


def evaluate_t2_preflight(
    state: T2HostState,
    target_model: str,
    include_unreadable_bridge_warning: bool = True,
    host_is_hackintosh: bool = False,
) -> T2PreflightResult:
    """Evaluate T2 pre-install gates for a target model against probed host state."""
    if host_is_hackintosh or not utilities.is_t2_mac(target_model) or target_model != state.host_model:
        return T2PreflightResult(status="not_applicable")

    if state.coprocessor_version is not None and state.coprocessor_version != T2_COPROCESSOR_VERSION:
        return T2PreflightResult(status="not_applicable")

    blocks: list[str] = []
    warnings: list[str] = []

    bridge_train = parse_bridge_train(state.bridge_build, state.boot_rom_version)
    if bridge_train is not None:
        if bridge_train < MIN_SUPPORTED_BRIDGE_TRAIN:
            label = state.bridge_build or state.boot_rom_version or f"{bridge_train}P"
            blocks.append(
                f"T2 bridgeOS firmware ({label}) is older than macOS 15 Sequoia (22P). "
                "Unsupported T2 Macs do not receive bridgeOS updates during a Tahoe install, "
                "and pre-22P firmware breaks Tahoe GUI password prompts, iCloud sign-in, and Touch ID. "
                "Update natively to macOS 15 Sequoia first (or run a DFU Revive from a second Mac) "
                "before installing macOS Tahoe."
            )
    elif include_unreadable_bridge_warning:
        warnings.append(
            "Could not read the T2 bridgeOS firmware version from SPiBridgeDataType. "
            "Verify with `system_profiler SPiBridgeDataType` that your T2 is updated to at least "
            "macOS 15 Sequoia bridgeOS (22.16 / 22P) before installing macOS Tahoe."
        )

    # Secure Boot & External Boot are reminders (not build blockers) so new T2 users can follow
    # BridgePatcher's standard flow: build/install OpenCore first, then disable Secure Boot in
    # native Recovery on reboot.
    if state.secure_boot_policy is None:
        warnings.append(
            "AppleSecureBootPolicy could not be read under 94B73556-... in NVRAM. "
            "Keep OpenCore SecureBootModel set to Disabled and ensure Startup Security Utility "
            "is set to No Security in native Recovery before booting OpenCore."
        )
    elif state.secure_boot_policy != 0:
        policy_label = {1: "Medium Security", 2: "Full Security"}.get(
            state.secure_boot_policy, f"0x{state.secure_boot_policy:02x}"
        )
        warnings.append(
            f"Startup Security Utility is currently set to {policy_label}. After installing OpenCore, "
            "boot native macOS Recovery (Command+R), open Startup Security Utility, set Secure Boot "
            "to No Security, and allow booting from external media before booting macOS Tahoe."
        )

    if state.external_boot_allowed is False and state.secure_boot_policy == 0:
        warnings.append(
            "External boot is disallowed in Startup Security Utility. Enable "
            "'Allow booting from external or removable media' in native Recovery if booting OpenCore from USB."
        )

    if state.hardware_model and "x86legacy" in state.hardware_model.lower() and state.secure_boot_policy != 0:
        warnings.append(
            "HardwareModel reports x86legacyap without No Security (0x00), indicating an existing "
            "OpenCore SecureBootModel override. Rebuilding OpenCore with SecureBootModel=Disabled "
            "and setting No Security in Recovery will clear this conflict."
        )

    if state.bos_update_started or state.ignition_failure_present:
        warnings.append(
            "Interrupted bridgeOS update state (BOSUpdateStarted / ignition-failure) is present in NVRAM. "
            "Finish updating your last supported native macOS or perform a DFU Revive (not Restore) "
            "before installing macOS Tahoe."
        )

    if state.failed_boot_policy is not None:
        warnings.append(
            f"Startup Manager recorded AppleFailedBootPolicy=0x{state.failed_boot_policy:02x} under "
            "5EEB160F-... (can trigger Boot Recovery Assistant's software update prompt). "
            "Ensure native macOS / bridgeOS is up to date before booting the Tahoe installer."
        )

    if state.apple_vtd_attached is False:
        warnings.append(
            "AppleVTD IOMMU is not attached on the current boot (often caused by an older OpenCore "
            "config with DisableIoMapper or DisableIoMapperMapping enabled). Rebuilding OpenCore now "
            "will correct this; perform a clean restart afterward."
        )

    if state.activation_lock_present:
        warnings.append(
            "Find My Mac / Activation Lock is active on this T2 chip. If you ever need to update "
            "bridgeOS from a second Mac, use DFU Revive only, never DFU Restore, which erases the "
            "internal SSD and triggers Activation Lock."
        )

    wifi_spec = t2_wifi_firmware.get_model_wifi_spec(target_model)
    if wifi_spec is not None:
        chip, _, verified = wifi_spec
        if verified and state.wifi_firmware_staged is False:
            warnings.append(
                f"{target_model} ({chip}) Wi-Fi firmware is not staged yet. Use "
                "macOS -> Stage T2 Wi-Fi Firmware (Fetch from Apple ~60 MB or local installer) "
                "to enable Wi-Fi on Tahoe without breaking SSV, FileVault, or Touch ID."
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
    include_unreadable_bridge_warning: bool = True,
    host_is_hackintosh: bool = False,
) -> T2PreflightResult:
    """Probe the live host (only when targeting the same T2 model) and evaluate pre-flight gates."""
    if host_is_hackintosh or not utilities.is_t2_mac(target_model) or target_model != host_model:
        return T2PreflightResult(status="not_applicable")
    state = probe_t2_host_state(host_model)
    return evaluate_t2_preflight(
        state,
        target_model,
        include_unreadable_bridge_warning=include_unreadable_bridge_warning,
        host_is_hackintosh=host_is_hackintosh,
    )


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
