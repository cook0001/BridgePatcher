"""
utilities.py: Utility functions for BridgePatcher
"""

import os
import re
import sys
import math
import stat
import atexit
import shutil
import logging
import secrets
import zipfile
import argparse
import binascii
import plistlib
import contextlib
import subprocess
import ctypes
import fcntl
import py_sip_xnu

from pathlib import Path, PurePosixPath
from typing import Callable, Optional

from .. import constants

from ..detections import ioreg

from ..datasets import (
    sip_data,
    model_array
)


def merge_boot_args(current: str, additions: str) -> str:
    """
    Merge boot-arg tokens into an existing boot-args string.

    - Flags ("-v") and exact duplicates are only added once.
    - "key=value" tokens replace an existing token with the same key in place
      (e.g. "debug=0x144" replaces "debug=0x100") instead of being appended.
      XNU only reads the first occurrence of a boot-arg, so an appended second
      "debug=" or "agdpmod=" would otherwise be silently ignored.
    - Duplicate keys already present in `current` are collapsed to one entry.
    """
    tokens = []
    key_index = {}

    def _put(token: str) -> None:
        if "=" in token:
            k = token.split("=", 1)[0]
            if k in key_index:
                tokens[key_index[k]] = token
                return
            key_index[k] = len(tokens)
        elif token in tokens:
            return
        tokens.append(token)

    for t in (current or "").split():
        if "=" in t and t.split("=", 1)[0] in key_index:
            continue  # keep the first one, the value XNU actually reads
        _put(t)
    for t in (additions or "").split():
        _put(t)
    return " ".join(tokens)


# boot.efi hands boot-args to the kernel in boot_args->CommandLine[BOOT_LINE_LENGTH],
# BOOT_LINE_LENGTH = 1024 including the terminating NUL (OpenCorePkg
# Include/Apple/IndustryStandard/AppleBootArgs.h). OpenCore uses the same limit and
# refuses to append any argument that doesn't fit (OcAppendArgumentToCmd()).
BOOT_ARGS_MAX_LENGTH = 1024 - 1

# Arguments OpenCore's picker hotkeys append on top of the stored boot-args
# (OcBootManagementLib/HotKeySupport.c). Leave room for them, or the hotkey
# silently does nothing.
BOOT_ARGS_HOTKEY_ARGS = ["-v", "-no_compat_check", "kcsuffix=release", "slide=0"]
BOOT_ARGS_BUDGET = BOOT_ARGS_MAX_LENGTH - sum(len(a) + 1 for a in BOOT_ARGS_HOTKEY_ARGS)


def truncate_boot_args(boot_args: str, limit: int = BOOT_ARGS_BUDGET) -> tuple:
    """
    Shorten boot-args to at most `limit` characters by dropping whole arguments.

    A boot-args string that doesn't fit is cut off mid-argument by whatever copies it
    into the fixed-size buffer ("amfi=0x80" can arrive as "amfi=0x8"), so a value
    the kernel or a kext reads can end up wrong. Dropping whole arguments from the
    end at least keeps every remaining argument intact.

    Returns (boot_args, dropped): the shortened string and the arguments that were
    removed, in their original order. Nothing is dropped if the string already fits.
    """
    tokens = (boot_args or "").split()
    dropped = []
    while tokens and len(" ".join(tokens)) > limit:
        dropped.insert(0, tokens.pop())
    return " ".join(tokens), dropped


def is_t2_mac(model: str, global_constants=None) -> bool:
    """
    Return True if the given model has a T2 security chip.

    model_array.T2Macs is the single source of truth. The previous fallback
    read global_constants.device_properties, an attribute Constants never had,
    so every non-T2 model raised AttributeError instead of returning False
    (breaking e.g. CatalinaBCM5701Ethernet.kext injection on non-T2 Macs).
    global_constants is kept only for call-site compatibility.
    """
    return model in model_array.T2Macs


def model_uses_amfipass(model: str, global_constants=None) -> bool:
    """
    Return True when BuildSecurity injects AMFIPass.kext for this model.

    T2 Macs never inject AMFIPass (they do not receive root patches on Tahoe).
    Pre-Sonoma non-T2 Macs always inject it; Sonoma/Sequoia non-T2 Macs
    (iMac19,1 and iMac19,2) inject it when SIP is lowered for root patching
    (such as Modern Audio on macOS Tahoe).
    """
    from ..datasets import os_data, smbios_data

    if is_t2_mac(model):
        return False
    spec = smbios_data.smbios_dictionary.get(model)
    if spec is None:
        return False
    max_os = spec["Max OS Supported"]
    if max_os < os_data.os_data.sonoma:
        return True
    if max_os < os_data.os_data.tahoe and global_constants is not None:
        return bool(
            global_constants.sip_status is False
            or global_constants.custom_sip_value
            or global_constants.disable_cs_lv
            or global_constants.disable_amfi
        )
    return False


def outdated_host_os_warning(global_constants, include_t2_bridgeos_note: bool = True) -> tuple:
    """
    Warn when this Mac runs a macOS older than the last version Apple supports on it.

    Only checks the Mac BridgePatcher is running on: when building for another
    model (Change Model / --model), the host's macOS says nothing about the target,
    so no warning is returned. Models Apple still supports (Max OS Supported is
    max_os) have no "last supported" version and are skipped too.

    On unsupported T2 Macs the message also explains that a Tahoe installation
    does not update the T2 bridgeOS firmware unless include_t2_bridgeos_note is
    False (e.g. when t2_preflight already verified bridgeOS >= 22P).

    Returns:
        tuple: (message, App Store link or None). message is "" when there is
               nothing to warn about.
    """
    from ..datasets import os_data, smbios_data

    # Hackintoshes match a real model's SMBIOS, but none of this advice applies to them
    if getattr(global_constants, "host_is_hackintosh", False):
        return ("", None)

    computer = global_constants.computer
    real_model = getattr(computer, "real_model", None)
    custom_model = global_constants.custom_model

    if custom_model and custom_model != real_model:
        return ("", None)
    if real_model not in smbios_data.smbios_dictionary:
        return ("", None)

    last_supported = smbios_data.smbios_dictionary[real_model]["Max OS Supported"]
    detected_os = global_constants.detected_os
    if last_supported == os_data.os_data.max_os or not detected_os or detected_os >= last_supported:
        return ("", None)

    last_name = f"macOS {os_data.os_conversion.convert_kernel_to_marketing_name(last_supported)} {os_data.os_conversion.kernel_to_os(last_supported)}"
    current_name = f"macOS {os_data.os_conversion.convert_kernel_to_marketing_name(detected_os)} {os_data.os_conversion.kernel_to_os(detected_os)}"
    app_store_link = os_data.app_store_installer_links.get(last_supported)

    message = (
        f"This Mac ({real_model}) is running {current_name}, but the last macOS version Apple "
        f"officially supports on it is {last_name}.\n\n"
        f"Updating natively to {last_name} first is recommended: it brings the latest firmware "
        f"and security updates that newer macOS versions expect."
    )

    # BridgePatcher's own installer download covers Big Sur and newer; on old
    # hosts the App Store can fail because of outdated root certificates
    if last_supported >= os_data.os_data.big_sur:
        message += (
            f"\n\nIf the App Store can't download {last_name} on this Mac, use "
            "Create macOS Installer in the main menu instead."
        )

    if include_t2_bridgeos_note and is_t2_mac(real_model):
        message += (
            "\n\nBefore you start - update T2 bridgeOS firmware\n\n"
            "Unsupported T2 Macs do not receive T2 bridgeOS (iBridge) firmware updates during a "
            "macOS Tahoe installation. If your Mac is coming directly from an older macOS version "
            f"(such as {current_name}), running Tahoe on an outdated "
            "bridgeOS can break GUI password prompts, System Settings / iCloud sign-in, Touch ID, "
            "and iPhone Mirroring (even when login and Terminal sudo still work).\n\n"
            "Check your current T2 firmware version in Terminal with "
            "'system_profiler SPiBridgeDataType'. Before installing macOS Tahoe, update your T2 "
            f"firmware to the latest release by installing or updating natively to {last_name} "
            "first (for example via Option + Command + R Internet Recovery), or by running a "
            "DFU Revive / Restore from a second Mac."
        )

    return (message, app_store_link)


def macpro71_has_patchable_pcie_expansion(computer) -> bool:
    """
    Return True when a MacPro7,1 has a non-stock PCIe GPU or wireless expansion
    card that BridgePatcher can root-patch.

    Stock MacPro7,1 hardware (AMD Polaris/Vega/Navi GPUs and Broadcom
    AppleBCMWLANBusInterfacePCIe Wi-Fi) runs natively with a sealed SSV.
    """
    if computer is None or getattr(computer, "real_model", None) != "MacPro7,1":
        return False

    from ..detections import device_probe

    patchable_amd_archs = {
        device_probe.AMD.Archs.TeraScale_1,
        device_probe.AMD.Archs.TeraScale_2,
        device_probe.AMD.Archs.Legacy_GCN_7000,
        device_probe.AMD.Archs.Legacy_GCN_8000,
        device_probe.AMD.Archs.Legacy_GCN_9000,
    }
    patchable_nvidia_archs = {
        device_probe.NVIDIA.Archs.Tesla,
        device_probe.NVIDIA.Archs.Kepler,
        device_probe.NVIDIA.Archs.Maxwell,
        device_probe.NVIDIA.Archs.Pascal,
    }
    for gpu in getattr(computer, "gpus", None) or []:
        arch = getattr(gpu, "arch", None)
        if isinstance(gpu, device_probe.AMD) and arch in patchable_amd_archs:
            return True
        if isinstance(gpu, device_probe.NVIDIA) and arch in patchable_nvidia_archs:
            return True

    wifi = getattr(computer, "wifi", None)
    if (
        isinstance(wifi, device_probe.Atheros)
        and getattr(wifi, "chipset", None) == device_probe.Atheros.Chipsets.AirPortAtheros40
    ):
        return True
    if isinstance(wifi, device_probe.Broadcom) and getattr(wifi, "chipset", None) in {
        device_probe.Broadcom.Chipsets.AirPortBrcm4360,
        device_probe.Broadcom.Chipsets.AirportBrcmNIC,
        device_probe.Broadcom.Chipsets.AirPortBrcmNICThirdParty,
        device_probe.Broadcom.Chipsets.AirPortBrcm4331,
        device_probe.Broadcom.Chipsets.AirPortBrcm43224,
    }:
        return True

    return False


def host_blocks_root_patching(computer, global_constants=None) -> bool:
    """
    Return True when the running host is an Apple T2 Mac whose system volume
    should stay sealed instead of running root patching.

    - Inspects only the running host (computer.real_model / t2_chip), never
      custom_model (EFI build target).
    - Never blocks T1 Macs (MacBookPro13,2/13,3/14,2/14,3), legacy non-T2 Macs,
      or Hackintoshes (including Hackintoshes spoofing iMacPro1,1 or MacPro7,1).
    - Exempts MacPro7,1 when a patchable non-stock PCIe GPU or Wi-Fi expansion
      card is installed.
    """
    if getattr(global_constants, "host_is_hackintosh", False) is True:
        return False
    if computer is None:
        return False
    real_model = getattr(computer, "real_model", None)
    if not is_t2_mac(real_model) and getattr(computer, "t2_chip", False) is not True:
        return False
    if real_model == "MacPro7,1" and macpro71_has_patchable_pcie_expansion(computer):
        return False
    return True


def root_volume_has_patches_to_revert(xnu_major: int = 0) -> bool:
    """
    Return True if the booted volume has a patcher manifest or a broken APFS
    system volume seal that 'Revert Root Patches' can undo.
    """
    if find_any_patcher_manifest() is not None:
        return True
    if xnu_major and xnu_major < 20:
        return False
    try:
        output = subprocess.run(
            ["/usr/sbin/diskutil", "info", "-plist", "/"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout
        info = plistlib.loads(output)
    except Exception:
        return False
    return "Broken" in str(info.get("Sealed", ""))

def hexswap(input_hex: str):
    hex_pairs = [input_hex[i : i + 2] for i in range(0, len(input_hex), 2)]
    hex_rev = hex_pairs[::-1]
    hex_str = "".join(["".join(x) for x in hex_rev])
    return hex_str.upper()


def string_to_hex(input_string):
    if not (len(input_string) % 2) == 0:
        input_string = "0" + input_string
    input_string = hexswap(input_string)
    input_string = binascii.unhexlify(input_string)
    return input_string


def human_fmt(num):
    for unit in ["B", "KB", "MB", "GB", "TB", "PB"]:
        if abs(num) < 1000.0:
            return "%3.1f %s" % (num, unit)
        num /= 1000.0
    return "%.1f %s" % (num, "EB")


def seconds_to_readable_time(seconds) -> str:
    """
    Convert seconds to a readable time format

    Parameters:
        seconds (int | float | str): Seconds to convert

    Returns:
        str: Readable time format
    """
    seconds = int(seconds)
    time = ""

    if 0 <= seconds < 60:
        return "Less than a minute "
    if seconds < 0:
        return "Indeterminate time "

    years, seconds = divmod(seconds, 31536000)
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)

    if years > 0:
        return "Over a year"
    if days > 0:
        if days > 31:
            return "Over a month"
        time += f"{days}d "
    if hours > 0:
        time += f"{hours}h "
    if minutes > 0:
        time += f"{minutes}m "
    #if seconds > 0:
    #    time += f"{seconds}s"
    return time


def header(lines):
    lines = [i for i in lines if i is not None]
    total_length = len(max(lines, key=len)) + 4
    logging.info("#" * (total_length))
    for line in lines:
        left_side = math.floor(((total_length - 2 - len(line.strip())) / 2))
        logging.info("#" + " " * left_side + line.strip() + " " * (total_length - len("#" + " " * left_side + line.strip()) - 1) + "#")
    logging.info("#" * total_length)


RECOVERY_STATUS = None


def check_recovery():
    global RECOVERY_STATUS  # pylint: disable=global-statement # We need to cache the result

    if RECOVERY_STATUS is None:
        RECOVERY_STATUS = Path("/System/Library/BaseSystem").exists()

    return RECOVERY_STATUS


def get_disk_path():
    root_partition_info = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", "/"], stdout=subprocess.PIPE).stdout.decode().strip().encode())
    root_mount_path = root_partition_info["DeviceIdentifier"]
    root_mount_path = root_mount_path[:-2] if root_mount_path.count("s") > 1 else root_mount_path
    return root_mount_path


def check_if_root_is_apfs_snapshot():
    root_partition_info = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", "/"], stdout=subprocess.PIPE).stdout.decode().strip().encode())
    try:
        is_snapshotted = root_partition_info["APFSSnapshot"]
    except KeyError:
        is_snapshotted = False
    return is_snapshotted


def check_seal():
    # 'Snapshot Sealed' property is only listed on booted snapshots
    sealed = subprocess.run(["/usr/sbin/diskutil", "apfs", "list"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if "Snapshot Sealed:           Yes" in sealed.stdout.decode():
        return True
    else:
        return False

def root_patch_manifest_path(root_path: str = "") -> Path:
    """
    Root patch manifest on the system volume (under root_path, ie. a mounted
    snapshot), or None if there is none

    The current name wins; a manifest under the legacy name was written by an
    install from before the rename to BridgePatcher.
    """
    for manifest in (constants.ROOT_PATCH_MANIFEST, constants.LEGACY_ROOT_PATCH_MANIFEST):
        path = Path(f"{root_path}{manifest}")
        if path.is_file():
            return path
    return None


def manifest_patcher_version(manifest: dict):
    """
    Version of the app that wrote a root patch manifest, or None

    Manifests written before the rename to BridgePatcher store it under the
    legacy key.
    """
    if not isinstance(manifest, dict):
        return None
    for key in (constants.ROOT_PATCH_MANIFEST_VERSION_KEY, constants.LEGACY_ROOT_PATCH_MANIFEST_VERSION_KEY):
        if manifest.get(key):
            return manifest[key]
    return None


def find_any_patcher_manifest(root_path: Path = None):
    """
    Search common locations for any root-volume manifest left behind by a
    previous root patch, regardless of which patcher version originally wrote
    it - BridgePatcher (constants.ROOT_PATCH_MANIFEST_NAME), a legacy install of
    it or Dortania's patcher (constants.LEGACY_ROOT_PATCH_MANIFEST_NAME).

    Returns the Path to the first manifest found, or None if none exists.
    """
    if root_path is None:
        root_path = Path("/")

    search_dirs = [
        root_path / "System" / "Library" / "CoreServices",
        root_path / "Library" / "Application Support" / "Dortania",
    ]

    for directory in search_dirs:
        try:
            if not directory.is_dir():
                continue
            for candidate in directory.iterdir():
                # Note: 'pathlib.Path.glob()' matches case-sensitively even on
                # case-insensitive filesystems (default macOS APFS included),
                # since the pattern matching itself happens in Python, not the OS.
                # The real manifest files are mixed-case, which a lowercase glob
                # pattern will never match, so match case-insensitively instead.
                # Legacy installs also wrote variants of the legacy name (ie. a
                # "-Lifecycle" copy), so that one is matched as a prefix.
                name = candidate.name.lower()
                if candidate.is_file() and (
                    name == constants.ROOT_PATCH_MANIFEST_NAME.lower()
                    or name.startswith(Path(constants.LEGACY_ROOT_PATCH_MANIFEST_NAME).stem.lower())
                ):
                    return candidate
        except (OSError, PermissionError):
            continue

    return None


def csr_decode(os_sip):
    sip_int = py_sip_xnu.SipXnu().get_sip_status().value
    for i,  current_sip_bit in enumerate(sip_data.system_integrity_protection.csr_values):
        if sip_int & (1 << i):
            sip_data.system_integrity_protection.csr_values[current_sip_bit] = True

    # Can be adjusted to whatever OS needs patching
    sip_needs_change = all(sip_data.system_integrity_protection.csr_values[i] for i in os_sip)
    if sip_needs_change is True:
        return False
    else:
        return True


def friendly_hex(integer: int):
    return "{:02X}".format(integer)

sleep_process = None

def disable_sleep_while_running():
    global sleep_process
    logging.info("Disabling Idle Sleep")
    if sleep_process is None:
        # If sleep_process is active, we'll just keep it running
        sleep_process = subprocess.Popen(["/usr/bin/caffeinate", "-d", "-i", "-s"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # Ensures that if we don't properly close the process, 'atexit' will for us
    atexit.register(enable_sleep_after_running)

def enable_sleep_after_running():
    global sleep_process
    if sleep_process:
        logging.info("Re-enabling Idle Sleep")
        sleep_process.kill()
        sleep_process = None


def check_kext_loaded(bundle_id: str) -> str:
    """
    Checks if a kext is loaded

    Parameters:
        bundle_id (str): The bundle ID of the kext to check

    Returns:
        str: The version of the kext if it is loaded, or "" if it is not loaded
    """
    # Name (Version) UUID <Linked Against>
    # no UUID for kextstat
    pattern = re.compile(re.escape(bundle_id) + r"\s+\((?P<version>.+)\)")

    args = ["/usr/sbin/kextstat", "-list-only", "-bundle-id", bundle_id]

    if Path("/usr/bin/kmutil").exists():
        args = ["/usr/bin/kmutil", "showloaded", "--list-only", "--variant-suffix", "release", "--optional-identifier", bundle_id]

    kext_loaded = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if kext_loaded.returncode != 0:
        return ""
    output = kext_loaded.stdout.decode()
    if not output.strip():
        return ""
    match = pattern.search(output)
    if match:
        return match.group("version")
    return ""


def modern_audio_root_patch_installed() -> bool:
    """
    Whether the "Modern Audio" root patch is installed on the booted system.

    Only meaningful on macOS Tahoe: Apple removed AppleHDA.kext there, so finding it
    in /System/Library/Extensions means root patching put it back.
    """
    return Path("/System/Library/Extensions/AppleHDA.kext").exists()


def t1_tahoe_kexts_loaded() -> bool:
    """
    Whether the booted EFI injected the legacy T1 kexts on macOS Tahoe.

    KernelRelayHost was removed in macOS 15.0 Beta 3, so on Tahoe it is only
    loaded when OpenCore injected the T1 kexts.
    """
    try:
        return bool(check_kext_loaded("com.apple.driver.KernelRelayHost"))
    except OSError:  # kmutil / kextstat missing (not running on macOS)
        return False


def check_secure_boot_model():
    sbm_byte = get_nvram("HardwareModel", "94B73556-2197-4702-82A8-3E1337DAFBFB", decode=False)
    if sbm_byte:
        sbm_byte = sbm_byte.replace(b"\x00", b"")
        sbm_string = sbm_byte.decode("utf-8")
        return sbm_string
    return None

def check_ap_security_policy():
    ap_security_policy_byte = get_nvram("AppleSecureBootPolicy", "94B73556-2197-4702-82A8-3E1337DAFBFB", decode=False)
    if ap_security_policy_byte:
        # Supported Apple Secure Boot Policy values:
        #     AppleImg4SbModeDisabled = 0,
        #     AppleImg4SbModeMedium   = 1,
        #     AppleImg4SbModeFull     = 2
        # Ref: https://github.com/acidanthera/OpenCorePkg/blob/f7c1a3d483fa2535b6a62c25a4f04017bfeee09a/Include/Apple/Protocol/AppleImg4Verification.h#L27-L31
        return int.from_bytes(ap_security_policy_byte, byteorder="little")
    return 0

def check_secure_boot_level():
    secure_boot_model = check_secure_boot_model()

    # x86legacy is deliberately not part of constants.sbm_values: on genuine non-T2
    # Macs, Monterey's boot.efi sets HardwareModel to x86legacy by itself, so the
    # model string alone would block root patching on every stock Mac.
    # OpenCore, however, also sets AppleSecureBootPolicy to Medium (1) when
    # SecureBootModel is x86legacy (or "Default" resolving to it on a non-T2
    # SMBIOS), while genuine non-T2 Macs report 0. In that state Apple Secure
    # Boot verifies the Kernel Collections' .im4m, which root patching breaks -
    # boot.efi then rejects BootKernelExtensions.kc (Err(0x1A), Issue #465).
    # Previously this case returned False and root patching went ahead anyway.
    if secure_boot_model == "x86legacy":
        if check_ap_security_policy() != 0:
            return True
        return False

    if secure_boot_model in constants.Constants().sbm_values:
        # OpenCorePkg logic:
        #   - If a T2 Unit is used with ApECID, will return 2
        #   - Either x86legacy or T2 without ApECID, returns 1
        #   - Disabled, returns 0
        # Ref: https://github.com/acidanthera/OpenCorePkg/blob/f7c1a3d483fa2535b6a62c25a4f04017bfeee09a/Library/OcMainLib/OpenCoreUefi.c#L490-L502
        #
        # Genuine Mac logic:
        #   - On genuine non-T2 Macs, they always return 0
        #   - T2 Macs will return based on their Startup Policy (Full(2), Medium(1), Disabled(0))
        # Ref: https://support.apple.com/en-us/HT208198
        if check_ap_security_policy() != 0:
            return True
        else:
            return False
    return False


clear = True


def disable_cls():
    global clear
    clear = False


def cls():
    if not clear:
        return
    if check_cli_args() is None:
        # Our GUI does not support clear screen
        if not check_recovery():
            # Clear the terminal with the ANSI "erase screen, cursor home" sequence instead
            # of os.system("clear"): no shell and no program looked up on $PATH (Bandit
            # B605/B607). Only when there is a terminal - the GUI's output has none.
            if sys.stdout is not None and sys.stdout.isatty():
                sys.stdout.write("\033[2J\033[H")
                sys.stdout.flush()
        else:
            logging.info("\u001Bc")
            
def get_nvram(variable: str, uuid: str = None, *, decode: bool = False):
    # TODO: Properly fix for El Capitan, which does not print the XML representation even though we say to

    if uuid is not None:
        uuid += ":"
    else:
        uuid = ""

    nvram = ioreg.IORegistryEntryFromPath(ioreg.kIOMasterPortDefault, "IODeviceTree:/options".encode())

    value = ioreg.IORegistryEntryCreateCFProperty(nvram, f"{uuid}{variable}", ioreg.kCFAllocatorDefault, ioreg.kNilOptions)

    ioreg.IOObjectRelease(nvram)

    if not value:
        return None

    value = ioreg.corefoundation_to_native(value)

    if decode:
        if isinstance(value, bytes):
            try:
                value = value.strip(b"\0").decode()
            except UnicodeDecodeError:
                # Some sceanrios the firmware will throw garbage in
                # ie. iMac12,2 with FireWire boot-path
                value = None
        elif isinstance(value, str):
            value = value.strip("\0")
    return value


def patcher_nvram_name(variable: str) -> str:
    """
    Full name of one of the app's NVRAM variables (constants.NVRAM_VARIABLES)
    for the booted EFI, ie. "Version" -> "BridgePatcher-Version"

    EFIs built before the rename to BridgePatcher set them with the legacy prefix.
    EFIs built now delete those at boot, so a legacy Version variable means such an
    EFI is booted, and any variable under the new prefix is a stale one left in
    flash by an EFI booted earlier.
    """
    if get_nvram(f"{constants.LEGACY_NVRAM_PREFIX}Version", constants.NVRAM_GUID) is not None:
        return f"{constants.LEGACY_NVRAM_PREFIX}{variable}"
    return f"{constants.NVRAM_PREFIX}{variable}"


def get_patcher_nvram(variable: str):
    """
    Read one of the app's NVRAM variables (constants.NVRAM_VARIABLES), decoded,
    from whichever EFI is booted (see patcher_nvram_name())
    """
    return get_nvram(patcher_nvram_name(variable), constants.NVRAM_GUID, decode=True)


def get_rom(variable: str, *, decode: bool = False):
    # TODO: Properly fix for El Capitan, which does not print the XML representation even though we say to

    rom = ioreg.IORegistryEntryFromPath(ioreg.kIOMasterPortDefault, "IODeviceTree:/rom".encode())

    value = ioreg.IORegistryEntryCreateCFProperty(rom, variable, ioreg.kCFAllocatorDefault, ioreg.kNilOptions)

    ioreg.IOObjectRelease(rom)

    if not value:
        return None

    value = ioreg.corefoundation_to_native(value)

    if decode and isinstance(value, bytes):
        value = value.strip(b"\0").decode()
    return value

def get_firmware_vendor(*, decode: bool = False):
    efi = ioreg.IORegistryEntryFromPath(ioreg.kIOMasterPortDefault, "IODeviceTree:/efi".encode())
    value = ioreg.IORegistryEntryCreateCFProperty(efi, "firmware-vendor", ioreg.kCFAllocatorDefault, ioreg.kNilOptions)
    ioreg.IOObjectRelease(efi)

    if not value:
        return None

    value = ioreg.corefoundation_to_native(value)
    if decode:
        if isinstance(value, bytes):
            value = value.strip(b"\0").decode()
        elif isinstance(value, str):
            value = value.strip("\0")
    return value


def find_apfs_physical_volume(device):
    # ex: disk3s1s1
    # return: [disk0s2]
    disk_list = None
    physical_disks = []
    try:
        disk_list = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", device], stdout=subprocess.PIPE).stdout)
    except TypeError:
        pass

    if disk_list:
        try:
            # Note: Fusion Drive Macs return multiple APFSPhysicalStores:
            # APFSPhysicalStores:
            #  - 0:
            #      APFSPhysicalStore: disk0s2
            #  - 1:
            #      APFSPhysicalStore: disk3s2
            for disk in disk_list["APFSPhysicalStores"]:
                physical_disks.append(disk["APFSPhysicalStore"])
        except KeyError:
            pass
    return physical_disks

def clean_device_path(device_path: str):
    # ex:
    #   'PciRoot(0x0)/Pci(0xA,0x0)/Sata(0x0,0x0,0x0)/HD(1,GPT,C0778F23-3765-4C8E-9BFA-D60C839E7D2D,0x28,0x64000)/EFI\OC\OpenCore.efi'
    #   'PciRoot(0x0)/Pci(0x1A,0x7)/USB(0x0,0x0)/USB(0x2,0x0)/HD(2,GPT,4E929909-2074-43BA-9773-61EBC110A670,0x64800,0x38E3000)/EFI\OC\OpenCore.efi'
    #   'PciRoot(0x0)/Pci(0x1A,0x7)/USB(0x0,0x0)/USB(0x1,0x0)/\EFI\OC\OpenCore.efi'
    # return:
    #   'C0778F23-3765-4C8E-9BFA-D60C839E7D2D'
    #   '4E929909-2074-43BA-9773-61EBC110A670'
    #   'None'

    if device_path:
        if not any(partition in device_path for partition in ["GPT", "MBR"]):
            return None
        device_path_array = device_path.split("/")
        # we can always assume [-1] is 'EFI\OC\OpenCore.efi'
        if len(device_path_array) >= 2:
            device_path_stripped = device_path_array[-2]
            device_path_root_array = device_path_stripped.split(",")
            if len(device_path_root_array) > 2:
                return device_path_root_array[2]
    return None


def find_disk_off_uuid(uuid):
    # Find disk by UUID
    disk_list = None
    try:
        disk_list = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", uuid], stdout=subprocess.PIPE).stdout)
    except TypeError:
        pass
    if disk_list:
        try:
            return disk_list["DeviceIdentifier"]
        except KeyError:
            pass
    return None

def get_free_space(disk=None):
    """
    Get free space on disk in bytes

    Parameters:
        disk (str): Path to mounted disk (or folder on disk)

    Returns:
        int: Free space in bytes
    """
    if disk is None:
        disk = "/"

    total, used, free = shutil.disk_usage(disk)
    return free

def grab_mount_point_from_disk(disk):
    data = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", disk], stdout=subprocess.PIPE).stdout.decode().strip().encode())
    return data["MountPoint"]

def monitor_disk_output(disk):
    # Returns MB written on drive
    output = subprocess.check_output(["/usr/sbin/iostat", "-Id", disk])
    output = output.decode("utf-8")
    #  Grab second last entry (last is \n)
    output = output.split(" ")
    output = output[-2]
    return output


def get_preboot_uuid() -> str:
    """
    Get the UUID of the Preboot volume
    """
    args = ["/usr/sbin/ioreg", "-a", "-n", "chosen", "-p", "IODeviceTree", "-r"]
    output = plistlib.loads(subprocess.run(args, stdout=subprocess.PIPE).stdout)
    return output[0]["apfs-preboot-uuid"].strip(b"\0").decode()


def block_os_updaters():
    # Disables any processes that would be likely to mess with
    # the root volume while we're working with it.
    bad_processes = [
        "softwareupdate",
        "SoftwareUpdate",
        "Software Update",
        "MobileSoftwareUpdate",
    ]
    output = subprocess.check_output(["/bin/ps", "-ax"])
    lines = output.splitlines()
    for line in lines:
        entry = line.split()
        pid = entry[0].decode()
        current_process = entry[3].decode()
        for bad_process in bad_processes:
            if bad_process in current_process:
                if pid != "":
                    logging.info(f"Killing Process: {pid} - {current_process.split('/')[-1]}")
                    subprocess.run(["/bin/kill", "-9", pid])
                    break

def fetch_staged_update(variant: str = "Update") -> tuple[str, str]:
    """
    Check for staged macOS update
    Supported variants:
    - Preflight
    - Update
    """

    os_build   = None
    os_version = None

    update_config = f"/System/Volumes/Update/{variant}.plist"
    if not Path(update_config).exists():
        return (None, None)
    try:
        update_staged = plistlib.load(open(update_config, "rb"))
    except:
        return (None, None)
    if "update-asset-attributes" not in update_staged:
        return (None, None)

    os_build   = update_staged["update-asset-attributes"]["Build"]
    os_version = update_staged["update-asset-attributes"]["OSVersion"]

    return os_version, os_build


def check_cli_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", help="Build OpenCore", action="store_true", required=False)
    parser.add_argument("--verbose", help="Enable verbose boot", action="store_true", required=False)
    parser.add_argument("--debug_oc", help="Enable OpenCore DEBUG", action="store_true", required=False)
    parser.add_argument("--debug_kext", help="Enable kext DEBUG", action="store_true", required=False)
    parser.add_argument("--hide_picker", help="Hide OpenCore picker", action="store_true", required=False)
    parser.add_argument("--disable_sip", help="Disable SIP", action="store_true", required=False)
    parser.add_argument("--disable_smb", help="Disable SecureBootModel", action="store_true", required=False)
    parser.add_argument("--vault", help="Enable OpenCore Vaulting", action="store_true", required=False)
    parser.add_argument("--support_all", help="Allow OpenCore on natively supported Models", action="store_true", required=False)
    parser.add_argument("--firewire", help="Enable FireWire Booting", action="store_true", required=False)
    parser.add_argument("--nvme", help="Enable NVMe Booting", action="store_true", required=False)
    parser.add_argument("--wlan", help="Enable Wake on WLAN support", action="store_true", required=False)
    # parser.add_argument("--disable_amfi", help="Disable AMFI", action="store_true", required=False)
    parser.add_argument("--moderate_smbios", help="Moderate SMBIOS Patching", action="store_true", required=False)
    parser.add_argument("--disable_tb", help="Disable Thunderbolt on 2013-2014 MacBook Pros", action="store_true", required=False)
    parser.add_argument("--force_surplus", help="Force SurPlus in all newer OSes", action="store_true", required=False)

    # Building args requiring value values (ie. --model iMac12,2)
    parser.add_argument("--model", action="store", help="Set custom model", required=False)
    parser.add_argument("--disk", action="store", help="Specifies disk to install to", required=False)
    parser.add_argument("--smbios_spoof", action="store", help="Set SMBIOS patching mode", required=False)

    # sys_patch args
    parser.add_argument("--patch_sys_vol", help="Patches root volume", action="store_true", required=False)
    parser.add_argument("--unpatch_sys_vol", help="Unpatches root volume, EXPERIMENTAL", action="store_true", required=False)
    parser.add_argument("--prepare_for_update", help="Prepares host for macOS update, ex. clean /Library/Extensions", action="store_true", required=False)
    parser.add_argument("--cache_os", help="Caches patcher files (ex. KDKs) for incoming OS in Preflight.plist", action="store_true", required=False)
    parser.add_argument("--stage_t2_wifi_firmware", help="Stage verified donor Broadcom Wi-Fi firmware into /usr/local/share/firmware/wifi/ (SSV-safe)", action="store_true", required=False)
    parser.add_argument("--t2_wifi_source", action="store", help="Donor firmware folder, mounted pre-Tahoe macOS volume, or official macOS installer (.app/.pkg/.dmg/.zip) for --stage_t2_wifi_firmware", required=False)
    parser.add_argument("--t2_wifi_target", action="store", help="Target macOS volume mount point for --stage_t2_wifi_firmware (default: /)", required=False)
    parser.add_argument("--t2_wifi_fetch_apple", help="Download only the required firmware slices (~60 MB) from Apple's official macOS update CDN when no local donor is available", action="store_true", required=False)

    # validation args
    parser.add_argument("--validate", help="Runs Validation Tests for CI", action="store_true", required=False)

    # GUI args
    parser.add_argument("--gui_patch", help="Starts GUI in Root Patcher", action="store_true", required=False)
    parser.add_argument("--gui_unpatch", help="Starts GUI in Root Unpatcher", action="store_true", required=False)
    parser.add_argument("--auto_patch", help="Check if patches are needed and prompt user", action="store_true", required=False)
    parser.add_argument("--auto_root_patch_update", help="Finish an automatic root patch update at boot (only run by its one-shot LaunchDaemon, as root)", action="store_true", required=False)
    parser.add_argument("--auto_root_patch_restart", help="Restart the Mac once a prepared automatic root patch update was postponed for too long (only run by its one-shot LaunchDaemon, as root)", action="store_true", required=False)
    parser.add_argument("--update_installed", help="Prompt user to finish updating via GUI", action="store_true", required=False)
    parser.add_argument("--check_updates", help="Check for patcher updates in the background (update-check LaunchAgent), opens the patcher only if one is found", action="store_true", required=False)
    # Both of these are GUI-side switches, not CLI-mode triggers: they are
    # deliberately absent from the "did the user ask for CLI mode" check below,
    # so passing them still opens the normal GUI. They only need to exist here
    # because parse_args() aborts the whole app on an unrecognised argument.
    # "--developer" takes an optional value (nargs="?") purely for backwards
    # compatibility: as a plain store it demanded one, so passing just
    # "--developer" - the documented usage, and what application_entry.py looks
    # for in sys.argv - made argparse exit(2) and killed the launch.
    parser.add_argument("--developer", nargs="?", const=True, default=None, help="Force True Developer Mode", required=False)
    parser.add_argument("--disable_auto_update", help="Disable automatic installation of updates (updates are still checked for and offered), equivalent to Settings > \"Turn Off Auto Updates\"", action="store_true", required=False)

    args = parser.parse_args()
    if not (
        args.build or
        args.patch_sys_vol or
        args.unpatch_sys_vol or
        args.validate or
        args.auto_patch or
        args.auto_root_patch_update or
        args.auto_root_patch_restart or
        args.prepare_for_update or
        args.cache_os or
        args.stage_t2_wifi_firmware or
        args.check_updates
    ):
        return None
    else:
        return args

# Authorization Services (Security.framework), see get_admin_permission()
_SECURITY_FRAMEWORK = "/System/Library/Frameworks/Security.framework/Security"

_errAuthorizationSuccess              = 0
_errAuthorizationCanceled             = -60006
_kAuthorizationFlagDefaults           = 0
_kAuthorizationFlagInteractionAllowed = 1 << 0
_kAuthorizationFlagExtendRights       = 1 << 1
_kAuthorizationRightExecute           = b"system.privilege.admin"
_kAuthorizationEnvironmentPrompt      = b"prompt"

_AuthorizationRef = ctypes.c_void_p


class _AuthorizationItem(ctypes.Structure):
    _fields_ = [
        ("name",        ctypes.c_char_p),
        ("valueLength", ctypes.c_size_t),
        ("value",       ctypes.c_void_p),
        ("flags",       ctypes.c_uint32),
    ]


class _AuthorizationItemSet(ctypes.Structure):
    _fields_ = [
        ("count", ctypes.c_uint32),
        ("items", ctypes.POINTER(_AuthorizationItem)),
    ]


_security_framework = None


def _authorization_services() -> ctypes.CDLL:
    """
    Security.framework with the argument/return types of the Authorization Services
    functions get_admin_permission() calls, loaded once.
    """
    global _security_framework
    if _security_framework is not None:
        return _security_framework

    security = ctypes.CDLL(_SECURITY_FRAMEWORK)

    security.AuthorizationCreate.argtypes = [
        ctypes.POINTER(_AuthorizationItemSet), ctypes.POINTER(_AuthorizationItemSet),
        ctypes.c_uint32, ctypes.POINTER(_AuthorizationRef),
    ]
    security.AuthorizationCreate.restype = ctypes.c_int32

    security.AuthorizationCopyRights.argtypes = [
        _AuthorizationRef, ctypes.POINTER(_AuthorizationItemSet), ctypes.POINTER(_AuthorizationItemSet),
        ctypes.c_uint32, ctypes.POINTER(ctypes.POINTER(_AuthorizationItemSet)),
    ]
    security.AuthorizationCopyRights.restype = ctypes.c_int32

    security.AuthorizationExecuteWithPrivileges.argtypes = [
        _AuthorizationRef, ctypes.c_char_p, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_char_p), ctypes.c_void_p,
    ]
    security.AuthorizationExecuteWithPrivileges.restype = ctypes.c_int32

    security.AuthorizationFree.argtypes = [_AuthorizationRef, ctypes.c_uint32]
    security.AuthorizationFree.restype = ctypes.c_int32

    _security_framework = security
    return security


def get_admin_permission(action: str = "/usr/bin/whoami", args: list =None, reason: str = "BridgePatcher needs your administrative permission"):
    """
    run the give action as root without using the Privileged Helper Tool

    * action: a str path to the progra being executed
    * args: a list of all the arguments to be sent to the program
    * reason: the message that tells the user why they are seeing this format it like this: why you are seeing this (e.g "BridgePatcher needs your administrative permission") and what will [...]
    * confirm_button: the name of the OK button that is desplayed to the user if the default doesn't work
    * deny_button: the name of the Cancel button that is desplayed to the user if the default doesn't work
    """
    if not isinstance(reason, str) or not reason:
        # A non-str here (e.g. a bound method) used to raise "encoding without a string argument"
        logging.warning(f"get_admin_permission() called with invalid reason {type(reason).__name__}, using default prompt")
        reason = "BridgePatcher needs your administrative permission"
    # Callers hand us whatever they built their argv from: str, bytes, and very often
    # pathlib.Path (e.g. install.py: ["/bin/mkdir", "-p", mount_path / "EFI"]).
    # bytes(<Path>, encoding="utf-8") raises "TypeError: encoding without a string
    # argument", which aborted every elevated command containing a Path as soon as the
    # Privileged Helper Tool was unusable. Normalise everything to bytes instead.
    def _as_arg_bytes(value) -> bytes:
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        if isinstance(value, (str, os.PathLike)):
            return os.fsencode(value)
        return str(value).encode("utf-8")

    action_bytes = _as_arg_bytes(action)
    if args is None:
        byte_args: list = []
        return_args = [os.fsdecode(action_bytes)]
    else:
        byte_args = [_as_arg_bytes(arg) for arg in args]
        return_args = [os.fsdecode(action_bytes)] + [os.fsdecode(arg) for arg in byte_args]
    # Authorization Services through ctypes, not PyObjC: AuthorizationRights/-Environment
    # are structs holding raw char*/void* pointers, which PyObjC doesn't support. Its
    # converted copies of the right name, the prompt text and the argument strings weren't
    # guaranteed to outlive the call, so the Security framework could read freed memory
    # and the app crashed with "segmentation fault" while installing OpenCore whenever the
    # Privileged Helper Tool was unusable. Every buffer below stays referenced by a local
    # until the call has returned.
    security = _authorization_services()
    auth_ref = _AuthorizationRef()
    status = security.AuthorizationCreate(None, None, _kAuthorizationFlagDefaults, ctypes.byref(auth_ref))
    if status != _errAuthorizationSuccess:
        return subprocess.CompletedProcess(args=return_args, returncode=2, stderr=f"AuthorizationCreate failed with status {status}")

    try:
        right_items = (_AuthorizationItem * 1)(_AuthorizationItem(_kAuthorizationRightExecute, 0, None, 0))
        rights = _AuthorizationItemSet(1, right_items)

        prompt = bytes(reason, encoding="utf-8")
        prompt_buffer = ctypes.create_string_buffer(prompt, len(prompt) + 1)
        environment_items = (_AuthorizationItem * 1)(
            _AuthorizationItem(_kAuthorizationEnvironmentPrompt, len(prompt), ctypes.cast(prompt_buffer, ctypes.c_void_p), 0)
        )
        environment = _AuthorizationItemSet(1, environment_items)

        status = security.AuthorizationCopyRights(
            auth_ref,
            ctypes.byref(rights),
            ctypes.byref(environment),
            _kAuthorizationFlagInteractionAllowed | _kAuthorizationFlagExtendRights,
            None,
        )

        if status == _errAuthorizationCanceled:
            return subprocess.CompletedProcess(args=return_args, returncode=1, stdout="User canceled the request")

        if status != _errAuthorizationSuccess:
            return subprocess.CompletedProcess(args=return_args, returncode=2, stderr=f"AuthorizationCopyRights failed with status {status}")

        # NULL-terminated char* array, as AuthorizationExecuteWithPrivileges() expects
        argv = (ctypes.c_char_p * (len(byte_args) + 1))(*byte_args, None)
        status = security.AuthorizationExecuteWithPrivileges(
            auth_ref,
            action_bytes,
            _kAuthorizationFlagDefaults,
            argv,
            None,
        )

        if status == _errAuthorizationCanceled:
            return subprocess.CompletedProcess(args=return_args, returncode=1, stdout="User canceled the request")

        if status != _errAuthorizationSuccess:
            return subprocess.CompletedProcess(args=return_args, returncode=2, stderr=f"AuthorizationExecuteWithPrivileges failed with status {status}")
# fix the success logic of mount root volume
        return subprocess.CompletedProcess(args=return_args, returncode=0, stdout="Running as root succeeded")

    except Exception:
        logging.error("Running as root failed")
        logging.exception("Stack Trace:")
        return subprocess.CompletedProcess(args=return_args, returncode=2, stderr="Running as root failed")

    finally:
        security.AuthorizationFree(auth_ref, _kAuthorizationFlagDefaults)


# Held (shared) by every running GUI, see hold_gui_lock() and gui_running()
_gui_lock_file = None


def _gui_lock_path() -> Path:
    # Per user, so another user's open patcher doesn't stop this user's background checks
    return Path.home() / "Library" / "Caches" / constants.Constants().bundle_identifier / "gui.lock"


def _open_gui_lock() -> int:
    path = _gui_lock_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)


def hold_gui_lock() -> None:
    """
    Mark this process as a running GUI until it exits

    Every GUI runs its own periodic update check (gui_entry.py PatcherApp), so the
    update-check LaunchAgent may skip while one runs. Replaces matching process
    command lines, which also counted processes that never check for updates
    (an auto patcher waiting on its dialog, a stuck background job).
    """
    global _gui_lock_file
    if _gui_lock_file is not None:
        return
    try:
        _gui_lock_file = _open_gui_lock()
        fcntl.flock(_gui_lock_file, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except OSError as e:
        # Only costs the background check being skipped: it then opens the patcher
        # a second time when it finds an update
        logging.error(f"Failed to take the GUI lock: {e}")


def gui_running() -> bool:
    """
    Whether a GUI of this patcher (with its own update checks) is running for this user
    """
    try:
        lock_file = _open_gui_lock()
    except OSError as e:
        logging.error(f"Failed to open the GUI lock: {e}")
        return False
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except OSError as e:
        logging.error(f"Failed to check the GUI lock: {e}")
        return False
    finally:
        # Closing also releases the lock if we got it
        os.close(lock_file)
    return False


def validate_zip_members(zip_path: Path, dest_dir: Path) -> None:
    """
    Validate all entries in a ZIP archive before extraction.

    Rejects absolute paths, parent-directory traversal ('..'), Windows drive
    prefixes/backslashes, symlink entries, and any resolved path escaping dest_dir.
    """
    resolved_dest = Path(dest_dir).resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if not name or "\x00" in name:
                raise ValueError(f"Invalid archive member name in {zip_path.name}: {name!r}")
            if stat.S_ISLNK((info.external_attr >> 16) & 0o170000):
                raise ValueError(f"Refusing symlink entry in archive {zip_path.name}: {name}")
            if name.startswith(("/", "\\")) or "\\" in name:
                raise ValueError(f"Refusing unsafe path in archive {zip_path.name}: {name}")
            parts = PurePosixPath(name).parts
            if not parts or any(part == ".." for part in parts):
                raise ValueError(f"Refusing traversal path in archive {zip_path.name}: {name}")
            target = (resolved_dest / Path(*parts)).resolve(strict=False)
            if target != resolved_dest and not target.is_relative_to(resolved_dest):
                raise ValueError(f"Archive entry escapes destination directory: {name}")


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> None:
    """
    Validate every member of zip_path and extract into dest_dir.
    """
    zip_path = Path(zip_path)
    dest_dir = Path(dest_dir)
    validate_zip_members(zip_path, dest_dir)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(dest_dir)


def verify_apple_pkg_signature(pkg_path: Path) -> bool:
    """
    Verify that pkg_path is a regular file (not a symlink) carrying a valid
    Apple Software Update / Apple Root CA installer signature.
    """
    pkg_path = Path(pkg_path)
    if pkg_path.is_symlink() or not pkg_path.is_file():
        logging.error(f"Refusing package that is missing or a symlink: {pkg_path}")
        return False

    try:
        result = subprocess.run(
            ["/usr/sbin/pkgutil", "--check-signature", str(pkg_path)],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logging.error(f"Failed to verify signature of {pkg_path.name}: {exc}")
        return False

    output = f"{result.stdout or ''}\n{result.stderr or ''}"
    if result.returncode != 0:
        logging.error(f"Package signature check failed for {pkg_path.name}: {output.strip()}")
        return False

    is_apple_software = "Status: signed Apple Software" in output
    is_apple_dev_id = (
        "Status: signed by a developer certificate issued by Apple for distribution" in output
        and "1. Developer ID Installer: Apple Inc." in output
    )
    if not (is_apple_software or is_apple_dev_id) or "Apple Root CA" not in output:
        logging.error(f"Package is not signed by Apple: {pkg_path.name}")
        return False

    return True


@contextlib.contextmanager
def root_owned_staging_dir(prefix: str = "stage-", defer_cleanup: Optional[Callable[[], bool]] = None):
    """
    Create a unique root:wheel 0755 staging directory under system_lock.STATE_DIRECTORY.

    Files copied into this directory cannot be modified, unlinked, or replaced with
    symlinks by non-root processes, closing same-user TOCTOU windows between
    verification (SHA-256 / pkgutil signature) and privileged execution.

    If defer_cleanup is supplied and returns True when leaving the block, the
    caller takes responsibility for removing the staging directory later (used by
    in-app updates once /usr/sbin/installer has replaced BridgePatcher.app on disk,
    after which the old process's code signature no longer matches disk and any
    privileged helper call would fail and fall back to a password prompt).
    """
    from . import subprocess_wrapper, system_lock

    state_dir = Path(system_lock.STATE_DIRECTORY)
    if state_dir.exists() or state_dir.is_symlink():
        if not system_lock.path_is_root_only(state_dir):
            raise PermissionError(f"State directory is not root-only: {state_dir}")
    else:
        for cmd in (
            ["/bin/mkdir", "-p", str(state_dir)],
            ["/usr/sbin/chown", "root:wheel", str(state_dir)],
            ["/bin/chmod", "755", str(state_dir)],
        ):
            res = subprocess_wrapper.run_as_root(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if res.returncode != 0:
                raise PermissionError(f"Failed to initialize root state directory: {state_dir}")
        if not system_lock.path_is_root_only(state_dir):
            raise PermissionError(f"State directory is not root-only after creation: {state_dir}")

    safe_prefix = re.sub(r"[^A-Za-z0-9._-]", "_", prefix) or "stage-"
    staging_dir = state_dir / f"{safe_prefix}{secrets.token_hex(12)}"
    created = False
    try:
        for cmd in (
            ["/bin/mkdir", "-m", "0755", str(staging_dir)],
            ["/usr/sbin/chown", "root:wheel", str(staging_dir)],
            ["/bin/chmod", "0755", str(staging_dir)],
        ):
            res = subprocess_wrapper.run_as_root(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if res.returncode != 0:
                raise PermissionError(f"Failed to create root staging directory: {staging_dir}")
            if cmd[0] == "/bin/mkdir":
                created = True
        if not system_lock.path_is_root_only(staging_dir):
            raise PermissionError(f"Staging directory is not root-only: {staging_dir}")
        yield staging_dir
    finally:
        should_defer = False
        if defer_cleanup is not None:
            try:
                should_defer = bool(defer_cleanup())
            except Exception:
                should_defer = False
        if not should_defer and (created or staging_dir.exists() or staging_dir.is_symlink()):
            subprocess_wrapper.run_as_root(
                ["/bin/rm", "-rf", str(staging_dir)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )


_UPDATE_STAGING_DIR_RE = re.compile(r"^update-pkg-[0-9a-f]{24}$")


def _find_stale_update_staging_dirs() -> list:
    from . import system_lock

    state_dir = Path(system_lock.STATE_DIRECTORY)
    if not system_lock.path_is_root_only(state_dir) or not state_dir.is_dir():
        return []

    matches = []
    try:
        with os.scandir(state_dir) as entries:
            for entry in entries:
                if not _UPDATE_STAGING_DIR_RE.fullmatch(entry.name):
                    continue
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
                candidate = state_dir / entry.name
                if system_lock.path_is_root_only(candidate):
                    matches.append(candidate)
    except OSError:
        return []
    matches.sort()
    return matches


def _active_installer_commands() -> Optional[list]:
    try:
        result = subprocess.run(
            ["/bin/ps", "-axww", "-o", "command="],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return [line for line in result.stdout.splitlines() if "installer" in line]


def has_stale_update_staging_dirs() -> bool:
    """
    Fast unprivileged check for leftover update-pkg-* staging directories under
    STATE_DIRECTORY.
    """
    return bool(_find_stale_update_staging_dirs())


def cleanup_stale_update_staging_dirs(exclude: Optional[Path] = None) -> int:
    """
    Remove leftover update-pkg-* staging directories under STATE_DIRECTORY
    without ever showing an administrator password prompt.
    """
    from . import subprocess_wrapper

    candidates = _find_stale_update_staging_dirs()
    if not candidates:
        return 0

    installer_lines = _active_installer_commands()
    if installer_lines is None:
        logging.warning("Skipping stale update staging cleanup: could not inspect active installer processes")
        return 0

    exclude_resolved = Path(exclude).resolve(strict=False) if exclude is not None else None
    removed = 0
    for entry in candidates:
        if exclude_resolved is not None and entry.resolve(strict=False) == exclude_resolved:
            continue
        entry_str = str(entry)
        if any(entry_str in line or entry.name in line for line in installer_lines):
            logging.info(f"Skipping active update staging directory: {entry}")
            continue
        result = subprocess_wrapper.run_as_root_without_prompt(
            ["/bin/rm", "-rf", entry_str],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if result is None:
            # Helper unavailable (e.g. source build); never prompt on background cleanup.
            break
        if result.returncode == 0:
            removed += 1
            logging.info(f"Cleaned up stale update staging directory: {entry}")
        else:
            logging.warning(f"Failed to clean up stale update staging directory {entry} (rc={result.returncode})")
    return removed
