from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class FirmwareSpec:
    name: str
    root: str
    elf: str | None
    binary: str | None
    config: str | None
    symbols: str | None
    valid_basic_blocks: str | None

    def to_dict(self) -> dict:
        return asdict(self)


TARGET_ALIASES: dict[str, list[str]] = {
    "riot-gnrc_networking": ["riot-gnrc_networking"],
    "riot-ccn-lite-relay": ["riot-ccn-lite-relay"],
    "6LoWPAN_Receiver": ["6LoWPAN_Receiver"],
    "Gateway": ["Gateway"],
    "GPSTracker": ["GPSTracker", "uEmu.GPSTracker"],
    "utasker_MODBUS": ["utasker_MODBUS", "uEmu.uTasker_MODBUS"],
    "utasker_USB": ["utasker_USB", "uEmu.uTaskerV1.4_USB_STM32429ZI"],
    "Zephyr_SocketCan": ["Zepyhr_SocketCan", "uEmu.zephyrsocketcan", "Zephyr_SocketCan"],
    "CNC": ["CNC"],
    "PLC": ["PLC"],
    "Heat Press": ["Heat_Press", "Heat Press"],
    "Reflow Oven": ["Reflow_Oven", "Reflow Oven"],
    "Robot": ["Robot"],
    "Soldering Iron": ["Soldering_Iron", "Soldering Iron"],
    "RF_Door_Lock": ["RF_Door_Lock"],
    "Thermostat": ["Thermostat"],
    "XML_Parser": ["XML_Parser"],
    "3DPrinter": ["3Dprinter", "3DPrinter"],
}


def _normalize_name(value: str) -> str:
    return "".join(ch.lower() for ch in value if ch.isalnum())


def index_firmwares(root: Path) -> dict[str, FirmwareSpec]:
    specs: dict[str, FirmwareSpec] = {}
    for entry in sorted(root.iterdir()):
        if not entry.is_dir():
            continue

        elf = next((str(p.resolve()) for p in entry.glob("*.elf")), None)
        binary = next((str(p.resolve()) for p in entry.glob("*.bin")), None)
        config = str((entry / "config.yml").resolve()) if (entry / "config.yml").exists() else None
        symbols = str((entry / "syms.yml").resolve()) if (entry / "syms.yml").exists() else None
        valid_basic_blocks = (
            str((entry / "valid_basic_blocks.txt").resolve())
            if (entry / "valid_basic_blocks.txt").exists()
            else None
        )
        specs[entry.name] = FirmwareSpec(
            name=entry.name,
            root=str(entry.resolve()),
            elf=elf,
            binary=binary,
            config=config,
            symbols=symbols,
            valid_basic_blocks=valid_basic_blocks,
        )
    return specs


def match_firmware(target: str, specs: dict[str, FirmwareSpec]) -> FirmwareSpec | None:
    candidates = TARGET_ALIASES.get(target, [target])
    lowered = {name.lower(): spec for name, spec in specs.items()}
    normalized = {_normalize_name(name): spec for name, spec in specs.items()}
    for candidate in candidates:
        if candidate in specs:
            return specs[candidate]
        if candidate.lower() in lowered:
            return lowered[candidate.lower()]
        if _normalize_name(candidate) in normalized:
            return normalized[_normalize_name(candidate)]
    if _normalize_name(target) in normalized:
        return normalized[_normalize_name(target)]
    return None
