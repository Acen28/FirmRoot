from __future__ import annotations

import re

from models import CrashEvidence


EXIT_RE = re.compile(
    r"\[icicle\] exited with:\s+(?P<exception>.+?)\s+\(icount = (?P<icount>\d+)\)(?:, active_irq = (?P<irq>\d+))?"
)
BACKTRACE_HEADER_RE = re.compile(r"^\[icicle\] callstack:$")
LAST_BLOCKS_HEADER_RE = re.compile(r"^\[icicle\] last blocks:$")
REGISTERS_HEADER_RE = re.compile(r"^registers:$")
HEX_RE = re.compile(r"0x[0-9a-fA-F]+")
UNHANDLED_RE = re.compile(
    r"UnhandledException\(code=(?P<code>[^,]+), value=(?P<value>0x[0-9a-fA-F]+)\)"
)
BB_RE = re.compile(r"Basic Block:\s+addr=\s*(?P<addr>0x[0-9a-fA-F]+)")
MEM_EVENT_RE = re.compile(
    r">>>\s+(?P<kind>Read|Write):\s+addr=\s*(?P<addr>0x[0-9a-fA-F]+)(?:\[SP:(?P<spoff>[^\]]+)\])?\s+size=(?P<size>\d+)\s+data=(?P<data>0x[0-9a-fA-F]+)\s+\(pc\s+(?P<pc>0x[0-9a-fA-F]+)\)"
)


def parse_multifuzz_replay_log(crash_id: str, text: str) -> CrashEvidence:
    evidence = CrashEvidence(crash_id=crash_id)
    lines = text.splitlines()

    section = None
    for line in lines:
        stripped = line.strip()
        exit_match = EXIT_RE.search(stripped)
        if exit_match:
            evidence.exception_type = exit_match.group("exception")
            if exit_match.group("irq") is not None:
                evidence.active_irq = int(exit_match.group("irq"))

        unhandled = UNHANDLED_RE.search(stripped)
        if unhandled:
            evidence.exception_type = unhandled.group("code")
            evidence.fault_address = int(unhandled.group("value"), 16)

        if BACKTRACE_HEADER_RE.match(stripped):
            section = "backtrace"
            continue
        if LAST_BLOCKS_HEADER_RE.match(stripped):
            section = "last_blocks"
            continue
        if REGISTERS_HEADER_RE.match(stripped):
            section = "registers"
            continue
        if not stripped:
            section = None
            continue

        if section == "backtrace":
            evidence.backtrace.append(stripped)
        elif section == "last_blocks":
            evidence.last_blocks.append(stripped)
        elif section == "registers" and ":" in stripped:
            reg, value = stripped.split(":", 1)
            evidence.registers[reg.strip()] = value.strip()

        if evidence.fault_pc is None and "pc=" in stripped:
            maybe_pc = re.search(r"pc=(0x[0-9a-fA-F]+)", stripped)
            if maybe_pc:
                evidence.fault_pc = int(maybe_pc.group(1), 16)

    if evidence.fault_pc is None:
        for line in evidence.backtrace:
            m = HEX_RE.search(line)
            if m:
                evidence.fault_pc = int(m.group(0), 16)
                break

    return evidence


def parse_fuzzware_analysis_text(crash_id: str, text: str) -> CrashEvidence:
    evidence = CrashEvidence(crash_id=crash_id)
    current_block = None
    mem_events = []

    for line in text.splitlines():
        stripped = line.strip()
        bb = BB_RE.search(stripped)
        if bb:
            current_block = bb.group("addr")
            evidence.last_blocks.append(current_block)
            continue

        mem = MEM_EVENT_RE.search(stripped)
        if mem:
            mem_events.append(
                {
                    "kind": mem.group("kind"),
                    "addr": mem.group("addr"),
                    "size": int(mem.group("size")),
                    "data": mem.group("data"),
                    "pc": mem.group("pc"),
                    "block": current_block,
                }
            )
            continue

        unhandled = UNHANDLED_RE.search(stripped)
        if unhandled:
            evidence.exception_type = unhandled.group("code")
            evidence.fault_address = int(unhandled.group("value"), 16)

        if evidence.fault_pc is None and stripped.startswith("0x"):
            token = stripped.split(":", 1)[0]
            if token.startswith("0x"):
                try:
                    evidence.fault_pc = int(token, 16)
                except ValueError:
                    pass

    if mem_events:
        evidence.notes["memory_events"] = mem_events[:50]
    return evidence
