from __future__ import annotations

import re
from pathlib import Path

from models import CrashSample, normalize_path


MULTIFUZZ_SECTION_RE = re.compile(r"^###\s+(?P<title>.+?)\s*$", re.MULTILINE)
MULTIFUZZ_REPLAY_RE = re.compile(r"Replay:\s+`(?P<cmd>[^`]+)`")
MARKDOWN_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
INSTRUCTION_LINE_RE = re.compile(r"^\s*(?:=>\s*)?(?P<addr>0x[0-9a-fA-F]+)(?::|\s+in\b|\s+<|\s*$)", re.MULTILINE)
INLINE_PC_RE = re.compile(r"\bpc\s+(?P<addr>0x[0-9a-fA-F]+)\b", re.IGNORECASE)
INLINE_AT_ADDR_RE = re.compile(r"\bat\s+`?(?P<addr>0x[0-9a-fA-F]+)`?\b", re.IGNORECASE)
ICOUNT_RE = re.compile(r"icount\s*=\s*(?P<value>\d+)", re.IGNORECASE)
ICOUNT_MARKER_RE = re.compile(
    r"(Causing a crash at:|This results in a crash at:|Resulting in a crash at:|Crashes at:|This causes a crash at:)",
    re.IGNORECASE,
)
ROOT_CAUSE_ANCHORS = [
    re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    for pattern in (
        r"this results in .*? at\s*:?",
        r"the null packet is added .*? at\s*:?",
        r"is set to null at\s*:?",
        r"the free occurs at\s*:?",
        r"the following write causes",
        r"later, .*?corrupts .*?:",
        r"when a callback .*? it corrupts .*?\(",
        r"attempts to execute .*? at",
        r"this results in a crash at\s*:?",
    )
]

MANUAL_ROOT_INSTRUCTION_OVERRIDES = {
    ("Fuzzware", "3DPrinter", "fuzzware_39"): ["0x80020fa"],
    ("Fuzzware", "Heat_Press", "fuzzware_13"): ["0x80432"],
    ("Fuzzware", "Reflow_Oven", "fuzzware_26"): ["0x80056ee"],
    ("Fuzzware", "utasker_USB", "fuzzware_27"): ["0x800d684"],
    ("MultiFuzz", "GPSTracker", "gsm_get_imei_strtok"): ["0x80ae4"],
    # evtimer.events is cleared by `str r3, [r0, #24]` at 0x169a;
    # 0x1692 writes a different field in the same initializer.
    ("MultiFuzz", "riot-ccn-lite-relay", "ccnl_open"): ["0x169a", "0x1698", "0x15d38", "0x13570"],
    # The generic MultiFuzz section contains several commands. Keep these
    # replay-specific fault PCs out of the neighboring command descriptions.
    ("MultiFuzz", "utasker_MODBUS", "storage_display"): ["0x800ef4a"],
    ("MultiFuzz", "utasker_MODBUS", "storage_fill"): ["0x800da0e"],
}


def _clean_text(text: str) -> str:
    text = MARKDOWN_LINK_RE.sub(r"\1", text)
    return " ".join(text.split())


def _load_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _normalize_instruction(addr: str | None) -> str | None:
    if not addr:
        return None
    try:
        return hex(int(addr, 16)).lower()
    except ValueError:
        return None


def _unique_instructions(addresses: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for addr in addresses:
        normalized = _normalize_instruction(addr)
        if normalized and normalized != "0x0" and normalized not in seen:
            seen.add(normalized)
            out.append(normalized)
    return out


def _extract_instruction_lines(text: str, limit: int = 3) -> list[str]:
    found = [match.group("addr") for match in INSTRUCTION_LINE_RE.finditer(text)]
    if found:
        return _unique_instructions(found)[:limit]
    inline_at = [match.group("addr") for match in INLINE_AT_ADDR_RE.finditer(text)]
    if inline_at:
        return _unique_instructions(inline_at)[:limit]
    inline = [match.group("addr") for match in INLINE_PC_RE.finditer(text)]
    return _unique_instructions(inline)[:limit]


def _extract_ground_truth_root_instructions(text: str) -> list[str]:
    candidates: list[str] = []

    for anchor in ROOT_CAUSE_ANCHORS:
        for match in anchor.finditer(text):
            window = text[match.end(): match.end() + 1200]
            candidates.extend(_extract_instruction_lines(window, limit=3))

    if not candidates:
        for fenced in re.finditer(r"```(?P<body>.*?)```", text, re.DOTALL):
            candidates.extend(_extract_instruction_lines(fenced.group("body"), limit=2))

    if not candidates:
        candidates.extend(_extract_instruction_lines(text, limit=3))

    return _unique_instructions(candidates)


def _extract_trace_icounts(text: str) -> tuple[int | None, int | None, int | None]:
    marker_match = ICOUNT_MARKER_RE.search(text)
    if marker_match:
        pre = text[: marker_match.start()]
        post = text[marker_match.end():]
        pre_icounts = [int(m.group("value")) for m in ICOUNT_RE.finditer(pre)]
        post_icounts = [int(m.group("value")) for m in ICOUNT_RE.finditer(post)]
        root_icount = pre_icounts[-1] if pre_icounts else None
        crash_icount = post_icounts[0] if post_icounts else None
    else:
        icounts = [int(m.group("value")) for m in ICOUNT_RE.finditer(text)]
        root_icount = icounts[-2] if len(icounts) >= 2 else None
        crash_icount = icounts[-1] if icounts else None
    delta = (crash_icount - root_icount) if root_icount is not None and crash_icount is not None else None
    return root_icount, crash_icount, delta


def _normalize_multifuzz_crash_ref(replay_cmd: str) -> str:
    crash_ref = replay_cmd.split()[-1].replace("crashes/", "")
    crash_ref = crash_ref.replace("uEmu/", "")
    return crash_ref


def _manual_root_override(dataset: str, target: str, crash_id: str, row_id: str | None = None) -> list[str] | None:
    keys = [
        (dataset, target, crash_id),
        (dataset, target.replace(" ", "_"), crash_id),
    ]
    if row_id is not None:
        keys.extend(
            [
                (dataset, target, f"fuzzware_{row_id}"),
                (dataset, target.replace(" ", "_"), f"fuzzware_{row_id}"),
            ]
        )
    for key in keys:
        if key in MANUAL_ROOT_INSTRUCTION_OVERRIDES:
            return MANUAL_ROOT_INSTRUCTION_OVERRIDES[key]
    return None


ROOT_CAUSE_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"direct manipulation of memory|memory display|memory modify|storage display", re.I), "arbitrary_memory_access"),
    (re.compile(r"out[- ]of[- ]bounds|overflow|buffer overflow|oob", re.I), "memory_oob"),
    (re.compile(r"null pointer|null dereference|not checked for null", re.I), "null_deref"),
    (re.compile(r"integer overflow|integer underflow|underflow", re.I), "integer_error"),
    (re.compile(r"use-after-free|use-after-return|expired pointer|dangling", re.I), "lifetime_error"),
    (re.compile(r"race|reinitialization|reinitiali[sz]ation|missing initialization", re.I), "initialization_race"),
    (re.compile(r"argument count|bounds check|validate argument|verify device type", re.I), "input_validation"),
    (re.compile(r"recursion", re.I), "unbounded_recursion"),
    (re.compile(r"format string", re.I), "format_string"),
    (re.compile(r"double free", re.I), "double_free"),
]


def infer_root_cause_label(summary: str, excerpt: str | None = None) -> str:
    haystack = f"{summary}\n{excerpt or ''}"
    for pattern, label in ROOT_CAUSE_RULES:
        if pattern.search(haystack):
            return label
    return "unknown"


def _multifuzz_summary_for_replay(section_title: str, replay_cmd: str, body: str) -> str:
    crash_id = replay_cmd.split()[-1].replace("crashes/", "").split("/")[-1]
    command_summaries = {
        "memory_display": "Direct manipulation of memory using I/O menu: memory display",
        "memory_modify": "Direct manipulation of memory using I/O menu: memory modify",
        "memory_fill": "Direct manipulation of memory using I/O menu: memory fill",
        "storage_display": "Direct manipulation of memory using I/O menu: storage display",
        "storage_fill": "Direct manipulation of memory using I/O menu: storage fill",
        "canbus_attach_stm32_cc": "`canbus` subcommands fail to verify device type",
        "canbus_detach_stm32_cc": "`canbus` subcommands fail to verify device type",
    }
    if crash_id in command_summaries:
        return command_summaries[crash_id]
    return section_title.replace("(FP)", "").strip()


def _multifuzz_real_bug_for_replay(section_title: str, replay_cmd: str, body: str) -> bool:
    crash_id = replay_cmd.split()[-1].replace("crashes/", "").split("/")[-1]
    false_positive_ids = {
        "flash_memory_exec",
    }
    if crash_id in false_positive_ids:
        return False
    lowered_title = section_title.lower()
    return "(fp)" not in section_title and "false positive" not in lowered_title


def parse_multifuzz_ground_truth(root: Path) -> list[CrashSample]:
    md_path = root / "MultiFuzz" / "crash-analysis.md"
    crashes_root = root / "MultiFuzz" / "crashes"
    text = _load_text(md_path)

    sections = list(MULTIFUZZ_SECTION_RE.finditer(text))
    samples: list[CrashSample] = []
    seen_samples: set[tuple[str, str]] = set()
    for idx, match in enumerate(sections):
        title = _clean_text(match.group("title"))
        start = match.end()
        end = sections[idx + 1].start() if idx + 1 < len(sections) else len(text)
        body = text[start:end].strip()

        replays = list(MULTIFUZZ_REPLAY_RE.finditer(body))
        if not replays:
            continue

        for replay in replays:
            replay_cmd = replay.group("cmd")
            crash_ref = _normalize_multifuzz_crash_ref(replay_cmd)
            crash_path = crashes_root / crash_ref
            if not crash_path.exists():
                continue

            target = crash_path.parent.name
            crash_id = crash_path.name
            sample_key = (target, crash_id)
            if sample_key in seen_samples:
                continue
            seen_samples.add(sample_key)
            summary = _multifuzz_summary_for_replay(title, replay_cmd, body)
            is_real_bug = _multifuzz_real_bug_for_replay(title, replay_cmd, body)
            label_category = "false_positive" if not is_real_bug else "unknown"
            excerpt = _clean_text(body[:1500])
            root_instructions = _extract_ground_truth_root_instructions(body)
            root_icount, crash_icount, delta_root = _extract_trace_icounts(body)
            manual_root_instructions = _manual_root_override("MultiFuzz", target, crash_id)
            if manual_root_instructions:
                root_instructions = manual_root_instructions
                if (target, crash_id) in {
                    ("utasker_MODBUS", "storage_display"),
                    ("utasker_MODBUS", "storage_fill"),
                }:
                    # The generic MultiFuzz section reports timing for a
                    # neighboring command, so let replay derive it instead.
                    root_icount = crash_icount = delta_root = None

            samples.append(
                CrashSample(
                    dataset="MultiFuzz",
                    crash_id=crash_id,
                    target=target,
                    summary=summary,
                    label_category=label_category,
                    is_real_bug=is_real_bug,
                    crashing_input_path=normalize_path(crash_path),
                    analysis_source=normalize_path(md_path),
                    analysis_excerpt=excerpt,
                    root_cause_label=infer_root_cause_label(summary, excerpt),
                    metadata={
                        "replay_command": replay_cmd,
                        "target_group": target,
                        "ground_truth_root_instructions": root_instructions,
                        "ground_truth_root_icount": root_icount,
                        "ground_truth_crash_icount": crash_icount,
                        "ground_truth_delta_root_icount": delta_root,
                    },
                )
            )
    existing = {(sample.target, sample.crash_id) for sample in samples}
    manual_aliases = [
        {
            "target": "utasker_MODBUS",
            "crash_id": "flash_memory_exec",
            "summary": "fnSetFlashOption attempts to execute a function copied to the stack (false positive)",
            "is_real_bug": False,
            "root_cause_label": "hardware_or_environment",
            "replay_command": "./replay.sh crashes/utasker_MODBUS/flash_memory_exec",
        },
        {
            "target": "Zephyr_SocketCan",
            "crash_id": "canbus_attach_stm32_cc",
            "summary": "`canbus` subcommands fail to verify device type",
            "is_real_bug": True,
            "root_cause_label": "input_validation",
            "replay_command": "./replay.sh crashes/Zephyr_SocketCan/canbus_attach_stm32_cc",
        },
    ]
    for item in manual_aliases:
        key = (item["target"], item["crash_id"])
        crash_path = crashes_root / item["target"] / item["crash_id"]
        if key in existing or not crash_path.exists():
            continue
        seen_samples.add(key)
        samples.append(
            CrashSample(
                dataset="MultiFuzz",
                crash_id=item["crash_id"],
                target=item["target"],
                summary=item["summary"],
                label_category="false_positive" if not item["is_real_bug"] else "unknown",
                is_real_bug=item["is_real_bug"],
                crashing_input_path=normalize_path(crash_path),
                analysis_source=normalize_path(md_path),
                analysis_excerpt=None,
                root_cause_label=item["root_cause_label"],
                metadata={
                    "replay_command": item["replay_command"],
                    "target_group": item["target"],
                    "manual_alias": True,
                    "ground_truth_root_instructions": _extract_ground_truth_root_instructions(item["summary"]),
                },
            )
        )
    return samples


FUZZWARE_ROW_RE = re.compile(
    r"^\|\s*(?P<idx>\d+)\s*\|"
    r"\s*(?P<firmware_set>.*?)\s*\|"
    r"\s*(?P<category>.*?)\s*\|"
    r"\s*(?P<target>.*?)\s*\|"
    r"\s*\[run\.sh\]\((?P<run_path>[^)]+)\)\s*\|"
    r"\s*(?P<description>.*?)\s*\|$"
)


def parse_fuzzware_ground_truth(root: Path) -> list[CrashSample]:
    md_path = root / "Fuzzware" / "crash-overview.md"
    crashes_root = root / "Fuzzware" / "crash"
    text = _load_text(md_path)
    samples: list[CrashSample] = []
    for line in text.splitlines():
        match = FUZZWARE_ROW_RE.match(line.strip())
        if not match:
            continue

        idx = match.group("idx")
        category = _clean_text(match.group("category"))
        target = _clean_text(match.group("target")) or f"crash-{idx}"
        description = _clean_text(match.group("description"))
        crash_dir = crashes_root / idx
        config_path = crash_dir / "config.yml"
        crashing_input_path = crash_dir / "crashing_input"
        run_script_path = crash_dir / "run.sh"
        readme_path = crash_dir / "README.md"

        lowered = category.lower()
        is_real_bug = "false positive" not in lowered
        label_category = lowered.replace(" ", "_")
        root_cause_label = infer_root_cause_label(description)
        root_instructions = _extract_ground_truth_root_instructions(
            _load_text(readme_path) if readme_path.exists() else description
        )
        root_instructions = _manual_root_override("Fuzzware", target, idx, row_id=idx) or root_instructions
        root_icount, crash_icount, delta_root = _extract_trace_icounts(
            _load_text(readme_path) if readme_path.exists() else description
        )

        samples.append(
            CrashSample(
                dataset="Fuzzware",
                crash_id=idx,
                target=target,
                summary=description,
                label_category=label_category,
                is_real_bug=is_real_bug,
                config_path=normalize_path(config_path if config_path.exists() else None),
                crashing_input_path=normalize_path(
                    crashing_input_path if crashing_input_path.exists() else None
                ),
                replay_script_path=normalize_path(run_script_path if run_script_path.exists() else None),
                analysis_source=normalize_path(readme_path if readme_path.exists() else md_path),
                analysis_excerpt=_clean_text(_load_text(readme_path)[:1500]) if readme_path.exists() else None,
                root_cause_label=root_cause_label,
                metadata={
                    "firmware_set": _clean_text(match.group("firmware_set")),
                    "category": category,
                    "row_id": idx,
                    "ground_truth_root_instructions": root_instructions,
                    "ground_truth_root_icount": root_icount,
                    "ground_truth_crash_icount": crash_icount,
                    "ground_truth_delta_root_icount": delta_root,
                },
            )
        )
    return samples


def load_all_ground_truth(root: Path) -> list[CrashSample]:
    samples = parse_multifuzz_ground_truth(root)
    samples.extend(parse_fuzzware_ground_truth(root))
    return samples
