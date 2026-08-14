from __future__ import annotations

import argparse
import json
import re
import time
from collections import Counter
from pathlib import Path

from diagnosis import build_diagnoser
from evidence import EvidenceExtractor, to_serializable_card
from firmwares import index_firmwares, match_firmware
from ground_truth import load_all_ground_truth
from parsers import parse_fuzzware_analysis_text, parse_multifuzz_replay_log
from replay import IcicleReplayBackend, ReplayInput, infer_replay_task, task_priority


INSTRUCTION_RE = re.compile(r"0x[0-9a-fA-F]+")
BACKEND_CHOICES = (
    "rule",
    "taint",
    "structural",
    "hybrid",
    "llm_only",
    "llm",
    "rule_no_init",
    "rule_no_memory",
    "rule_no_timer",
    "rule_no_driver",
    "rule_no_indirect",
)


def _safe_label(value: str) -> str:
    keep = []
    for ch in value:
        if ch.isalnum() or ch in ("-", "_"):
            keep.append(ch)
        else:
            keep.append("_")
    return "".join(keep).strip("_") or "report"


def _default_analyze_output(crash: Path, firmware: Path) -> Path:
    root = Path("out").resolve() / "analyze_reports"
    root.mkdir(parents=True, exist_ok=True)
    label = f"{_safe_label(firmware.parent.name)}__{_safe_label(crash.parent.name)}__{_safe_label(crash.name)}.json"
    return root / label


def _normalize_instruction(value: str | None) -> str | None:
    if value is None:
        return None
    match = INSTRUCTION_RE.search(str(value))
    if not match:
        return None
    try:
        return hex(int(match.group(0), 16)).lower()
    except ValueError:
        return None


def _ranked_candidates_from_location_candidates(location_candidates: list[str]) -> list[dict]:
    ranked: list[dict] = []
    for index, frame in enumerate(location_candidates, start=1):
        instruction = _normalize_instruction(frame)
        function = None
        if ":" in frame:
            _, rest = frame.split(":", 1)
            function = rest.split(" at ", 1)[0].strip()
        ranked.append(
            {
                "rank": index,
                "instruction": instruction,
                "function": function,
                "frame": frame,
                "source": "location_candidates",
            }
        )
    return ranked


def cmd_build_ground_truth(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    output = Path(args.output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)

    samples = load_all_ground_truth(root)
    payload = [sample.to_dict() for sample in samples]
    output.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"Wrote {len(samples)} crash samples to {output}")
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.input).resolve().read_text(encoding="utf-8"))
    by_dataset = Counter(x["dataset"] for x in data)
    by_label = Counter((x["dataset"], x["label_category"], x["is_real_bug"]) for x in data)
    by_root_cause = Counter((x["dataset"], x.get("root_cause_label")) for x in data)

    print(f"Total samples: {len(data)}")
    print("By dataset:")
    for dataset, count in sorted(by_dataset.items()):
        print(f"  {dataset}: {count}")
    print("By dataset/label:")
    for key, count in sorted(by_label.items()):
        print(f"  {key}: {count}")
    print("By dataset/root-cause:")
    for key, count in sorted(by_root_cause.items()):
        print(f"  {key}: {count}")
    return 0


def cmd_build_replay_manifest(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.input).resolve().read_text(encoding="utf-8"))
    firmware_specs = index_firmwares(Path(args.firmwares).resolve())
    sample_type = type("Sample", (), {})
    samples = []
    for item in data:
        sample = sample_type()
        for key, value in item.items():
            setattr(sample, key, value)
        samples.append(sample)

    samples.sort(key=task_priority)
    if args.limit is not None:
        samples = samples[: args.limit]

    tasks = [infer_replay_task(sample, match_firmware(sample.target, firmware_specs)) for sample in samples]
    output = Path(args.output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps([task.to_dict() for task in tasks], indent=2), encoding="utf-8")
    print(f"Wrote {len(tasks)} replay tasks to {output}")
    return 0


def cmd_parse_multifuzz_log(args: argparse.Namespace) -> int:
    log_path = Path(args.log).resolve()
    output = Path(args.output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    evidence = parse_multifuzz_replay_log(args.crash_id, log_path.read_text(encoding="utf-8", errors="replace"))
    output.write_text(json.dumps(evidence.__dict__, indent=2), encoding="utf-8")
    print(f"Wrote parsed evidence to {output}")
    return 0


def cmd_parse_fuzzware_analysis(args: argparse.Namespace) -> int:
    input_path = Path(args.input).resolve()
    output = Path(args.output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    evidence = parse_fuzzware_analysis_text(
        args.crash_id, input_path.read_text(encoding="utf-8", errors="replace")
    )
    output.write_text(json.dumps(evidence.__dict__, indent=2), encoding="utf-8")
    print(f"Wrote parsed evidence to {output}")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    firmware = Path(args.firmware).resolve()
    config = Path(args.config).resolve() if args.config else None
    crash = Path(args.crash).resolve()
    output = Path(args.output).resolve() if args.output else _default_analyze_output(crash, firmware)
    output.parent.mkdir(parents=True, exist_ok=True)

    backend = IcicleReplayBackend()
    resolved_config = backend.ensure_config(firmware, config)

    sample = type("AdhocSample", (), {"crash_id": crash.name, "target": firmware.parent.name})()
    replay_input = ReplayInput(
        firmware=firmware,
        config=resolved_config,
        crashing_input=crash,
        sample=sample,
    )
    replay_started_at = time.perf_counter()
    evidence = backend.replay(replay_input)
    replay_seconds = time.perf_counter() - replay_started_at

    extractor = EvidenceExtractor()
    evidence_started_at = time.perf_counter()
    card = extractor.build_card(evidence)
    evidence_seconds = time.perf_counter() - evidence_started_at
    diagnosis_started_at = time.perf_counter()
    diagnosis = build_diagnoser(args.backend).diagnose(card)
    diagnosis_seconds = time.perf_counter() - diagnosis_started_at
    total_seconds = replay_seconds + evidence_seconds + diagnosis_seconds
    if not diagnosis.root_instruction_candidates:
        diagnosis.root_instruction_candidates = _ranked_candidates_from_location_candidates(
            diagnosis.location_candidates
        )

    payload = {
        "firmware": str(firmware),
        "config": str(resolved_config) if resolved_config else None,
        "crash": str(crash),
        "backend": args.backend,
        "evidence": evidence.__dict__,
        "evidence_card": to_serializable_card(card),
        "diagnosis": diagnosis.__dict__,
        "timing": {
            "replay_seconds": round(replay_seconds, 6),
            "evidence_seconds": round(evidence_seconds, 6),
            "diagnosis_seconds": round(diagnosis_seconds, 6),
            "total_seconds": round(total_seconds, 6),
        },
    }
    output.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    terminal_summary = {
        "crash": str(crash),
        "report": str(output),
        "backend": diagnosis.backend,
        "result": {
            "predicted_real_bug": diagnosis.predicted_real_bug,
            "predicted_root_cause": diagnosis.predicted_root_cause,
            "predicted_manifestation": diagnosis.predicted_manifestation,
            "confidence": diagnosis.confidence,
            "likely_fault_function": diagnosis.likely_fault_function,
            "rationale": diagnosis.rationale,
        },
        "timing": payload["timing"],
    }
    print(json.dumps(terminal_summary, indent=2))
    return 0


def cmd_batch_analyze(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.input).resolve().read_text(encoding="utf-8"))
    firmware_specs = index_firmwares(Path(args.firmwares).resolve())

    selected_ids = None
    if args.crash_ids:
        selected_ids = {x.strip() for x in args.crash_ids.split(",") if x.strip()}

    results = []
    backend = IcicleReplayBackend()
    extractor = EvidenceExtractor()
    diagnoser = build_diagnoser(args.backend)
    for item in data:
        if selected_ids is not None and item["crash_id"] not in selected_ids:
            continue

        firmware = match_firmware(item["target"], firmware_specs)
        if firmware is None:
            continue
        crash_path = item.get("crashing_input_path")
        if not crash_path:
            continue
        config_path = item.get("config_path") or firmware.config

        sample = type("Sample", (), {})()
        sample.crash_id = item["crash_id"]
        sample.target = item["target"]

        replay_input = ReplayInput(
            firmware=Path(firmware.elf or firmware.binary),
            config=Path(config_path) if config_path else None,
            crashing_input=Path(crash_path),
            sample=sample,
        )
        try:
            evidence = backend.replay(replay_input)
            card = extractor.build_card(evidence)
            diagnosis = diagnoser.diagnose(card)
            if diagnosis and not diagnosis.root_instruction_candidates:
                diagnosis.root_instruction_candidates = _ranked_candidates_from_location_candidates(
                    diagnosis.location_candidates
                )
            error = None
        except Exception as exc:
            evidence = None
            card = None
            diagnosis = None
            error = str(exc)

        results.append(
            {
                "crash_id": item["crash_id"],
                "target": item["target"],
                "ground_truth_real_bug": item["is_real_bug"],
                "ground_truth_root_cause": item.get("root_cause_label"),
                "backend": diagnosis.backend if diagnosis else args.backend,
                "predicted_real_bug": diagnosis.predicted_real_bug if diagnosis else None,
                "predicted_root_cause": diagnosis.predicted_root_cause if diagnosis else None,
                "predicted_manifestation": diagnosis.predicted_manifestation if diagnosis else None,
                "confidence": diagnosis.confidence if diagnosis else None,
                "location_candidates": diagnosis.location_candidates if diagnosis else [],
                "root_instruction_candidates": diagnosis.root_instruction_candidates if diagnosis else [],
                "likely_fault_instruction": diagnosis.likely_fault_instruction if diagnosis else None,
                "likely_fault_function": diagnosis.likely_fault_function if diagnosis else None,
                "rationale": diagnosis.rationale if diagnosis else None,
                "error": error,
            }
        )

    output = Path(args.output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Wrote {len(results)} batch diagnosis results to {output}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Firmware crash diagnosis prototype tooling")
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build-ground-truth", help="Parse current benchmark assets into JSON")
    p_build.add_argument("--root", required=True, help="Path to the Ground-truth directory")
    p_build.add_argument("--output", required=True, help="Path to output JSON file")
    p_build.set_defaults(func=cmd_build_ground_truth)

    p_stats = sub.add_parser("stats", help="Print a summary of the parsed ground truth")
    p_stats.add_argument("--input", required=True, help="Path to a generated ground-truth JSON file")
    p_stats.set_defaults(func=cmd_stats)

    p_manifest = sub.add_parser("build-replay-manifest", help="Build replay task manifest from parsed ground truth")
    p_manifest.add_argument("--input", required=True, help="Path to a generated ground-truth JSON file")
    p_manifest.add_argument("--firmwares", required=True, help="Path to the firmware repository root")
    p_manifest.add_argument("--output", required=True, help="Path to output replay manifest JSON")
    p_manifest.add_argument("--limit", type=int, default=None, help="Optional number of highest-priority tasks to emit")
    p_manifest.set_defaults(func=cmd_build_replay_manifest)

    p_parse = sub.add_parser("parse-multifuzz-log", help="Parse a replay log generated from a MultiFuzz-style run")
    p_parse.add_argument("--crash-id", required=True, help="Crash identifier")
    p_parse.add_argument("--log", required=True, help="Path to replay log")
    p_parse.add_argument("--output", required=True, help="Path to output parsed evidence JSON")
    p_parse.set_defaults(func=cmd_parse_multifuzz_log)

    p_parse_fw = sub.add_parser("parse-fuzzware-analysis", help="Parse a Fuzzware crash README into initial evidence")
    p_parse_fw.add_argument("--crash-id", required=True, help="Crash identifier")
    p_parse_fw.add_argument("--input", required=True, help="Path to Fuzzware crash README.md")
    p_parse_fw.add_argument("--output", required=True, help="Path to output parsed evidence JSON")
    p_parse_fw.set_defaults(func=cmd_parse_fuzzware_analysis)

    p_analyze = sub.add_parser("analyze", help="Analyze a crash with a firmware image and config")
    p_analyze.add_argument("--firmware", required=True, help="Path to firmware ELF or BIN")
    p_analyze.add_argument("--config", required=False, help="Path to firmware config file")
    p_analyze.add_argument("--crash", required=True, help="Path to crash-inducing input")
    p_analyze.add_argument("--output", required=False, help="Path to save the full analysis JSON report")
    p_analyze.add_argument(
        "--backend",
        choices=BACKEND_CHOICES,
        default="rule",
        help="Diagnosis backend to run",
    )
    p_analyze.set_defaults(func=cmd_analyze)

    p_batch = sub.add_parser("batch-analyze", help="Run analysis on a set of structured crash samples")
    p_batch.add_argument("--input", required=True, help="Path to the generated ground-truth JSON file")
    p_batch.add_argument("--firmwares", required=True, help="Path to the firmware repository root")
    p_batch.add_argument("--output", required=True, help="Path to output batch results JSON")
    p_batch.add_argument("--crash-ids", required=False, help="Comma-separated crash IDs to analyze")
    p_batch.add_argument(
        "--backend",
        choices=BACKEND_CHOICES,
        default="rule",
        help="Diagnosis backend to run",
    )
    p_batch.set_defaults(func=cmd_batch_analyze)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
