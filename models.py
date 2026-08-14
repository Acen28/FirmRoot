from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class CrashSample:
    dataset: str
    crash_id: str
    target: str
    summary: str
    label_category: str
    is_real_bug: bool
    config_path: str | None = None
    crashing_input_path: str | None = None
    replay_script_path: str | None = None
    analysis_source: str | None = None
    analysis_excerpt: str | None = None
    root_cause_label: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CrashEvidence:
    crash_id: str
    backend_schema_version: int | None = None
    backend_version: str | None = None
    exception_type: str | None = None
    exception_value: int | None = None
    fault_pc: int | None = None
    fault_address: int | None = None
    icount: int | None = None
    active_irq: int | None = None
    backtrace: list[str] = field(default_factory=list)
    last_blocks: list[str] = field(default_factory=list)
    last_block_symbols: list[str] = field(default_factory=list)
    execution_block_symbols: list[str] = field(default_factory=list)
    execution_points: list[dict[str, Any]] = field(default_factory=list)
    instruction_catalog: list[dict[str, Any]] = field(default_factory=list)
    instruction_trace: list[int] = field(default_factory=list)
    instruction_trace_block_boundaries: list[int] = field(default_factory=list)
    memory_writes: list[dict[str, Any]] = field(default_factory=list)
    memory_flows: list[dict[str, Any]] = field(default_factory=list)
    control_transfers: list[dict[str, Any]] = field(default_factory=list)
    mmio_reads: list[tuple[int, int, int]] = field(default_factory=list)
    registers: dict[str, str] = field(default_factory=dict)
    notes: dict[str, Any] = field(default_factory=dict)


@dataclass
class DiagnosisResult:
    crash_id: str
    backend: str = "rule"
    predicted_real_bug: bool | None = None
    predicted_root_cause: str | None = None
    predicted_manifestation: str | None = None
    confidence: float | None = None
    location_candidates: list[str] = field(default_factory=list)
    root_instruction_candidates: list[dict[str, Any]] = field(default_factory=list)
    likely_fault_instruction: str | None = None
    likely_fault_function: str | None = None
    rationale: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


def normalize_path(path: Path | None) -> str | None:
    return None if path is None else str(path.resolve())
