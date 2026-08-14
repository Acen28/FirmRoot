from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
import re
import time
from urllib import request

from evidence import EvidenceCard
from models import DiagnosisResult


FRAME_RE = re.compile(r"^(0x[0-9a-fA-F]+):\s*(.+)$")


def _normalize_pc(value: object) -> str | None:
    if value is None:
        return None
    try:
        if isinstance(value, int):
            return f"0x{value:x}"
        text = str(value).strip()
        if not text:
            return None
        return f"0x{int(text, 16):x}" if text.lower().startswith("0x") else f"0x{int(text):x}"
    except (TypeError, ValueError):
        return None


def _parse_frame(frame: str | None) -> tuple[str | None, str | None]:
    if not frame:
        return None, None
    match = FRAME_RE.match(frame.strip())
    if not match:
        return None, frame.strip() or None
    function = match.group(2).split(" at ", 1)[0].strip()
    return _normalize_pc(match.group(1)), function


@dataclass
class RootCandidate:
    instruction: str | None
    function: str | None
    frame: str | None
    source: str
    score: float
    matched_rules: set[str] = field(default_factory=set)
    evidence_refs: list[str] = field(default_factory=list)
    reason_parts: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)

    def merge(self, other: "RootCandidate") -> None:
        self.score += other.score
        self.matched_rules.update(other.matched_rules)
        self.evidence_refs.extend(x for x in other.evidence_refs if x not in self.evidence_refs)
        self.reason_parts.extend(x for x in other.reason_parts if x not in self.reason_parts)
        if self.function is None:
            self.function = other.function
        if self.frame is None:
            self.frame = other.frame
        for key, value in other.details.items():
            self.details.setdefault(key, value)

    def as_dict(self, rank: int) -> dict:
        return {
            "rank": rank,
            "instruction": self.instruction,
            "function": self.function,
            "frame": self.frame,
            "source": self.source,
            "score": round(self.score, 4),
            "matched_rules": sorted(self.matched_rules),
            "evidence_refs": self.evidence_refs[:8],
            "reason": "; ".join(self.reason_parts[:4]),
            "object_id": self.details.get("object_id"),
            "object_roles": self.details.get("object_roles"),
            "delta_to_crash_icount": self.details.get("delta_to_crash_icount"),
        }


class CandidateRuleBook:
    RULE_GROUPS: dict[str, tuple[str, ...]] = {
        "init_state": (
            "init",
            "startup",
            "reset",
            "callback",
            "attach",
            "dispatch",
            "endpoint",
            "stdio",
            "uart",
            "handler",
        ),
        "memory_corruption": (
            "memcpy",
            "copy",
            "fill",
            "extract",
            "write",
            "strlcpy",
            "printfloat",
            "modbus",
            "buffer",
            "fifo",
        ),
        "timer_event": (
            "timer",
            "evtimer",
            "ztimer",
            "list",
            "timeout",
            "open",
            "face_remove",
        ),
        "driver_api_misuse": (
            "config",
            "attach",
            "device",
            "clock",
            "can",
            "pwm",
            "strtol",
            "strtok",
            "strstr",
            "net_pkt",
            "prefix",
        ),
        "unchecked_return": (
            "strtok",
            "strtol",
            "strstr",
            "strchr",
            "strrchr",
            "strsep",
            "atoi",
            "parse",
            "find",
            "lookup",
        ),
        "arbitrary_memory_access": (
            "addr",
            "address",
            "cmd",
            "command",
            "display",
            "fill",
            "length",
            "len",
            "memory",
            "menu",
            "modbus",
            "modify",
            "shell",
            "storage",
            "write",
        ),
        "shared_state_lifetime": (
            "evtimer",
            "global",
            "init",
            "list",
            "open",
            "register",
            "shared",
            "setup",
            "start",
            "state",
            "timer",
            "ztimer",
        ),
        "indirect_control": (
            "callback",
            "endpoint",
            "usb",
            "handler",
            "dispatch",
            "send",
            "open",
            "irq",
            "isr",
        ),
    }

    EVENT_SOURCE_SCORE = {
        "unchecked_return": 148.0,
        "arbitrary_memory_access": 144.0,
        "shared_state_lifetime": 140.0,
        "missing_obligation": 118.0,
        "use_event": 86.0,
        "check_event": 78.0,
        "init_event": 74.0,
        "memory_write": 95.0,
        "control_transfer": 88.0,
        "execution_point": 62.0,
        "root_cause_event": 80.0,
        "stack": 34.0,
        "last_block_symbol": 46.0,
        "last_block_frame": 38.0,
        "execution_block_symbol": 22.0,
    }

    ROLE_GROUPS: dict[str, tuple[str, ...]] = {
        "control_state": ("indirect_control", "init_state"),
        "driver_state": ("driver_api_misuse", "init_state"),
        "event_state": ("timer_event",),
        "memory_state": ("memory_corruption",),
        "suspicious_value": ("memory_corruption", "indirect_control"),
        "word_write": ("memory_corruption",),
        "call_site": ("indirect_control",),
        "guard_check": ("driver_api_misuse", "init_state"),
        "rare_path": ("driver_api_misuse", "timer_event"),
        "use_like": ("indirect_control", "driver_api_misuse"),
        "init_like": ("init_state", "driver_api_misuse"),
        "missing_obligation": ("driver_api_misuse", "init_state"),
        "unchecked_use": ("driver_api_misuse", "indirect_control"),
        "missing_check": ("driver_api_misuse",),
        "missing_init": ("init_state",),
        "api_return": ("unchecked_return", "driver_api_misuse"),
        "unchecked_return": ("unchecked_return",),
        "string_api_return": ("unchecked_return",),
        "input_parser_return": ("unchecked_return", "driver_api_misuse"),
        "command_memory_access": ("arbitrary_memory_access", "memory_corruption"),
        "arbitrary_memory_access": ("arbitrary_memory_access",),
        "shared_lifetime": ("shared_state_lifetime", "timer_event", "init_state"),
        "shared_state_lifetime": ("shared_state_lifetime",),
        "repeated_setup": ("shared_state_lifetime", "timer_event"),
    }

    def __init__(self, disabled_rule_groups: set[str] | None = None) -> None:
        self.disabled_rule_groups = set(disabled_rule_groups or set())

    def group_enabled(self, group: str) -> bool:
        return group not in self.disabled_rule_groups

    def match_groups(self, function: str | None) -> set[str]:
        return {group for group in self.match_all_groups(function) if self.group_enabled(group)}

    def match_event_groups(self, function: str | None, event: dict) -> set[str]:
        groups = self.match_all_groups(function)
        for role in event.get("object_roles") or []:
            groups.update(self.ROLE_GROUPS.get(role, ()))
        for keyword in event.get("matched_keywords") or []:
            groups.update(self.match_all_groups(str(keyword)))
        return {group for group in groups if self.group_enabled(group)}

    def match_all_groups(self, function: str | None) -> set[str]:
        lowered = (function or "").lower()
        return {
            group
            for group, keywords in self.RULE_GROUPS.items()
            if any(keyword in lowered for keyword in keywords)
        }

    def source_score(self, source: str) -> float:
        return self.EVENT_SOURCE_SCORE.get(source, 20.0)


class CandidateGenerator:
    def __init__(self, rulebook: CandidateRuleBook) -> None:
        self.rulebook = rulebook

    def _candidate_from_frame(self, frame: str, source: str, index: int) -> RootCandidate | None:
        pc, function = _parse_frame(frame)
        if pc is None and function is None:
            return None
        matched = self.rulebook.match_groups(function)
        if self.rulebook.match_all_groups(function) and not matched:
            return None
        score = self.rulebook.source_score(source) - min(index, 512) * 0.03
        if matched:
            score += 12.0 + 5.0 * len(matched)
        return RootCandidate(
            instruction=pc,
            function=function,
            frame=frame,
            source=source,
            score=score,
            matched_rules=matched,
            evidence_refs=[f"{source}:{index}"],
            reason_parts=[f"{source} reached {function or pc}"],
        )

    def _candidate_from_event(self, event: dict, index: int) -> RootCandidate | None:
        source = event.get("source") or event.get("type") or "root_cause_event"
        frame = event.get("frame")
        pc = _normalize_pc(event.get("instruction"))
        function = event.get("function")
        if frame and (pc is None or function is None):
            parsed_pc, parsed_function = _parse_frame(frame)
            pc = pc or parsed_pc
            function = function or parsed_function
        if pc is None and function is None:
            return None
        matched = self.rulebook.match_event_groups(function, event)
        all_groups = self.rulebook.match_all_groups(function)
        for role in event.get("object_roles") or []:
            all_groups.update(self.rulebook.ROLE_GROUPS.get(role, ()))
        if all_groups and not matched:
            return None
        score = self.rulebook.source_score(source) - min(index, 512) * 0.02
        event_type = event.get("type")
        if event_type == "memory_write":
            score += 18.0
            if self.rulebook.group_enabled("memory_corruption"):
                matched.add("memory_corruption")
            if event.get("is_first_write_to_object"):
                score += 20.0
            if event.get("is_last_write_to_object"):
                score += 7.0
            try:
                write_count = int(event.get("object_write_count") or 0)
                if write_count > 1:
                    score += min(18.0, 3.0 * write_count)
            except (TypeError, ValueError):
                pass
            roles = set(event.get("object_roles") or [])
            if "control_state" in roles:
                score += 16.0
            if "event_state" in roles:
                score += 13.0
            if "driver_state" in roles:
                score += 11.0
            if "suspicious_value" in roles:
                score += 12.0
            delta = event.get("delta_to_crash_icount")
            try:
                if delta is not None:
                    delta_int = int(delta)
                    if delta_int <= 256:
                        score += 9.0
                    elif delta_int <= 10000:
                        score += 6.0
                    else:
                        score += 3.0
            except (TypeError, ValueError):
                pass
        if event_type == "control_transfer":
            if self.rulebook.group_enabled("indirect_control"):
                matched.add("indirect_control")
            score += 14.0
            if event.get("transfer_kind") == "call":
                score += 8.0
        if event_type == "execution_point":
            roles = set(event.get("object_roles") or [])
            if "guard_check" in roles:
                score += 20.0
            if "rare_path" in roles:
                score += 8.0
            try:
                hit_count = int(event.get("hit_count") or 0)
                if hit_count <= 1:
                    score += 10.0
                elif hit_count <= 3:
                    score += 5.0
            except (TypeError, ValueError):
                pass
        if event_type == "use_event":
            score += 14.0
        if event_type == "check_event":
            score += 12.0
        if event_type == "init_event":
            score += 10.0
        if event_type == "missing_obligation":
            roles = set(event.get("object_roles") or [])
            score += 30.0
            if "missing_check" in roles:
                score += 22.0
            if "missing_init" in roles:
                score += 18.0
            if "unchecked_use" in roles:
                score += 14.0
            if event.get("use_instruction") and event.get("use_instruction") != pc:
                score += 6.0
        if event_type == "unchecked_return_event":
            if self.rulebook.group_enabled("unchecked_return"):
                matched.add("unchecked_return")
            score += 48.0
            roles = set(event.get("object_roles") or [])
            if "string_api_return" in roles:
                score += 26.0
            if "input_parser_return" in roles:
                score += 18.0
            if not event.get("has_prior_check"):
                score += 24.0
        if event_type == "arbitrary_memory_access_event":
            if self.rulebook.group_enabled("arbitrary_memory_access"):
                matched.add("arbitrary_memory_access")
            score += 46.0
            if event.get("use_instruction") and event.get("use_instruction") != pc:
                score += 12.0
        if event_type == "shared_state_lifetime_event":
            if self.rulebook.group_enabled("shared_state_lifetime"):
                matched.add("shared_state_lifetime")
            score += 42.0
            roles = set(event.get("object_roles") or [])
            if "repeated_setup" in roles:
                score += 24.0
        if matched:
            score += 10.0 + 6.0 * len(matched)
        addr = event.get("addr")
        detail = f"{event_type or source} at {function or pc}"
        if addr:
            detail += f" wrote/accessed {addr}"
        return RootCandidate(
            instruction=pc,
            function=function,
            frame=frame or (f"{pc}: {function}" if pc else function),
            source=str(source),
            score=score,
            matched_rules={x for x in matched if self.rulebook.group_enabled(x)},
            evidence_refs=[f"{source}:{index}"],
            reason_parts=[detail],
            details={
                "object_id": event.get("object_id"),
                "object_roles": event.get("object_roles"),
                "object_write_count": event.get("object_write_count"),
                "is_first_write_to_object": event.get("is_first_write_to_object"),
                "is_last_write_to_object": event.get("is_last_write_to_object"),
                "delta_to_crash_icount": event.get("delta_to_crash_icount"),
                "hit_count": event.get("hit_count"),
                "use_instruction": event.get("use_instruction"),
                "use_function": event.get("use_function"),
                "has_prior_check": event.get("has_prior_check"),
                "has_prior_init": event.get("has_prior_init"),
            },
        )

    def generate(self, summary: dict) -> list[RootCandidate]:
        candidates: list[RootCandidate] = []
        for index, event in enumerate(summary.get("root_cause_events", []) or []):
            candidate = self._candidate_from_event(event, index)
            if candidate:
                candidates.append(candidate)
        for source, frames in (
            ("stack", summary.get("stack_frames", []) or []),
            ("last_block_symbol", summary.get("last_block_symbols", []) or []),
            ("last_block_frame", summary.get("last_block_frames", []) or []),
            ("execution_block_symbol", summary.get("execution_block_symbols", []) or []),
        ):
            for index, frame in enumerate(frames):
                candidate = self._candidate_from_frame(frame, source, index)
                if candidate:
                    candidates.append(candidate)
        return candidates


class CandidateScorer:
    CRASH_MEMORY_EXCEPTIONS = ("ReadUnmapped", "ReadWatch", "WriteUnmapped")
    CRASH_CONTROL_EXCEPTIONS = ("ExecViolation", "InvalidInstruction", "SelfModifyingCode")
    SOURCE_ORDER = {
        "unchecked_return": 0,
        "arbitrary_memory_access": 1,
        "shared_state_lifetime": 2,
        "missing_obligation": 3,
        "use_event": 4,
        "memory_write": 5,
        "check_event": 6,
        "init_event": 7,
        "execution_point": 8,
        "last_block_symbol": 9,
        "stack": 10,
        "execution_block_symbol": 11,
        "last_block_frame": 12,
        "control_transfer": 13,
    }

    def __init__(self, rulebook: CandidateRuleBook) -> None:
        self.rulebook = rulebook

    def _summary_traits(self, summary: dict) -> dict[str, bool]:
        exception_type = summary.get("exception_type") or ""
        joined = "\n".join(
            (summary.get("stack_frames", []) or [])
            + (summary.get("last_block_symbols", []) or [])
            + (summary.get("execution_block_symbols", []) or [])[:512]
        ).lower()
        return {
            "memory_fault": any(x in exception_type for x in self.CRASH_MEMORY_EXCEPTIONS),
            "control_fault": any(x in exception_type for x in self.CRASH_CONTROL_EXCEPTIONS),
            "irq_path": bool(summary.get("contains_irq_path")),
            "shell_path": bool(summary.get("contains_shell_path")),
            "copy_path": bool(summary.get("contains_memcpy_like_frame")) or any(x in joined for x in ("memcpy", "copy", "fill", "extract")),
            "timer_path": any(x in joined for x in ("timer", "evtimer", "ztimer", "timeout", "list")),
            "usb_path": any(x in joined for x in ("usb", "endpoint", "fifo")),
            "driver_path": any(x in joined for x in ("config", "attach", "device", "clock", "can", "pwm")),
            "parser_path": any(x in joined for x in ("strtok", "strtol", "strstr", "parse", "find", "lookup", "token", "arg")),
            "command_memory_path": any(x in joined for x in ("cmd", "command", "menu", "shell", "storage", "modbus")),
        }

    def _apply_context_score(self, candidate: RootCandidate, traits: dict[str, bool]) -> None:
        groups = candidate.matched_rules
        lowered = (candidate.function or "").lower()
        if any(x in lowered for x in ("crash", "fault", "exception", "panic", "assert", "hardfault")):
            candidate.score -= 38.0
            candidate.reason_parts.append("terminal failure frame is down-weighted")
        if traits["memory_fault"] and "memory_corruption" in groups:
            candidate.score += 22.0
            candidate.reason_parts.append("memory fault is consistent with corruption/write rule")
        if traits["control_fault"] and "indirect_control" in groups:
            candidate.score += 24.0
            candidate.reason_parts.append("control fault is consistent with indirect-control rule")
        if traits["timer_path"] and "timer_event" in groups:
            candidate.score += 18.0
            candidate.reason_parts.append("timer/event path propagates the failure state")
        if traits["driver_path"] and "driver_api_misuse" in groups:
            candidate.score += 16.0
            candidate.reason_parts.append("driver/API path matches the crash context")
        if traits["parser_path"] and "unchecked_return" in groups:
            candidate.score += 24.0
            candidate.reason_parts.append("string/parser return needs validation before use")
        if traits["command_memory_path"] and "arbitrary_memory_access" in groups:
            candidate.score += 24.0
            candidate.reason_parts.append("input-facing command path can control memory access")
        if traits["timer_path"] and "shared_state_lifetime" in groups:
            candidate.score += 24.0
            candidate.reason_parts.append("shared timer/list lifetime matches the failing path")
        if traits["usb_path"] and any(x in lowered for x in ("usb", "endpoint", "fifo", "callback")):
            candidate.score += 14.0
            candidate.reason_parts.append("USB/endpoint context matches the failing path")
        if traits["shell_path"] and any(x in lowered for x in ("cmd", "shell", "strtol", "strtok", "config", "attach", "net_pkt")):
            candidate.score += 12.0
            candidate.reason_parts.append("input-facing command path reaches this instruction")
        if traits["irq_path"] and any(x in lowered for x in ("irq", "isr", "handler", "callback")):
            candidate.score += 10.0
            candidate.reason_parts.append("IRQ/callback path reaches this instruction")
        if candidate.source == "memory_write" and self.rulebook.group_enabled("memory_corruption"):
            candidate.score += 15.0
            candidate.reason_parts.append("instruction is tied to a concrete replay memory write")
        if candidate.source == "control_transfer":
            candidate.score -= 22.0
            candidate.reason_parts.append("control transfer is treated as propagation evidence")
        roles = set(candidate.details.get("object_roles") or [])
        if "missing_obligation" in roles:
            candidate.score += 30.0
            candidate.reason_parts.append("candidate owns an unmet precondition on the current path")
        if "missing_check" in roles:
            candidate.score += 18.0
            candidate.reason_parts.append("no earlier guard/check evidence was observed")
        if "missing_init" in roles:
            candidate.score += 14.0
            candidate.reason_parts.append("no earlier initialization/setup evidence was observed")
        if "unchecked_use" in roles:
            candidate.score += 10.0
            candidate.reason_parts.append("dangerous use reached without enough prior validation")
        if "unchecked_return" in roles:
            candidate.score += 28.0
            candidate.reason_parts.append("API return value reaches use without a guard")
        if "api_return" in roles:
            candidate.score += 14.0
            candidate.reason_parts.append("candidate is tied to an API return value")
        if "arbitrary_memory_access" in roles:
            candidate.score += 28.0
            candidate.reason_parts.append("command-facing path can select memory address or length")
        if "command_memory_access" in roles:
            candidate.score += 16.0
            candidate.reason_parts.append("storage/menu command reaches a memory operation")
        if "shared_state_lifetime" in roles:
            candidate.score += 26.0
            candidate.reason_parts.append("candidate manages shared state lifetime")
        if "repeated_setup" in roles:
            candidate.score += 14.0
            candidate.reason_parts.append("setup/open path appears repeatedly on the replay path")
        if "guard_check" in roles:
            candidate.score += 18.0
            candidate.reason_parts.append("candidate sits on a likely guard/check path")
        if "rare_path" in roles:
            candidate.score += 6.0
            candidate.reason_parts.append("candidate appears on a low-frequency execution path")
        if traits["control_fault"] and "control_state" in roles:
            candidate.score += 18.0
            candidate.reason_parts.append("state write feeds a control-sensitive object")
        if traits["timer_path"] and "event_state" in roles:
            candidate.score += 14.0
            candidate.reason_parts.append("state write updates event/list object history")
        if traits["driver_path"] and "driver_state" in roles:
            candidate.score += 12.0
            candidate.reason_parts.append("state write updates driver/API object history")
        if candidate.details.get("is_first_write_to_object"):
            candidate.score += 10.0
            candidate.reason_parts.append("candidate is the first observed write to this object")

    def _select_diverse(self, ranked: list[RootCandidate], limit: int) -> list[RootCandidate]:
        selected: list[RootCandidate] = []
        selected_keys: set[tuple[str | None, str | None]] = set()
        function_counts: Counter[str] = Counter()
        object_seen: set[str] = set()

        def add(candidate: RootCandidate) -> bool:
            key = (candidate.instruction, candidate.function)
            if key in selected_keys:
                return False
            selected_keys.add(key)
            selected.append(candidate)
            if candidate.function:
                function_counts[candidate.function] += 1
            object_id = candidate.details.get("object_id")
            if object_id:
                object_seen.add(object_id)
            return True

        stage1_limit = min(limit, 10)
        stage2_limit = min(limit, 18)

        semantic_sources = {"unchecked_return", "arbitrary_memory_access", "shared_state_lifetime"}

        for candidate in ranked:
            if len(selected) >= stage1_limit:
                break
            object_id = candidate.details.get("object_id")
            if candidate.source in semantic_sources or candidate.source == "missing_obligation":
                add(candidate)
                continue
            if not object_id or object_id in object_seen:
                continue
            if candidate.source not in {"memory_write", "execution_point", "use_event", "check_event"}:
                continue
            add(candidate)

        for candidate in ranked:
            if len(selected) >= stage2_limit:
                break
            if candidate.source == "control_transfer":
                continue
            if candidate.function and function_counts[candidate.function] >= 1:
                continue
            add(candidate)

        for candidate in ranked:
            if len(selected) >= limit:
                break
            if candidate.source == "control_transfer" and candidate.function and function_counts[candidate.function] >= 1:
                continue
            if candidate.function and function_counts[candidate.function] >= 4:
                continue
            add(candidate)

        for candidate in ranked:
            if len(selected) >= limit:
                break
            add(candidate)

        return selected

    def rank(self, summary: dict, candidates: list[RootCandidate], limit: int) -> list[dict]:
        traits = self._summary_traits(summary)
        merged: dict[tuple[str | None, str | None], RootCandidate] = {}
        for candidate in candidates:
            if candidate.matched_rules and not any(self.rulebook.group_enabled(x) for x in candidate.matched_rules):
                continue
            self._apply_context_score(candidate, traits)
            key = (candidate.instruction, candidate.function)
            existing = merged.get(key)
            if existing:
                existing.merge(candidate)
            else:
                merged[key] = candidate
        ranked = sorted(
            merged.values(),
            key=lambda item: (
                -item.score,
                self.SOURCE_ORDER.get(item.source, 99),
                item.instruction or "",
                item.function or "",
            ),
        )
        ranked = self._select_diverse(ranked, limit)
        return [candidate.as_dict(rank) for rank, candidate in enumerate(ranked[:limit], start=1)]


class RuleBasedDiagnoser:
    DEFAULT_RANK_LIMIT = 30

    def __init__(self, *, disabled_rule_groups: set[str] | None = None, backend_name: str = "rule"):
        self.disabled_rule_groups = set(disabled_rule_groups or set())
        self.backend_name = backend_name
        self.rulebook = CandidateRuleBook(self.disabled_rule_groups)
        self.generator = CandidateGenerator(self.rulebook)
        self.scorer = CandidateScorer(self.rulebook)

    def _rank_root_instruction_candidates(self, summary: dict, *, limit: int | None = None, **_: object) -> list[dict]:
        candidates = self.generator.generate(summary)
        return self.scorer.rank(summary, candidates, limit or self.DEFAULT_RANK_LIMIT)

    def _extract_location_candidates(self, summary: dict, limit: int = 3) -> list[str]:
        return [entry.get("frame") for entry in self._rank_root_instruction_candidates(summary, limit=limit) if entry.get("frame")]

    def _best_location(self, summary: dict) -> tuple[str | None, str | None]:
        ranked = self._rank_root_instruction_candidates(summary, limit=1)
        if not ranked:
            return None, None
        return ranked[0].get("instruction"), ranked[0].get("function")

    def _manifestation(self, summary: dict, candidates: list[dict]) -> tuple[str, str]:
        exception_type = summary.get("exception_type") or ""
        top_rules = set(candidates[0].get("matched_rules", []) if candidates else [])
        if "memory_corruption" in top_rules:
            return "memory_state_corruption", "Top candidate is a concrete write/copy/state mutation on the replay path."
        if "indirect_control" in top_rules:
            return "indirect_control_flow_failure", "Top candidate controls callback, handler, endpoint, or dispatch state."
        if "timer_event" in top_rules:
            return "delayed_event_state_failure", "Top candidate belongs to timer/event state propagated before the crash."
        if "driver_api_misuse" in top_rules:
            return "driver_api_state_misuse", "Top candidate is on a driver/API binding or command-validation path."
        if any(x in exception_type for x in CandidateScorer.CRASH_CONTROL_EXCEPTIONS):
            return "control_or_code_integrity_fault", "Replay terminates at a concrete control/code integrity fault."
        return "memory_access_fault", "Replay terminates at a concrete memory fault."

    def diagnose(self, card: EvidenceCard) -> DiagnosisResult:
        summary = card.summary
        ranked = self._rank_root_instruction_candidates(summary, limit=self.DEFAULT_RANK_LIMIT)
        likely_fault_instruction, likely_fault_function = self._best_location(summary)
        manifestation, rationale = self._manifestation(summary, ranked)
        predicted_root_cause = (
            ranked[0]["matched_rules"][0]
            if ranked and ranked[0].get("matched_rules")
            else "root_instruction_candidate"
        )
        return DiagnosisResult(
            crash_id=card.crash_id,
            backend=self.backend_name,
            predicted_real_bug=True,
            predicted_root_cause=predicted_root_cause,
            predicted_manifestation=manifestation,
            confidence=min(1.0, ranked[0]["score"] / 200.0) if ranked else 0.0,
            location_candidates=self._extract_location_candidates(summary),
            root_instruction_candidates=ranked,
            likely_fault_instruction=likely_fault_instruction,
            likely_fault_function=likely_fault_function,
            rationale=rationale,
            metadata={
                "disabled_rule_groups": sorted(self.disabled_rule_groups),
                "event_model": "event_candidate_generation_and_scoring",
                "memory_write_pc_granularity": "store_instruction_hook",
            },
        )


class TaintBasedDiagnoser(RuleBasedDiagnoser):
    def __init__(self) -> None:
        super().__init__(backend_name="taint")


class LLMBasedDiagnoser:
    """Rule-free, hierarchical LLM diagnosis over raw evidence and the full trace."""

    DEFAULT_API_URL = "https://api.deepseek.com/chat/completions"
    DEFAULT_MODEL = "deepseek-chat"
    DEFAULT_TRACE_PAGE_SIZE = 512
    DEFAULT_TRACE_CHUNK_SIZE = 12000
    DEFAULT_TRACE_CHUNK_PAGES = 512
    DEFAULT_EVIDENCE_CHUNK_SIZE = 160
    DEFAULT_REDUCE_BATCH_SIZE = 160
    ROOT_CANDIDATE_LIMIT = 30

    @staticmethod
    def _env_int(name: str, default: int, minimum: int) -> int:
        try:
            value = int(os.environ.get(name, default))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{name} must be an integer") from exc
        if value < minimum:
            raise ValueError(f"{name} must be at least {minimum}")
        return value

    @staticmethod
    def _core_evidence(summary: dict) -> dict:
        return {
            "exception_type": summary.get("exception_type"),
            "exception_value": summary.get("exception_value"),
            "fault_pc": summary.get("fault_pc"),
            "fault_address": summary.get("fault_address"),
            "icount": summary.get("icount"),
            "active_irq": summary.get("active_irq"),
        }

    @staticmethod
    def _catalog(summary: dict) -> tuple[dict[int, dict], dict[str, int]]:
        by_id: dict[int, dict] = {}
        by_pc: dict[str, int] = {}
        execution_by_pc = {
            instruction: point
            for point in (summary.get("execution_points") or [])
            if (instruction := _normalize_pc(point.get("pc"))) is not None
        }
        for item in summary.get("instruction_catalog") or []:
            try:
                candidate_id = int(item["id"])
            except (KeyError, TypeError, ValueError):
                continue
            instruction = _normalize_pc(item.get("pc"))
            if instruction is None or candidate_id in by_id:
                continue
            normalized = {
                "candidate_id": candidate_id,
                "instruction": instruction,
                "disassembly": item.get("disassembly") or "",
                "symbol": item.get("symbol") or "",
            }
            execution = execution_by_pc.get(instruction)
            if execution:
                normalized["execution"] = {
                    "first_icount": execution.get("first_icount"),
                    "last_icount": execution.get("last_icount"),
                    "hit_count": execution.get("hit_count"),
                }
            by_id[candidate_id] = normalized
            by_pc[instruction] = candidate_id
        return by_id, by_pc

    @classmethod
    def _annotate_evidence(cls, value: object, by_pc: dict[str, int]) -> object:
        if isinstance(value, list):
            return [cls._annotate_evidence(item, by_pc) for item in value]
        if isinstance(value, str):
            match = re.search(r"0x[0-9a-fA-F]+", value)
            instruction = _normalize_pc(match.group(0)) if match else None
            if instruction in by_pc:
                return {
                    "text": value,
                    "instruction_candidate_id": by_pc[instruction],
                }
            return value
        if not isinstance(value, dict):
            return value
        annotated = {
            key: cls._annotate_evidence(item, by_pc)
            for key, item in value.items()
        }
        for key in ("pc", "instruction", "writer_pc", "write_pc", "read_pc"):
            instruction = _normalize_pc(value.get(key))
            if instruction in by_pc:
                annotated[f"{key}_candidate_id"] = by_pc[instruction]
        return annotated

    @classmethod
    def _evidence_units(cls, summary: dict, by_pc: dict[str, int]) -> list[dict]:
        units = [
            {
                "kind": "crash_context",
                "value": cls._annotate_evidence(cls._core_evidence(summary), by_pc),
            }
        ]
        fields = (
            "stack_frames",
            "last_block_symbols",
            "execution_block_symbols",
            "execution_points",
            "memory_writes",
            "control_transfers",
            "object_histories",
            "suspicious_mmio",
        )
        for field_name in fields:
            for value in summary.get(field_name) or []:
                units.append(
                    {
                        "kind": field_name,
                        "value": cls._annotate_evidence(value, by_pc),
                    }
                )
        for name, value in (summary.get("registers") or {}).items():
            units.append({"kind": "register", "value": {"name": name, "value": value}})
        return units

    @classmethod
    def _compact_raw_evidence(cls, summary: dict, by_pc: dict[str, int]) -> dict:
        event_limit = cls._env_int("LLM_COMPACT_EVENT_LIMIT", 128, 1)
        memory_writes = summary.get("memory_writes") or []
        memory_flows = summary.get("memory_flows") or []
        control_transfers = summary.get("control_transfers") or []
        compact = {
            "crash_context": cls._core_evidence(summary),
            "stack_frames": summary.get("stack_frames") or [],
            "last_block_frames": summary.get("last_block_frames") or [],
            "last_block_symbols": summary.get("last_block_symbols") or [],
            "registers": summary.get("registers") or {},
            "suspicious_mmio": summary.get("suspicious_mmio") or [],
            "recent_memory_writes": memory_writes[:event_limit],
            "recent_memory_flows": memory_flows[:event_limit],
            "recent_control_transfers": control_transfers[:event_limit],
            "coverage": {
                "memory_writes_available": len(memory_writes),
                "memory_writes_included": min(len(memory_writes), event_limit),
                "memory_flows_available": len(memory_flows),
                "memory_flows_included": min(len(memory_flows), event_limit),
                "control_transfers_available": len(control_transfers),
                "control_transfers_included": min(len(control_transfers), event_limit),
                "all_unique_execution_points_are_attached_to_instruction_catalog": True,
            },
        }
        return cls._annotate_evidence(compact, by_pc)

    @staticmethod
    def _candidate_ids_in(value: object) -> set[int]:
        found: set[int] = set()
        if isinstance(value, list):
            for item in value:
                found.update(LLMBasedDiagnoser._candidate_ids_in(item))
        elif isinstance(value, dict):
            for key, item in value.items():
                if key.endswith("_candidate_id"):
                    try:
                        found.add(int(item))
                    except (TypeError, ValueError):
                        pass
                else:
                    found.update(LLMBasedDiagnoser._candidate_ids_in(item))
        return found

    @staticmethod
    def _parse_candidate_items(value: object, allowed_ids: set[int]) -> list[dict]:
        parsed: list[dict] = []
        seen: set[int] = set()
        if not isinstance(value, list):
            return parsed
        for index, item in enumerate(value, start=1):
            raw_id = item.get("candidate_id") if isinstance(item, dict) else item
            try:
                candidate_id = int(raw_id)
            except (TypeError, ValueError):
                continue
            if candidate_id not in allowed_ids or candidate_id in seen:
                continue
            seen.add(candidate_id)
            normalized = {
                "candidate_id": candidate_id,
                "reason": item.get("reason") if isinstance(item, dict) else None,
                "rank": index,
            }
            if isinstance(item, dict):
                for key in ("causal_role", "decisive_evidence"):
                    value = item.get(key)
                    if isinstance(value, str):
                        normalized[key] = value[:240]
            parsed.append(normalized)
        return parsed

    @staticmethod
    def _estimate_cost_usd(usage: dict) -> float | None:
        prompt_tokens = usage.get("prompt_tokens") or 0
        completion_tokens = usage.get("completion_tokens") or 0
        try:
            if os.environ.get("LLM_INPUT_COST_PER_1K") is not None:
                return round(
                    prompt_tokens / 1000.0 * float(os.environ["LLM_INPUT_COST_PER_1K"])
                    + completion_tokens / 1000.0 * float(os.environ["LLM_OUTPUT_COST_PER_1K"]),
                    6,
                )
            if os.environ.get("LLM_INPUT_COST_PER_1M") is not None:
                return round(
                    prompt_tokens / 1_000_000.0 * float(os.environ["LLM_INPUT_COST_PER_1M"])
                    + completion_tokens / 1_000_000.0 * float(os.environ["LLM_OUTPUT_COST_PER_1M"]),
                    6,
                )
        except (KeyError, TypeError, ValueError):
            return None
        return None

    def _request_json(
        self,
        prompt: str,
        stage: str,
        api_key: str,
        api_url: str,
        model: str,
    ) -> tuple[dict, dict]:
        timeout = self._env_int("LLM_API_TIMEOUT_SECONDS", 180, 1)
        retry_count = self._env_int("LLM_JSON_RETRIES", 2, 0)
        max_tokens = self._env_int("LLM_MAX_COMPLETION_TOKENS", 2048, 256)
        retry_max_tokens = self._env_int(
            "LLM_MAX_RETRY_COMPLETION_TOKENS", max(8192, max_tokens), max_tokens
        )
        aggregate_usage = {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "_api_calls": 0,
        }
        last_error: Exception | None = None
        last_finish_reason = None
        for attempt in range(retry_count + 1):
            if attempt:
                time.sleep(min(2 ** (attempt - 1), 4))
            retry_instruction = ""
            if attempt:
                retry_instruction = (
                    "\nYour previous response was invalid or truncated. Return one compact JSON object. "
                    "Use no Markdown, at most 30 list items, and keep every string under 160 characters."
                )
            body = {
                "model": model,
                "temperature": 0,
                "max_tokens": min(max_tokens * (2**attempt), retry_max_tokens),
                "response_format": {"type": "json_object"},
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You analyze firmware crash traces. Return one compact, valid JSON object only. "
                            "Never invent a candidate ID or instruction address."
                        ),
                    },
                    {"role": "user", "content": prompt + retry_instruction},
                ],
            }
            req = request.Request(
                api_url,
                data=json.dumps(body, separators=(",", ":")).encode("utf-8"),
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                method="POST",
            )
            aggregate_usage["_api_calls"] += 1
            try:
                with request.urlopen(req, timeout=timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                call_usage = data.get("usage") or {}
                for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                    aggregate_usage[key] += int(call_usage.get(key) or 0)
                choice = data["choices"][0]
                last_finish_reason = choice.get("finish_reason")
                content = choice["message"]["content"].strip()
                if content.startswith("```"):
                    content = re.sub(r"^```(?:json)?\s*|\s*```$", "", content, flags=re.S)
                parsed = json.loads(content)
                if not isinstance(parsed, dict):
                    raise TypeError("top-level LLM response is not an object")
                return parsed, aggregate_usage
            except Exception as exc:
                last_error = exc
        raise RuntimeError(
            f"LLM {stage} failed after {retry_count + 1} attempts "
            f"(finish_reason={last_finish_reason!r}): {last_error}"
        ) from last_error

    @staticmethod
    def _add_usage(total: dict, usage: dict) -> None:
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            try:
                total[key] += int(usage.get(key) or 0)
            except (TypeError, ValueError):
                pass
        total["api_calls"] += int(usage.get("_api_calls") or 1)

    def _analyze_evidence(
        self,
        units: list[dict],
        catalog_ids: set[int],
        core: dict,
        api: tuple[str, str, str],
        usage: dict,
    ) -> tuple[list[str], list[dict], int]:
        chunk_size = self._env_int(
            "LLM_EVIDENCE_CHUNK_SIZE", self.DEFAULT_EVIDENCE_CHUNK_SIZE, 1
        )
        findings: list[str] = []
        candidates: list[dict] = []
        chunk_count = (len(units) + chunk_size - 1) // chunk_size
        for chunk_index, start in enumerate(range(0, len(units), chunk_size), start=1):
            chunk = units[start : start + chunk_size]
            allowed_ids = self._candidate_ids_in(chunk).intersection(catalog_ids)
            payload = {
                "stage": "raw_evidence_analysis",
                "chunk_index": chunk_index,
                "chunk_count": chunk_count,
                "crash_context": core,
                "evidence_units": chunk,
            }
            prompt = (
                "Analyze every evidence unit in this chunk. This is a rule-free retrieval experiment. "
                "Return {\"findings\":[short factual causal observations],"
                "\"candidate_ids\":[{\"candidate_id\":integer,\"reason\":string}]}. "
                "Return at most 12 findings and 20 candidate_ids. Keep every finding/reason under 160 "
                "characters. candidate_ids may only use *_candidate_id values explicitly present in "
                "this chunk.\n"
                + json.dumps(payload, separators=(",", ":"))
            )
            parsed, call_usage = self._request_json(prompt, f"evidence chunk {chunk_index}", *api)
            self._add_usage(usage, call_usage)
            findings.extend(
                str(item).strip()[:160]
                for item in (parsed.get("findings") or [])[:12]
                if str(item).strip()
            )
            candidates.extend(
                self._parse_candidate_items(parsed.get("candidate_ids"), allowed_ids)[:20]
            )
        return findings, candidates, chunk_count

    def _reduce_findings(
        self,
        findings: list[str],
        core: dict,
        api: tuple[str, str, str],
        usage: dict,
    ) -> list[str]:
        batch_size = self._env_int(
            "LLM_REDUCE_BATCH_SIZE", self.DEFAULT_REDUCE_BATCH_SIZE, 20
        )
        current = list(dict.fromkeys(findings))
        while len(current) > batch_size:
            reduced: list[str] = []
            for batch_index, start in enumerate(range(0, len(current), batch_size), start=1):
                batch = current[start : start + batch_size]
                prompt = (
                    "Consolidate these evidence findings without adding facts. Preserve distinct causal "
                    "possibilities and return JSON {\"findings\":[...]}, at most 40 findings.\n"
                    + json.dumps({"crash_context": core, "findings": batch}, separators=(",", ":"))
                )
                parsed, call_usage = self._request_json(
                    prompt, f"evidence reduction batch {batch_index}", *api
                )
                self._add_usage(usage, call_usage)
                reduced.extend(
                    str(item).strip()
                    for item in (parsed.get("findings") or [])[:40]
                    if str(item).strip()
                )
            current = list(dict.fromkeys(reduced))
            if not current:
                raise RuntimeError("LLM evidence reduction returned no findings")
        return current

    @staticmethod
    def _merge_nominations(pool: dict[int, dict], items: list[dict], source: str) -> None:
        for item in items:
            candidate_id = item["candidate_id"]
            entry = pool.setdefault(
                candidate_id,
                {"candidate_id": candidate_id, "nominations": 0, "best_rank": 10**9, "reasons": []},
            )
            entry["nominations"] += 1
            entry["best_rank"] = min(entry["best_rank"], item.get("rank") or 10**9)
            reason = str(item.get("reason") or "").strip()
            if reason and reason not in entry["reasons"] and len(entry["reasons"]) < 6:
                entry["reasons"].append(reason)
            entry.setdefault("sources", set()).add(source)

    @staticmethod
    def _compress_basic_block_trace(
        trace: list[int], boundaries: list[int]
    ) -> tuple[dict[int, list[int]], list[int]]:
        normalized_boundaries: list[int] = []
        previous = -1
        for raw_boundary in boundaries:
            try:
                boundary = int(raw_boundary)
            except (TypeError, ValueError) as exc:
                raise RuntimeError("instruction trace contains an invalid block boundary") from exc
            if boundary < previous:
                raise RuntimeError("instruction trace block boundaries are not monotonic")
            previous = boundary
            if 0 <= boundary < len(trace) and (
                not normalized_boundaries or boundary != normalized_boundaries[-1]
            ):
                normalized_boundaries.append(boundary)
        if not normalized_boundaries:
            raise RuntimeError("complete instruction trace has no dynamic basic-block boundaries")
        if normalized_boundaries[0] != 0:
            normalized_boundaries.insert(0, 0)

        template_ids_by_content: dict[tuple[int, ...], int] = {}
        template_catalog: dict[int, list[int]] = {}
        block_trace: list[int] = []
        ends = normalized_boundaries[1:] + [len(trace)]
        for start, end in zip(normalized_boundaries, ends):
            content = tuple(trace[start:end])
            if not content:
                continue
            template_id = template_ids_by_content.get(content)
            if template_id is None:
                template_id = len(template_catalog)
                template_ids_by_content[content] = template_id
                template_catalog[template_id] = list(content)
            block_trace.append(template_id)
        reconstructed_length = sum(len(template_catalog[item]) for item in block_trace)
        if reconstructed_length != len(trace):
            raise RuntimeError("lossless basic-block trace encoding failed its length invariant")
        return template_catalog, block_trace

    @staticmethod
    def _compress_block_pages(
        block_trace: list[int], page_size: int
    ) -> tuple[dict[int, list[int]], list[int]]:
        page_ids_by_content: dict[tuple[int, ...], int] = {}
        page_catalog: dict[int, list[int]] = {}
        page_trace: list[int] = []
        for start in range(0, len(block_trace), page_size):
            content = tuple(block_trace[start : start + page_size])
            page_id = page_ids_by_content.get(content)
            if page_id is None:
                page_id = len(page_catalog)
                page_ids_by_content[content] = page_id
                page_catalog[page_id] = list(content)
            page_trace.append(page_id)
        if sum(len(page_catalog[item]) for item in page_trace) != len(block_trace):
            raise RuntimeError("lossless block-page encoding failed its length invariant")
        return page_catalog, page_trace

    def _trace_transport_chunks(
        self,
        block_catalog: dict[int, list[int]],
        page_catalog: dict[int, list[int]],
        page_trace: list[int],
    ) -> list[list[int]]:
        max_unique_instructions = self._env_int(
            "LLM_TRACE_CHUNK_SIZE", self.DEFAULT_TRACE_CHUNK_SIZE, 100
        )
        max_page_references = self._env_int(
            "LLM_TRACE_CHUNK_PAGES", self.DEFAULT_TRACE_CHUNK_PAGES, 1
        )
        chunks: list[list[int]] = []
        current: list[int] = []
        current_block_templates: set[int] = set()
        current_unique_instruction_count = 0
        for page_id in page_trace:
            page_block_templates = set(page_catalog[page_id])
            new_block_templates = page_block_templates.difference(current_block_templates)
            added_count = sum(len(block_catalog[item]) for item in new_block_templates)
            exceeds_budget = (
                current
                and (
                    len(current) >= max_page_references
                    or current_unique_instruction_count + added_count > max_unique_instructions
                )
            )
            if exceeds_budget:
                chunks.append(current)
                current = []
                current_block_templates = set()
                current_unique_instruction_count = 0
                new_block_templates = page_block_templates
                added_count = sum(len(block_catalog[item]) for item in new_block_templates)
            current.append(page_id)
            current_block_templates.update(new_block_templates)
            current_unique_instruction_count += added_count
        if current:
            chunks.append(current)
        return chunks

    def _analyze_trace(
        self,
        trace: list[int],
        boundaries: list[int],
        catalog: dict[int, dict],
        core: dict,
        evidence_context: dict,
        api: tuple[str, str, str],
        usage: dict,
        pool: dict[int, dict],
    ) -> dict:
        page_size = self._env_int(
            "LLM_TRACE_PAGE_SIZE", self.DEFAULT_TRACE_PAGE_SIZE, 16
        )
        block_catalog, block_trace = self._compress_basic_block_trace(trace, boundaries)
        page_catalog, page_trace = self._compress_block_pages(block_trace, page_size)
        transport_chunks = self._trace_transport_chunks(
            block_catalog, page_catalog, page_trace
        )
        chunk_count = len(transport_chunks)
        page_offset = 0
        occurrence_offset = 0
        for chunk_index, ordered_page_ids in enumerate(transport_chunks, start=1):
            referenced_page_ids = sorted(set(ordered_page_ids))
            referenced_block_template_ids = {
                template_id
                for page_id in referenced_page_ids
                for template_id in page_catalog[page_id]
            }
            allowed_ids = {
                candidate_id
                for template_id in referenced_block_template_ids
                for candidate_id in block_catalog[template_id]
            }
            local_catalog = [catalog[candidate_id] for candidate_id in sorted(allowed_ids)]
            occurrence_count = sum(
                len(block_catalog[template_id])
                for page_id in ordered_page_ids
                for template_id in page_catalog[page_id]
            )
            payload = {
                "stage": "lossless_complete_dynamic_instruction_trace_analysis",
                "chunk_index": chunk_index,
                "chunk_count": chunk_count,
                "encoding": (
                    "lossless two-level dictionary; expand ordered_page_ids to block_template_ids, "
                    "then expand each block template to instruction candidate_ids"
                ),
                "global_page_start": page_offset,
                "global_page_end_exclusive": page_offset + len(ordered_page_ids),
                "global_instruction_occurrence_start": occurrence_offset,
                "global_instruction_occurrence_end_exclusive": occurrence_offset + occurrence_count,
                "crash_context": core,
                "compact_raw_evidence": evidence_context,
                "instruction_catalog_for_this_chunk": local_catalog,
                "basic_block_template_catalog_for_this_chunk": [
                    {
                        "block_template_id": template_id,
                        "candidate_ids": block_catalog[template_id],
                    }
                    for template_id in sorted(referenced_block_template_ids)
                ],
                "block_page_catalog_for_this_chunk": [
                    {"page_id": page_id, "block_template_ids": page_catalog[page_id]}
                    for page_id in referenced_page_ids
                ],
                "ordered_page_ids": ordered_page_ids,
            }
            prompt = (
                "Analyze the losslessly encoded complete ordered dynamic instruction subsequence below "
                "together with the compact raw crash evidence. Both dictionary levels are compression only: "
                "expand them conceptually and account for every instruction occurrence. Rank up "
                "to 30 plausible root instructions from this chunk. Return "
                "JSON {\"candidate_ids\":[{\"candidate_id\":integer,\"reason\":string}]}. "
                "Use only candidate IDs in instruction_catalog_for_this_chunk. Do not rank the crash "
                "manifestation merely because it is last; seek the earliest causal instruction supported "
                "by evidence and temporal order.\n"
                + json.dumps(payload, separators=(",", ":"))
            )
            parsed, call_usage = self._request_json(prompt, f"trace chunk {chunk_index}", *api)
            self._add_usage(usage, call_usage)
            items = self._parse_candidate_items(parsed.get("candidate_ids"), allowed_ids)
            self._merge_nominations(pool, items, f"trace_chunk_{chunk_index}")
            page_offset += len(ordered_page_ids)
            occurrence_offset += occurrence_count
        if page_offset != len(page_trace) or occurrence_offset != len(trace):
            raise RuntimeError("trace transport did not cover the complete encoded track")
        return {
            "trace_chunk_count": chunk_count,
            "trace_page_size": page_size,
            "trace_page_count": len(page_trace),
            "trace_unique_page_count": len(page_catalog),
            "trace_basic_block_count": len(block_trace),
            "trace_unique_basic_block_template_count": len(block_catalog),
            "trace_page_references_processed": page_offset,
            "trace_occurrences_processed": occurrence_offset,
            "trace_encoding": "lossless_basic_block_and_page_dictionary",
        }

    def _candidate_payload(self, entry: dict, catalog: dict[int, dict]) -> dict:
        payload = dict(catalog[entry["candidate_id"]])
        payload.update(
            {
                "nominations": entry.get("nominations", 0),
                "best_chunk_rank": entry.get("best_rank"),
                "reasons": entry.get("reasons", []),
            }
        )
        return payload

    def _reduce_candidates(
        self,
        pool: dict[int, dict],
        catalog: dict[int, dict],
        core: dict,
        evidence_context: dict,
        api: tuple[str, str, str],
        usage: dict,
    ) -> dict[int, dict]:
        batch_size = self._env_int(
            "LLM_REDUCE_BATCH_SIZE", self.DEFAULT_REDUCE_BATCH_SIZE, 20
        )
        current = dict(pool)
        round_index = 0
        while len(current) > batch_size:
            round_index += 1
            reduced: dict[int, dict] = {}
            entries = list(current.values())
            for batch_index, start in enumerate(range(0, len(entries), batch_size), start=1):
                batch = entries[start : start + batch_size]
                allowed_ids = {entry["candidate_id"] for entry in batch}
                payload = {
                    "crash_context": core,
                    "compact_raw_evidence": evidence_context,
                    "candidates": [self._candidate_payload(entry, catalog) for entry in batch],
                }
                prompt = (
                    "Reduce this LLM-nominated root-instruction set. Return JSON "
                    "{\"candidate_ids\":[{\"candidate_id\":integer,\"reason\":string}]}, retaining "
                    "up to 60 strongest candidates. Use only IDs provided.\n"
                    + json.dumps(payload, separators=(",", ":"))
                )
                parsed, call_usage = self._request_json(
                    prompt, f"candidate reduction round {round_index} batch {batch_index}", *api
                )
                self._add_usage(usage, call_usage)
                selected = self._parse_candidate_items(parsed.get("candidate_ids"), allowed_ids)
                selected = selected[:60]
                if not selected:
                    raise RuntimeError("LLM candidate reduction returned no valid candidates")
                for item in selected:
                    original = current[item["candidate_id"]]
                    copied = dict(original)
                    copied["reasons"] = list(original.get("reasons", []))
                    reason = str(item.get("reason") or "").strip()
                    if reason and reason not in copied["reasons"]:
                        copied["reasons"].append(reason)
                    reduced[item["candidate_id"]] = copied
            current = reduced
        return current

    def diagnose(self, card: EvidenceCard) -> DiagnosisResult:
        api_key = os.environ.get("LLM_API_KEY") or os.environ.get("DEEPSEEK_API_KEY")
        if not api_key:
            raise RuntimeError("LLM_API_KEY or DEEPSEEK_API_KEY is not set; Rule fallback is disabled")
        api = (
            api_key,
            os.environ.get("LLM_API_URL", self.DEFAULT_API_URL),
            os.environ.get("LLM_MODEL", self.DEFAULT_MODEL),
        )

        summary = card.summary
        catalog, by_pc = self._catalog(summary)
        trace = summary.get("instruction_trace") or []
        boundaries = summary.get("instruction_trace_block_boundaries") or []
        if not catalog or not trace:
            raise RuntimeError("complete instruction catalog/trace is missing; Rule fallback is disabled")
        try:
            trace = [int(candidate_id) for candidate_id in trace]
        except (TypeError, ValueError) as exc:
            raise RuntimeError("instruction trace contains a non-integer candidate ID") from exc
        unknown_ids = set(trace).difference(catalog)
        if unknown_ids:
            raise RuntimeError(f"instruction trace contains unknown candidate IDs: {sorted(unknown_ids)[:10]}")

        usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "api_calls": 0}
        core = self._core_evidence(summary)
        evidence_context = self._compact_raw_evidence(summary, by_pc)

        pool: dict[int, dict] = {}
        trace_metadata = self._analyze_trace(
            trace, boundaries, catalog, core, evidence_context, api, usage, pool
        )
        if not pool:
            raise RuntimeError("LLM produced no valid candidate IDs from evidence or trace")
        reduced = self._reduce_candidates(pool, catalog, core, evidence_context, api, usage)

        terminal_window_size = self._env_int("LLM_TERMINAL_TRACE_WINDOW", 256, 1)
        terminal_trace = trace[-terminal_window_size:]
        for candidate_id in terminal_trace:
            reduced.setdefault(
                candidate_id,
                {
                    "candidate_id": candidate_id,
                    "nominations": 0,
                    "best_rank": 10**9,
                    "reasons": [
                        "Instruction occurs in the raw terminal dynamic-trace window."
                    ],
                    "sources": {"terminal_trace_context"},
                },
            )

        allowed_ids = set(reduced)
        final_payload = {
            "crash_context": core,
            "compact_raw_evidence": evidence_context,
            "ordered_terminal_instruction_candidate_ids": terminal_trace,
            "candidates": [self._candidate_payload(entry, catalog) for entry in reduced.values()],
        }
        final_prompt = (
            "Produce the final root-instruction ranking for this firmware crash. Return JSON with keys "
            "predicted_root_cause, predicted_manifestation, confidence, rationale, and "
            "root_instruction_candidates. root_instruction_candidates must contain exactly the strongest "
            "min(30, number of candidates) items as {candidate_id, reason}, ranked best first. Use only "
            "provided IDs. Distinguish the instruction that created the invalid state from later library "
            "instructions that merely manifested it. For calls, checks, and returned values, inspect the "
            "exact caller-side instruction immediately before the subsequent use. This is rule-free "
            "retrieval; do not invent addresses.\n"
            + json.dumps(final_payload, separators=(",", ":"))
        )
        parsed, call_usage = self._request_json(final_prompt, "final ranking", *api)
        self._add_usage(usage, call_usage)
        final_items = self._parse_candidate_items(
            parsed.get("root_instruction_candidates"), allowed_ids
        )[: self.ROOT_CANDIDATE_LIMIT]
        if not final_items:
            raise RuntimeError("LLM final ranking returned no valid trace candidate IDs")

        ranked = []
        for rank, item in enumerate(final_items, start=1):
            catalog_item = catalog[item["candidate_id"]]
            symbol = catalog_item["symbol"]
            function = symbol.split(" at ", 1)[0].strip() or None
            ranked.append(
                {
                    "rank": rank,
                    "candidate_id": item["candidate_id"],
                    "instruction": catalog_item["instruction"],
                    "disassembly": catalog_item["disassembly"],
                    "function": function,
                    "frame": f"{catalog_item['instruction']}: {symbol}".strip(),
                    "source": "llm_full_trace",
                    "score": float(101 - rank),
                    "matched_rules": [],
                    "reason": item.get("reason"),
                }
            )

        estimated_cost = self._estimate_cost_usd(usage)
        if estimated_cost is not None:
            usage["estimated_cost_usd"] = estimated_cost
        usage.update(
            {
                "model": api[2],
                "rule_fallback_used": False,
                "evidence_mode": "compact_raw_no_llm_preprocessing",
                "evidence_chunk_count": 0,
                "compact_event_limit": self._env_int("LLM_COMPACT_EVENT_LIMIT", 128, 1),
                "instruction_catalog_size": len(catalog),
                "instruction_trace_length": len(trace),
                **trace_metadata,
                "trace_chunks_processed": trace_metadata["trace_chunk_count"],
                "complete_trace_coverage": True,
                "pre_reduction_candidate_count": len(pool),
                "terminal_trace_window_size": len(terminal_trace),
                "final_rerank_candidate_count": len(reduced),
            }
        )
        top = ranked[0]
        return DiagnosisResult(
            crash_id=card.crash_id,
            backend="llm",
            predicted_real_bug=True,
            predicted_root_cause=parsed.get("predicted_root_cause"),
            predicted_manifestation=parsed.get("predicted_manifestation"),
            confidence=parsed.get("confidence"),
            location_candidates=[item["frame"] for item in ranked],
            root_instruction_candidates=ranked,
            likely_fault_instruction=top["instruction"],
            likely_fault_function=top["function"],
            rationale=parsed.get("rationale"),
            metadata=usage,
        )


class StructuralCandidateRetriever:
    """Retrieve root-instruction candidates from dynamic structure, without names or LLMs."""

    DEFAULT_POOL_SIZE = 300
    DEFAULT_CONTEXT_WINDOW = 4
    RECENCY_BANDS = (64, 256, 1024, 4096, 16384, 65536, 262144)
    CLASS_QUOTA = 32
    BAND_QUOTA = 24

    @staticmethod
    def _mnemonic(disassembly: str) -> str:
        text = (disassembly or "").lower().strip()
        if ":" in text and re.match(r"^(?:0x)?[0-9a-f]+\s*:", text):
            text = text.split(":", 1)[1].strip()
        match = re.search(r"\b([a-z][a-z0-9.]*)\b", text)
        return match.group(1).split(".", 1)[0] if match else ""

    @classmethod
    def _instruction_classes(cls, disassembly: str) -> set[str]:
        mnemonic = cls._mnemonic(disassembly)
        text = (disassembly or "").lower()
        classes: set[str] = set()
        if mnemonic in {"bl", "blx"}:
            classes.add("call")
        if mnemonic.startswith("str") or mnemonic.startswith("stm") or mnemonic in {"push", "swp", "swpb"}:
            classes.add("store")
        if mnemonic in {"cmp", "cmn", "tst", "teq", "cbz", "cbnz"}:
            classes.add("check")
        conditional_branch = bool(re.fullmatch(r"b(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)", mnemonic))
        if mnemonic in {"b", "bx", "bl", "blx", "cbz", "cbnz"} or conditional_branch:
            classes.add("control")
        if mnemonic.startswith("ldr") or mnemonic.startswith("ldm") or mnemonic == "pop":
            classes.add("load")
        if (mnemonic == "bx" and re.search(r"\blr\b", text)) or (
            mnemonic in {"pop", "ldr", "ldm", "ldmia"} and re.search(r"\bpc\b", text)
        ):
            classes.add("return")
        return classes

    @staticmethod
    def _frame_pcs(values: list[object]) -> set[str]:
        pcs = set()
        for value in values:
            match = re.search(r"0x[0-9a-fA-F]+", str(value))
            normalized = _normalize_pc(match.group(0)) if match else None
            if normalized:
                pcs.add(normalized)
        return pcs

    @staticmethod
    def _int(value: object) -> int | None:
        try:
            return int(value) if value is not None else None
        except (TypeError, ValueError):
            return None

    @classmethod
    def _recency_band(cls, delta: int) -> str:
        previous = 0
        for upper in cls.RECENCY_BANDS:
            if delta <= upper:
                return f"{previous + 1}-{upper}"
            previous = upper
        return f">{cls.RECENCY_BANDS[-1]}"

    @staticmethod
    def _add_signal(entry: dict, signal: str, score: float) -> None:
        old = entry["signal_scores"].get(signal)
        if old is None or score > old:
            entry["signal_scores"][signal] = score

    def _build_entries(
        self,
        summary: dict,
        aggregate_score: bool = True,
    ) -> tuple[dict[int, dict], list[int], dict[str, int]]:
        catalog, by_pc = LLMBasedDiagnoser._catalog(summary)
        raw_trace = summary.get("instruction_trace") or []
        if not catalog or not raw_trace:
            raise RuntimeError("complete instruction catalog/trace is missing")
        try:
            trace = [int(candidate_id) for candidate_id in raw_trace]
        except (TypeError, ValueError) as exc:
            raise RuntimeError("instruction trace contains a non-integer candidate ID") from exc
        unknown = set(trace).difference(catalog)
        if unknown:
            raise RuntimeError(f"instruction trace contains unknown candidate IDs: {sorted(unknown)[:10]}")

        occurrence: dict[int, dict] = {}
        for index, candidate_id in enumerate(trace):
            state = occurrence.get(candidate_id)
            if state is None:
                occurrence[candidate_id] = {"first_trace_index": index, "last_trace_index": index, "trace_hit_count": 1}
            else:
                state["last_trace_index"] = index
                state["trace_hit_count"] += 1

        entries: dict[int, dict] = {}
        trace_length = len(trace)
        for candidate_id, item in catalog.items():
            state = occurrence.get(candidate_id)
            if state is None:
                continue
            execution = item.get("execution") or {}
            hit_count = self._int(execution.get("hit_count")) or state["trace_hit_count"]
            delta = trace_length - 1 - state["last_trace_index"]
            classes = self._instruction_classes(item.get("disassembly") or "")
            entry = {
                **item,
                **state,
                "first_icount": self._int(execution.get("first_icount")),
                "last_icount": self._int(execution.get("last_icount")),
                "hit_count": hit_count,
                "delta_to_trace_end": delta,
                "recency_band": self._recency_band(delta),
                "classes": classes,
                "signal_scores": {},
            }
            recency_score = max(2.0, 28.0 - 4.5 * math.log10(delta + 1))
            self._add_signal(entry, "dynamic_recency", recency_score)
            window_score = 0.0
            for upper, score in ((64, 28.0), (256, 24.0), (1024, 20.0), (4096, 16.0), (16384, 12.0), (65536, 8.0), (262144, 4.0)):
                if delta <= upper:
                    window_score = score
                    break
            if window_score:
                self._add_signal(entry, f"terminal_window_{self._recency_band(delta)}", window_score)
            for instruction_class, score in {
                "store": 21.0,
                "check": 17.0,
                "call": 15.0,
                "control": 8.0,
                "load": 6.0,
                "return": -8.0,
            }.items():
                if instruction_class in classes:
                    self._add_signal(entry, f"instruction_class_{instruction_class}", score)
            if hit_count <= 1:
                self._add_signal(entry, "rare_execution", 14.0)
            elif hit_count <= 3:
                self._add_signal(entry, "rare_execution", 9.0)
            elif hit_count <= 10:
                self._add_signal(entry, "rare_execution", 4.0)
            entry["loop_penalty"] = min(20.0, max(0.0, 3.5 * math.log10(max(1, hit_count))))
            entries[candidate_id] = entry

        memory_pcs = {
            pc for event in (summary.get("memory_writes") or [])
            if (pc := _normalize_pc(event.get("pc"))) is not None
        }
        misaligned_stack_write_pcs: set[str] = set()
        for event in summary.get("memory_writes") or []:
            pc = _normalize_pc(event.get("pc"))
            sp = self._int(event.get("sp"))
            if pc is None or sp is None:
                continue
            if sp & 0x3:
                misaligned_stack_write_pcs.add(pc)
        stack_pcs = self._frame_pcs((summary.get("stack_frames") or []) + (summary.get("last_block_frames") or []))
        last_block_pcs = self._frame_pcs(summary.get("last_block_symbols") or [])
        control_pcs = {
            pc for event in (summary.get("control_transfers") or [])
            if (pc := _normalize_pc(event.get("pc"))) is not None
        }
        anchor_ids: set[int] = set()
        for pc in memory_pcs:
            if (candidate_id := by_pc.get(pc)) in entries:
                self._add_signal(entries[candidate_id], "exact_memory_write_pc", 48.0)
                anchor_ids.add(candidate_id)
        for pc in misaligned_stack_write_pcs:
            if (candidate_id := by_pc.get(pc)) in entries:
                mnemonic = self._mnemonic(entries[candidate_id].get("disassembly") or "")
                if mnemonic != "push" and not mnemonic.startswith("stm"):
                    # Keep stack corruption as raw evidence; it is a symptom shared by
                    # many instructions after the root cause and must not dominate ranking.
                    self._add_signal(entries[candidate_id], "misaligned_stack_pointer_write", 0.0)
                    anchor_ids.add(candidate_id)
        for pc in stack_pcs:
            if (candidate_id := by_pc.get(pc)) in entries:
                self._add_signal(entries[candidate_id], "stack_or_last_block_pc", 34.0)
                anchor_ids.add(candidate_id)
        for pc in last_block_pcs:
            if (candidate_id := by_pc.get(pc)) in entries:
                self._add_signal(entries[candidate_id], "last_block_symbol_pc", 30.0)
                anchor_ids.add(candidate_id)
        for pc in control_pcs:
            if (candidate_id := by_pc.get(pc)) in entries:
                self._add_signal(entries[candidate_id], "exact_control_transfer_pc", 12.0)

        flow_pairs: dict[tuple[int, int, int], int] = {}
        for event in summary.get("memory_flows") or []:
            writer_pc = _normalize_pc(event.get("write_pc"))
            reader_pc = _normalize_pc(event.get("read_pc"))
            writer_id = by_pc.get(writer_pc) if writer_pc else None
            reader_id = by_pc.get(reader_pc) if reader_pc else None
            addr = self._int(event.get("addr"))
            distance = self._int(event.get("distance"))
            write_sp = self._int(event.get("write_sp"))
            read_sp = self._int(event.get("read_sp"))
            if (
                writer_id not in entries
                or reader_id not in entries
                or writer_id == reader_id
                or addr is None
                or distance is None
                or distance < 256
                or write_sp is None
                or read_sp is None
                or abs(addr - write_sp) < 0x1000
                or abs(addr - read_sp) < 0x1000
            ):
                continue
            key = (writer_id, reader_id, addr)
            flow_pairs[key] = max(flow_pairs.get(key, 0), distance)

        for (writer_id, reader_id, _addr), distance in flow_pairs.items():
            writer = entries[writer_id]
            reader = entries[reader_id]
            if writer["hit_count"] > 3:
                continue
            distance_bonus = min(20.0, 4.0 * math.log10(max(1, distance)))
            self._add_signal(
                writer,
                "long_lived_nonstack_memory_definition",
                90.0 + distance_bonus,
            )
            self._add_signal(
                reader,
                "long_lived_nonstack_memory_use",
                74.0 + distance_bonus,
            )
            writer_function = (writer.get("symbol") or "").split(" at ", 1)[0].strip()
            reader_function = (reader.get("symbol") or "").split(" at ", 1)[0].strip()
            if (
                writer_function
                and reader_function
                and writer_function != reader_function
            ):
                self._add_signal(
                    writer,
                    "cross_function_memory_definition",
                    28.0,
                )
                self._add_signal(
                    reader,
                    "cross_function_memory_use",
                    16.0,
                )
            writer.setdefault("memory_flow_edges", []).append(
                {
                    "role": "definition",
                    "peer_candidate_id": reader_id,
                    "addr": f"0x{_addr:x}",
                    "distance": distance,
                }
            )
            reader.setdefault("memory_flow_edges", []).append(
                {
                    "role": "use",
                    "peer_candidate_id": writer_id,
                    "addr": f"0x{_addr:x}",
                    "distance": distance,
                }
            )
            anchor_ids.update((writer_id, reader_id))

        for anchor_id in anchor_ids:
            anchor = entries[anchor_id]
            center = anchor["last_trace_index"]
            for index in range(max(0, center - self.DEFAULT_CONTEXT_WINDOW), min(trace_length, center + self.DEFAULT_CONTEXT_WINDOW + 1)):
                neighbor_id = trace[index]
                if neighbor_id == anchor_id or neighbor_id not in entries:
                    continue
                distance = abs(index - center)
                self._add_signal(entries[neighbor_id], "evidence_anchor_neighbor", 13.0 - 2.0 * distance)

        fault_pc = _normalize_pc(summary.get("fault_pc"))
        fault_candidate_id = by_pc.get(fault_pc) if fault_pc else None
        fault_trace_index = (
            entries[fault_candidate_id]["last_trace_index"]
            if fault_candidate_id in entries
            else None
        )
        crash_icount = self._int(summary.get("icount"))
        for entry in entries.values():
            if (
                fault_trace_index is not None
                and entry["first_trace_index"] > fault_trace_index
            ):
                self._add_signal(entry, "post_fault_only_penalty", -120.0)
            if (
                "long_lived_nonstack_memory_use" in entry["signal_scores"]
                and "load" in entry["classes"]
                and entry["delta_to_trace_end"] <= 64
            ):
                self._add_signal(
                    entry,
                    "terminal_long_lived_memory_use",
                    84.0,
                )
            if entry["instruction"] == fault_pc:
                if entry["delta_to_trace_end"] <= 64:
                    entry["signal_scores"]["terminal_fault_instruction"] = 24.0
                else:
                    entry["signal_scores"]["observed_fault_pc_nonterminal"] = 0.0
            entry["first_delta_to_crash_icount"] = (
                max(0, crash_icount - entry["first_icount"])
                if crash_icount is not None and entry["first_icount"] is not None
                else None
            )
            entry["last_delta_to_crash_icount"] = (
                max(0, crash_icount - entry["last_icount"])
                if crash_icount is not None and entry["last_icount"] is not None
                else None
            )
            entry["execution_span_icount"] = (
                max(0, entry["last_icount"] - entry["first_icount"])
                if entry["first_icount"] is not None and entry["last_icount"] is not None
                else None
            )
            entry["delta_to_crash_icount"] = entry["last_delta_to_crash_icount"]
            if aggregate_score:
                entry["score"] = sum(entry["signal_scores"].values()) - entry["loop_penalty"]
        return entries, trace, by_pc

    @staticmethod
    def _sort_key(entry: dict) -> tuple:
        return (
            -entry["score"],
            entry["delta_to_trace_end"],
            entry["hit_count"],
            entry["candidate_id"],
        )

    def retrieve(self, summary: dict, limit: int | None = None) -> list[dict]:
        pool_limit = limit or LLMBasedDiagnoser._env_int(
            "STRUCTURAL_POOL_SIZE", self.DEFAULT_POOL_SIZE, 30
        )
        entries, _, _ = self._build_entries(summary)
        ranked_all = sorted(entries.values(), key=self._sort_key)
        selected: dict[int, dict] = {}

        def take(values: list[dict], quota: int) -> None:
            added = 0
            for entry in values:
                if len(selected) >= pool_limit or added >= quota:
                    break
                if entry["candidate_id"] in selected:
                    continue
                selected[entry["candidate_id"]] = entry
                added += 1

        take(ranked_all, min(100, max(30, pool_limit // 3)))
        anchors = [entry for entry in ranked_all if any(
            signal in entry["signal_scores"]
            for signal in ("exact_memory_write_pc", "stack_or_last_block_pc", "last_block_symbol_pc", "evidence_anchor_neighbor")
        )]
        take(anchors, min(50, max(16, pool_limit // 6)))
        class_quota = min(self.CLASS_QUOTA, max(8, pool_limit // 25))
        for instruction_class in ("store", "check", "call", "control", "load"):
            take([entry for entry in ranked_all if instruction_class in entry["classes"]], class_quota)
        band_names = [self._recency_band(upper) for upper in self.RECENCY_BANDS]
        band_names.append(f">{self.RECENCY_BANDS[-1]}")
        band_quota = min(self.BAND_QUOTA, max(6, pool_limit // 30))
        for band in band_names:
            take([entry for entry in ranked_all if entry["recency_band"] == band], band_quota)
        take(ranked_all, pool_limit)

        ranked = sorted(selected.values(), key=self._sort_key)[:pool_limit]
        output = []
        for rank, entry in enumerate(ranked, start=1):
            symbol = entry.get("symbol") or ""
            function = symbol.split(" at ", 1)[0].strip() or None
            signals = sorted(entry["signal_scores"], key=lambda name: -entry["signal_scores"][name])
            output.append(
                {
                    "rank": rank,
                    "candidate_id": entry["candidate_id"],
                    "instruction": entry["instruction"],
                    "disassembly": entry.get("disassembly") or "",
                    "function": function,
                    "frame": f"{entry['instruction']}: {symbol}".strip(),
                    "source": "structural",
                    "score": round(entry["score"], 4),
                    "matched_rules": [],
                    "matched_signals": signals,
                    "reason": "; ".join(signals[:5]),
                    "first_icount": entry["first_icount"],
                    "last_icount": entry["last_icount"],
                    "hit_count": entry["hit_count"],
                    "first_trace_index": entry["first_trace_index"],
                    "last_trace_index": entry["last_trace_index"],
                    "delta_to_trace_end": entry["delta_to_trace_end"],
                    "delta_to_crash_icount": entry["delta_to_crash_icount"],
                    "first_delta_to_crash_icount": entry["first_delta_to_crash_icount"],
                    "last_delta_to_crash_icount": entry["last_delta_to_crash_icount"],
                    "execution_span_icount": entry["execution_span_icount"],
                    "instruction_classes": sorted(entry["classes"]),
                    "memory_flow_edges": sorted(
                        entry.get("memory_flow_edges") or [],
                        key=lambda edge: -edge["distance"],
                    )[:8],
                }
            )
        return output

    def sample_unranked(
        self,
        summary: dict,
        limit: int,
        seed: str,
        crash_id: str,
    ) -> list[dict]:
        """Select executed instructions without using structural scores or quotas."""
        entries, _, _ = self._build_entries(summary, aggregate_score=False)
        selected = sorted(
            entries.values(),
            key=lambda entry: hashlib.sha256(
                f"{seed}:{crash_id}:{entry['candidate_id']}".encode("utf-8")
            ).digest(),
        )[:limit]
        output = []
        for position, entry in enumerate(selected, start=1):
            symbol = entry.get("symbol") or ""
            function = symbol.split(" at ", 1)[0].strip() or None
            signals = sorted(
                entry["signal_scores"],
                key=lambda name: -entry["signal_scores"][name],
            )
            output.append(
                {
                    "candidate_pool_position": position,
                    "candidate_id": entry["candidate_id"],
                    "instruction": entry["instruction"],
                    "disassembly": entry.get("disassembly") or "",
                    "function": function,
                    "frame": f"{entry['instruction']}: {symbol}".strip(),
                    "source": "non_structural",
                    "matched_rules": [],
                    "matched_signals": signals,
                    "reason": "; ".join(signals[:5]),
                    "first_icount": entry["first_icount"],
                    "last_icount": entry["last_icount"],
                    "hit_count": entry["hit_count"],
                    "first_trace_index": entry["first_trace_index"],
                    "last_trace_index": entry["last_trace_index"],
                    "delta_to_trace_end": entry["delta_to_trace_end"],
                    "delta_to_crash_icount": entry["delta_to_crash_icount"],
                    "first_delta_to_crash_icount": entry["first_delta_to_crash_icount"],
                    "last_delta_to_crash_icount": entry["last_delta_to_crash_icount"],
                    "execution_span_icount": entry["execution_span_icount"],
                    "instruction_classes": sorted(entry["classes"]),
                    "memory_flow_edges": sorted(
                        entry.get("memory_flow_edges") or [],
                        key=lambda edge: -edge["distance"],
                    )[:8],
                }
            )
        return output

    def local_contexts(self, summary: dict, candidates: list[dict], window: int | None = None) -> tuple[list[dict], list[dict]]:
        context_window = window if window is not None else LLMBasedDiagnoser._env_int(
            "HYBRID_CONTEXT_WINDOW", self.DEFAULT_CONTEXT_WINDOW, 1
        )
        catalog, _ = LLMBasedDiagnoser._catalog(summary)
        trace = [int(candidate_id) for candidate_id in (summary.get("instruction_trace") or [])]
        referenced_ids: set[int] = set()
        contexts = []
        for candidate in candidates:
            first = int(candidate["first_trace_index"])
            last = int(candidate["last_trace_index"])

            def around(center: int) -> list[int]:
                values = trace[max(0, center - context_window) : min(len(trace), center + context_window + 1)]
                referenced_ids.update(values)
                return values

            first_context = around(first)
            last_context = first_context if first == last else around(last)
            contexts.append(
                {
                    "candidate_id": candidate["candidate_id"],
                    "first_context_ids": first_context,
                    "last_context_ids": last_context,
                }
            )
        context_catalog = [catalog[candidate_id] for candidate_id in sorted(referenced_ids) if candidate_id in catalog]
        return contexts, context_catalog


class StructuralDiagnoser:
    def __init__(self, retriever: StructuralCandidateRetriever | None = None) -> None:
        self.retriever = retriever or StructuralCandidateRetriever()

    def diagnose(self, card: EvidenceCard) -> DiagnosisResult:
        pool = self.retriever.retrieve(card.summary)
        if not pool:
            raise RuntimeError("structural retrieval returned no candidates")
        final = pool[: LLMBasedDiagnoser.ROOT_CANDIDATE_LIMIT]
        top = final[0]
        return DiagnosisResult(
            crash_id=card.crash_id,
            backend="structural",
            predicted_real_bug=True,
            predicted_root_cause="structural dynamic candidate retrieval",
            confidence=None,
            location_candidates=[item["frame"] for item in final],
            root_instruction_candidates=final,
            likely_fault_instruction=top["instruction"],
            likely_fault_function=top["function"],
            rationale="Candidates are retrieved from dynamic recency, instruction semantics, replay anchors, and execution frequency.",
            metadata={
                "structural_candidate_pool": pool,
                "structural_candidate_pool_size": len(pool),
                "instruction_trace_length": len(card.summary.get("instruction_trace") or []),
                "complete_trace_coverage": True,
                "uses_function_name_keywords": False,
            },
        )


class HybridLLMDiagnoser(LLMBasedDiagnoser):
    """Rerank a compact structural pool using raw evidence and candidate-local trace contexts."""

    DEFAULT_HYBRID_POOL_SIZE = 100
    HYBRID_GUARDRAIL_SLOTS = 2
    HYBRID_GUARDRAIL_MAX_STRUCTURAL_RANK = 20
    HYBRID_GUARDRAIL_MIN_LLM_RANK = 10
    DEFAULT_FOCUSED_POOL_SIZE = 24
    FOCUSED_TOP_K = 5

    @staticmethod
    def _candidate_evidence_summary(candidate: dict) -> str:
        signals = set(candidate.get("matched_signals") or [])
        summaries: list[str] = []
        if "long_lived_nonstack_memory_definition" in signals:
            summaries.append("defines non-stack state later observed by another instruction")
        if "exact_memory_write_pc" in signals:
            summaries.append("runtime directly observed a memory write at this PC")
        if "evidence_anchor_neighbor" in signals:
            summaries.append("near an instruction directly anchored by memory evidence")
        if "cross_function_memory_definition" in signals:
            summaries.append("cross-function memory definition")
        if "long_lived_nonstack_memory_use" in signals:
            summaries.append("uses long-lived non-stack state defined by another instruction")
        if "cross_function_memory_use" in signals:
            summaries.append("cross-function memory use")
        if "terminal_long_lived_memory_use" in signals:
            summaries.append("direct load/use near the crash; potential violating root instruction")
        if signals & {"stack_or_last_block_pc", "last_block_symbol_pc"} and not (
            signals
            & {
                "long_lived_nonstack_memory_definition",
                "exact_memory_write_pc",
                "evidence_anchor_neighbor",
            }
        ):
            summaries.append("terminal/backtrace evidence only; may be a manifestation")
        return "; ".join(summaries) or "no direct causal anchor in runtime evidence"

    @staticmethod
    def _evidence_guardrail_score(candidate: dict) -> tuple[float, list[str]]:
        """Score only evidence that can distinguish a root from a terminal symptom."""
        signals = set(candidate.get("matched_signals") or [])
        classes = set(candidate.get("instruction_classes") or [])
        score = 0.0
        reasons: list[str] = []

        if "long_lived_nonstack_memory_definition" in signals:
            score += 100.0
            reasons.append("long_lived_memory_definition")
        if "cross_function_memory_definition" in signals:
            score += 24.0
            reasons.append("cross_function_definition")
        if "terminal_long_lived_memory_use" in signals:
            score += 84.0
            reasons.append("terminal_long_lived_memory_use")
        if "exact_memory_write_pc" in signals and "store" in classes:
            score += 64.0
            reasons.append("exact_store_evidence")
        elif "exact_memory_write_pc" in signals:
            score += 20.0
            reasons.append("exact_memory_evidence")
        if "evidence_anchor_neighbor" in signals and "store" in classes:
            # An adjacent store is useful when the instrumentation PC is at the
            # beginning of the instruction group rather than the actual store.
            score += 48.0
            reasons.append("store_anchor_neighbor")
        elif "evidence_anchor_neighbor" in signals:
            score += 12.0
            reasons.append("anchor_neighbor")

        terminal_only = bool(signals & {"stack_or_last_block_pc", "last_block_symbol_pc"}) and not bool(
            signals
            & {
                "long_lived_nonstack_memory_definition",
                "cross_function_memory_definition",
                "exact_memory_write_pc",
                "evidence_anchor_neighbor",
            }
        )
        if terminal_only and candidate.get("delta_to_trace_end", 0) <= 256:
            score -= 36.0
            reasons.append("terminal_symptom_penalty")
        return score, reasons

    @classmethod
    def _final_hybrid_order(
        cls, items: list[dict], structural_pool: list[dict], expected_count: int
    ) -> tuple[list[dict], int, bool]:
        """Blend LLM judgment with a small, auditable evidence guardrail."""
        by_id = {int(item["candidate_id"]): item for item in structural_pool}
        llm_rank = {int(item["candidate_id"]): rank for rank, item in enumerate(items, 1)}
        enriched: list[dict] = []
        for item in items:
            original = by_id[item["candidate_id"]]
            evidence_score, evidence_reasons = cls._evidence_guardrail_score(original)
            rank = llm_rank.get(item["candidate_id"], expected_count + original["rank"])
            # The LLM remains the main signal. Evidence is only allowed to
            # reserve a small number of positions for strong causal anchors.
            blended_score = (expected_count - rank + 1) + evidence_score * 0.18
            enriched.append(
                {
                    **original,
                    "llm_rank": rank,
                    "hybrid_evidence_score": round(evidence_score, 4),
                    "hybrid_evidence_reasons": evidence_reasons,
                    "hybrid_blended_score": round(blended_score, 4),
                    "_evidence_score": evidence_score,
                }
            )

        strong = sorted(
            [
                item
                for item in enriched
                if item["_evidence_score"] >= 40.0
                and item.get("rank", item.get("structural_rank", 10**9))
                <= cls.HYBRID_GUARDRAIL_MAX_STRUCTURAL_RANK
                and item["llm_rank"] > cls.HYBRID_GUARDRAIL_MIN_LLM_RANK
                and item["candidate_id"] in llm_rank
            ],
            key=lambda item: (
                -item["_evidence_score"],
                item["llm_rank"],
                item.get("structural_rank", item.get("rank", 0)),
            ),
        )[: cls.HYBRID_GUARDRAIL_SLOTS]
        strong_ids = {item["candidate_id"] for item in strong}
        remaining = [item for item in enriched if item["candidate_id"] not in strong_ids]
        ordered = strong + remaining
        ordered = ordered[:expected_count]
        changed = [item["candidate_id"] for item in ordered] != [item["candidate_id"] for item in items]
        return ordered, len(strong), changed

    @staticmethod
    def _protect_terminal_direct_use(
        items: list[dict], structural_pool: list[dict], expected_count: int
    ) -> tuple[list[dict], int, bool]:
        protected = next(
            (
                candidate
                for candidate in structural_pool
                if "terminal_long_lived_memory_use"
                in set(candidate.get("matched_signals") or [])
            ),
            None,
        )
        if protected is None:
            return items, 0, False
        candidate_id = int(protected["candidate_id"])
        current_ids = [item["candidate_id"] for item in items]
        if candidate_id in current_ids[:2]:
            return items, 1, False
        protected_item = {
            "candidate_id": candidate_id,
            "reason": "protected direct terminal use with long-lived memory-flow evidence",
        }
        remaining = [item for item in items if item["candidate_id"] != candidate_id]
        ordered = ([remaining[0], protected_item] + remaining[1:])[:expected_count]
        return ordered, 1, True

    @staticmethod
    def _memory_flow_distance_bonus(edges: list[dict], role: str, scale: float, cap: float) -> float:
        distances = [
            max(0, int(edge.get("distance") or 0))
            for edge in edges
            if edge.get("role") == role
        ]
        if not distances:
            return 0.0
        return min(cap, math.log2(max(distances) + 1) * scale)

    @classmethod
    def _max_memory_flow_distance(cls, edges: list[dict], role: str) -> int:
        distances = [
            max(0, int(edge.get("distance") or 0))
            for edge in edges
            if edge.get("role") == role
        ]
        return max(distances, default=0)

    @classmethod
    def _exact_top1_evidence_score(
        cls,
        candidate: dict,
        focused_role: str | None,
    ) -> tuple[float, list[str]]:
        """Choose the exact-PC winner using only auditable dynamic evidence."""
        signals = set(candidate.get("matched_signals") or [])
        classes = set(candidate.get("instruction_classes") or [])
        edges = candidate.get("memory_flow_edges") or []
        definition_edges = [edge for edge in edges if edge.get("role") == "definition"]
        use_edges = [edge for edge in edges if edge.get("role") == "use"]
        max_definition_distance = cls._max_memory_flow_distance(edges, "definition")
        supports_definition = bool(definition_edges) or (
            "long_lived_nonstack_memory_definition" in signals
        )
        supports_use = bool(use_edges) or bool(
            signals & {"long_lived_nonstack_memory_use", "terminal_long_lived_memory_use"}
        )
        terminal_direct_instruction = bool(
            "terminal_fault_instruction" in signals
            and classes & {"load", "store", "control", "check"}
        )

        score = 0.0
        reasons: list[str] = []

        if focused_role == "direct_violating_use":
            score += 100.0
            reasons.append("focused role marks a direct violating use")
        elif focused_role == "state_creator":
            score += 56.0
            reasons.append("focused role marks an earlier state creator")
        elif focused_role == "propagation":
            score += 12.0
            reasons.append("focused role marks a propagation step")
        elif focused_role == "terminal_symptom" and not terminal_direct_instruction:
            score -= 24.0
            reasons.append("focused role marks a likely terminal symptom")

        if "terminal_long_lived_memory_use" in signals:
            score += 128.0
            reasons.append("terminal long-lived memory use is directly observed")
        if terminal_direct_instruction:
            score += 152.0
            reasons.append("terminal fault instruction is a concrete load/store/control site")

        if supports_definition:
            definition_bonus = 92.0 + cls._memory_flow_distance_bonus(
                edges, "definition", scale=4.5, cap=56.0
            )
            score += definition_bonus
            reasons.append("verified long-lived state definition reaches the crash")
        if "cross_function_memory_definition" in signals and supports_definition:
            score += 20.0
            reasons.append("definition crosses function boundaries")

        if supports_use:
            use_bonus = 36.0 + cls._memory_flow_distance_bonus(
                edges, "use", scale=3.0, cap=30.0
            )
            score += use_bonus
            reasons.append("verified long-lived state use is executed near the crash")
        if "cross_function_memory_use" in signals and supports_use:
            score += 12.0
            reasons.append("use crosses function boundaries")

        if "exact_memory_write_pc" in signals:
            if supports_definition:
                score += 18.0
                reasons.append("the executed write PC matches the observed definition site")
            elif "store" in classes:
                score += 6.0
                reasons.append("the executed store PC matches runtime evidence")
            else:
                score += 2.0
                reasons.append("runtime evidence touched this PC")

        if "evidence_anchor_neighbor" in signals:
            if supports_definition or supports_use or terminal_direct_instruction:
                score += 10.0
                reasons.append("the PC is adjacent to a directly observed evidence anchor")
            else:
                score += 2.0
                reasons.append("the PC is near an evidence anchor")

        if focused_role == "state_creator" and not supports_definition:
            score -= 72.0
            reasons.append("state creator claim is unsupported by verified memory flow")
        if focused_role == "direct_violating_use" and not (
            supports_use or terminal_direct_instruction
        ):
            score -= 48.0
            reasons.append("direct use claim lacks a verified use-side anchor")
        if "exact_memory_write_pc" in signals and not supports_definition:
            score -= 14.0
            reasons.append("exact write evidence alone is too weak for exact root selection")
        if (
            supports_definition
            and not supports_use
            and max_definition_distance
            and max_definition_distance < 1024
        ):
            score -= 96.0
            reasons.append("short-lived local definition is weaker than a direct faulting terminal instruction")

        terminal_only = bool(signals & {"stack_or_last_block_pc", "last_block_symbol_pc"}) and not bool(
            signals
            & {
                "long_lived_nonstack_memory_definition",
                "cross_function_memory_definition",
                "long_lived_nonstack_memory_use",
                "cross_function_memory_use",
                "terminal_long_lived_memory_use",
                "terminal_fault_instruction",
                "exact_memory_write_pc",
                "evidence_anchor_neighbor",
            }
        )
        if terminal_only and candidate.get("delta_to_trace_end", 0) <= 256:
            score -= 36.0
            reasons.append("terminal-only backtrace evidence is penalized near the crash end")

        return score, reasons

    @classmethod
    def _adjudicate_exact_top1(
        cls,
        championship_items: list[dict],
        structural_pool: list[dict],
        first_pass_rank_by_id: dict[int, int],
        candidate_mode: str = "structural",
    ) -> dict:
        by_id = {int(item["candidate_id"]): item for item in structural_pool}
        scored: list[dict] = []
        for item in championship_items:
            candidate_id = int(item["candidate_id"])
            original = by_id[candidate_id]
            score, reasons = cls._exact_top1_evidence_score(
                original,
                item.get("causal_role"),
            )
            decisive_evidence = "; ".join(reasons[:3]) or cls._candidate_evidence_summary(original)
            scored.append(
                {
                    **item,
                    "candidate_id": candidate_id,
                    "decisive_evidence": decisive_evidence[:160],
                    "_top1_score": score,
                    "_top1_reasons": reasons,
                    "_structural_rank": int(original.get("rank") or 10**9),
                    "_first_pass_rank": int(first_pass_rank_by_id.get(candidate_id) or 10**9),
                }
            )

        if candidate_mode == "structural":
            tie_break = lambda item: (
                -item["_top1_score"],
                item["_structural_rank"],
                item["_first_pass_rank"],
                item["candidate_id"],
            )
        else:
            tie_break = lambda item: (
                -item["_top1_score"],
                item["_first_pass_rank"],
                item["candidate_id"],
            )
        winner = min(scored, key=tie_break)
        return {
            key: value
            for key, value in winner.items()
            if not key.startswith("_")
        }

    @classmethod
    def _focused_candidate_ids(
        cls,
        items: list[dict],
        structural_pool: list[dict],
        pool_size: int,
        candidate_mode: str = "structural",
    ) -> list[int]:
        """Build a compact finalist pool from independent ranking signals."""
        by_id = {int(item["candidate_id"]): item for item in structural_pool}
        selected: list[int] = []

        def take(candidate_ids: list[int], quota: int) -> None:
            added = 0
            for candidate_id in candidate_ids:
                if len(selected) >= pool_size or added >= quota:
                    break
                if candidate_id not in by_id or candidate_id in selected:
                    continue
                selected.append(candidate_id)
                added += 1

        # The semantic pass can recover deep structural candidates, while the
        # structural and evidence lists prevent plausible dynamic anchors from
        # being excluded by one noisy LLM ranking.
        take([int(item["candidate_id"]) for item in items], min(12, pool_size))
        if candidate_mode == "structural":
            take(
                [int(item["candidate_id"]) for item in structural_pool],
                min(8, max(0, pool_size - len(selected))),
            )
        flow_candidates = sorted(
            structural_pool,
            key=lambda candidate: (
                not bool(candidate.get("memory_flow_edges")),
                -cls._evidence_guardrail_score(candidate)[0],
                (
                    int(candidate.get("rank") or 10**9)
                    if candidate_mode == "structural"
                    else int(candidate["candidate_id"])
                ),
            ),
        )
        take(
            [int(item["candidate_id"]) for item in flow_candidates if item.get("memory_flow_edges")],
            min(4, max(0, pool_size - len(selected))),
        )
        evidence_candidates = sorted(
            structural_pool,
            key=lambda candidate: (
                -cls._evidence_guardrail_score(candidate)[0],
                (
                    int(candidate.get("rank") or 10**9)
                    if candidate_mode == "structural"
                    else int(candidate["candidate_id"])
                ),
            ),
        )
        if candidate_mode != "structural":
            evidence_candidates = [
                candidate
                for candidate in evidence_candidates
                if cls._evidence_guardrail_score(candidate)[0] > 0
            ]
        take(
            [int(item["candidate_id"]) for item in evidence_candidates],
            max(0, pool_size - len(selected)),
        )
        take(
            [int(item["candidate_id"]) for item in items]
            + [int(item["candidate_id"]) for item in structural_pool],
            max(0, pool_size - len(selected)),
        )
        return selected

    def __init__(
        self,
        retriever: StructuralCandidateRetriever | None = None,
        candidate_mode: str = "structural",
        backend_name: str = "hybrid",
    ) -> None:
        if candidate_mode not in {"structural", "non_structural"}:
            raise ValueError(f"unknown hybrid candidate mode: {candidate_mode}")
        self.retriever = retriever or StructuralCandidateRetriever()
        self.candidate_mode = candidate_mode
        self.backend_name = backend_name

    def diagnose(self, card: EvidenceCard) -> DiagnosisResult:
        api_key = os.environ.get("LLM_API_KEY") or os.environ.get("DEEPSEEK_API_KEY")
        if not api_key:
            raise RuntimeError("LLM_API_KEY or DEEPSEEK_API_KEY is not set; fallback is disabled")
        api = (
            api_key,
            os.environ.get("LLM_API_URL", self.DEFAULT_API_URL),
            os.environ.get("LLM_MODEL", self.DEFAULT_MODEL),
        )
        focused_model = os.environ.get("HYBRID_FOCUSED_MODEL", api[2])
        pool_size = self._env_int("HYBRID_POOL_SIZE", self.DEFAULT_HYBRID_POOL_SIZE, 30)
        structural_mode = self.candidate_mode == "structural"
        sampler_seed = os.environ.get("LLM_ONLY_POOL_SEED", "firmroot-llm-only-v1")
        if structural_mode:
            retrieval_pool_size = max(
                pool_size,
                self._env_int(
                    "STRUCTURAL_POOL_SIZE", self.retriever.DEFAULT_POOL_SIZE, 30
                ),
            )
            full_structural_pool = self.retriever.retrieve(
                card.summary, limit=retrieval_pool_size
            )
            structural_pool = full_structural_pool[:pool_size]
        else:
            full_structural_pool = []
            structural_pool = self.retriever.sample_unranked(
                card.summary,
                limit=pool_size,
                seed=sampler_seed,
                crash_id=card.crash_id,
            )
        if not structural_pool:
            raise RuntimeError("candidate pool construction returned no candidates")
        allowed_ids = {int(item["candidate_id"]) for item in structural_pool}
        _, by_pc = self._catalog(card.summary)
        evidence_context = self._compact_raw_evidence(card.summary, {
            pc: candidate_id for pc, candidate_id in by_pc.items() if candidate_id in allowed_ids
        })
        contexts, context_catalog = self.retriever.local_contexts(card.summary, structural_pool)
        compact_context_catalog = [
            {
                "candidate_id": item["candidate_id"],
                "pc": item["instruction"],
                "asm": item["disassembly"],
                "symbol": (item.get("symbol") or "").split(" at ", 1)[0],
            }
            for item in context_catalog
        ]
        candidate_payload_by_id = {
            int(item["candidate_id"]):
            {
                "candidate_id": item["candidate_id"],
                "pc": item["instruction"],
                "asm": item["disassembly"],
                "symbol": item["function"],
                "signals": item["matched_signals"],
                "instruction_classes": item["instruction_classes"],
                "causal_evidence_summary": self._candidate_evidence_summary(item),
                "memory_flow_edges": item.get("memory_flow_edges") or [],
                "first_icount": item["first_icount"],
                "last_icount": item["last_icount"],
                "hit_count": item["hit_count"],
                "first_delta_to_crash_icount": item["first_delta_to_crash_icount"],
                "last_delta_to_crash_icount": item["last_delta_to_crash_icount"],
                "execution_span_icount": item["execution_span_icount"],
                "delta_to_trace_end": item["delta_to_trace_end"],
            }
            for item in structural_pool
        }
        presented_ids = sorted(
            allowed_ids,
            key=lambda candidate_id: hashlib.sha256(
                f"{card.crash_id}:{candidate_id}".encode("utf-8")
            ).digest(),
        )
        candidate_payload = [candidate_payload_by_id[candidate_id] for candidate_id in presented_ids]
        contexts_by_id = {int(item["candidate_id"]): item for item in contexts}
        presented_contexts = [contexts_by_id[candidate_id] for candidate_id in presented_ids]
        payload = {
            "stage": (
                "structural_candidate_causal_reranking"
                if structural_mode
                else "unranked_runtime_candidate_causal_reranking"
            ),
            "candidate_order": "deterministically_shuffled_and_non_ranked",
            "crash_context": self._core_evidence(card.summary),
            "compact_raw_evidence": evidence_context,
            "candidate_pool": candidate_payload,
            "local_dynamic_contexts": presented_contexts,
            "context_instruction_catalog": compact_context_catalog,
        }
        expected_count = min(self.ROOT_CANDIDATE_LIMIT, len(structural_pool))
        candidate_origin = (
            "retrieved only from dynamic structure"
            if structural_mode
            else "deterministically sampled from executed instructions without structural ranking"
        )
        prompt = (
            "Rank the causal root instruction for this crash. The benchmark may annotate either the earlier "
            "instruction that created invalid state or the direct instruction that finally violated memory or "
            "control safety. Distinguish a mere terminal symptom from a direct violating use. In particular, a "
            "load/use within the terminal window that consumes long-lived cross-function state is a strong root "
            "candidate and must not be displaced by unrelated one-time initialization stores. Do not select the "
            f"fault PC or final instruction by position alone. The candidate pool was {candidate_origin}. "
            "Candidate order is deliberately shuffled and carries no ranking information. Do not copy "
            "or preserve input order. Independently compare every candidate using causal evidence. "
            "For repeated instructions, first_delta_to_crash_icount describes the earliest possible "
            "state-creation occurrence, while last_delta_to_crash_icount describes the latest occurrence; "
            "inspect both first and last local contexts instead of assuming the latest occurrence is causal. "
            "A fault PC is terminal evidence only when its delta_to_trace_end is near zero; a nonterminal "
            "fault observation followed by substantial replay activity must not dominate by address alone. "
            "Prefer an earlier creator when a flow links it to the crash, but preserve a directly violating "
            "terminal use when its memory-flow and local context support that role. "
            "An exact memory-write PC, a long-lived non-stack definition, or a nearby store anchor is stronger "
            "than a terminal handler/backtrace-only signal. Return the IDs in causal priority order. "
            "Use raw evidence, temporal fields, and each candidate's first/last local dynamic context. "
            "Context lists contain instruction candidate IDs resolved by context_instruction_catalog. "
            f"Return exactly {expected_count} distinct integer IDs in "
            "{\"root_instruction_candidates\":[integer,...],\"rationale\":string}. "
            "Use only candidate_pool IDs and keep rationale under 240 characters. Do not return "
            "per-candidate reasons or any other keys.\n"
            + json.dumps(payload, separators=(",", ":"))
        )
        usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "api_calls": 0}
        semantic_retries = self._env_int("HYBRID_SEMANTIC_RETRIES", 1, 0)
        parsed: dict = {}
        items: list[dict] = []
        positional_echo = False
        positional_echo_detected = False
        semantic_attempts_used = 0
        for attempt in range(semantic_retries + 1):
            semantic_attempts_used = attempt + 1
            retry_note = ""
            if attempt:
                retry_note = (
                    f"\nCorrection: the prior answer did not contain exactly {expected_count} distinct "
                    "valid candidate_pool IDs. Return the complete corrected JSON object."
                )
                if positional_echo:
                    retry_note += (
                        " The prior answer also copied the shuffled input order. Re-evaluate causal "
                        "support and return an independently ordered ranking."
                    )
            parsed, call_usage = self._request_json(
                prompt + retry_note,
                f"{self.backend_name} final ranking attempt {attempt + 1}",
                *api,
            )
            self._add_usage(usage, call_usage)
            items = self._parse_candidate_items(
                parsed.get("root_instruction_candidates"), allowed_ids
            )
            returned_ids = [item["candidate_id"] for item in items]
            positional_echo = returned_ids == presented_ids[:expected_count]
            positional_echo_detected = positional_echo_detected or positional_echo
            if len(items) == expected_count and not positional_echo:
                break
        if positional_echo:
            raise RuntimeError(
                f"LLM hybrid ranking copied the shuffled candidate order after "
                f"{semantic_retries + 1} attempts"
            )
        llm_returned_count = len(items)
        structural_fill_count = 0
        candidate_fill_count = 0
        output_completed_by_structural_fill = False
        output_completed_by_candidate_fill = False
        if len(items) < expected_count:
            returned_ids = {item["candidate_id"] for item in items}
            for original in structural_pool:
                candidate_id = int(original["candidate_id"])
                if candidate_id in returned_ids:
                    continue
                items.append(
                    {
                        "candidate_id": candidate_id,
                        "reason": (
                            "structural completion after incomplete LLM output"
                            if structural_mode
                            else "deterministic pool completion after incomplete LLM output"
                        ),
                        "rank": len(items) + 1,
                    }
                )
                returned_ids.add(candidate_id)
                candidate_fill_count += 1
                if structural_mode:
                    structural_fill_count += 1
                if len(items) == expected_count:
                    break
            output_completed_by_structural_fill = structural_fill_count > 0
            output_completed_by_candidate_fill = candidate_fill_count > 0
        if len(items) != expected_count:
            raise RuntimeError(
                f"{self.backend_name} ranking could not produce {expected_count} candidates from the "
                f"{len(structural_pool)}-candidate input pool"
            )
        focused_rerank_enabled = os.environ.get("HYBRID_FOCUSED_RERANK", "1").lower() not in {
            "0",
            "false",
            "no",
            "off",
        }
        focused_rerank_success = False
        focused_rerank_error = None
        focused_rerank_candidate_count = 0
        focused_rerank_usage = {
            "api_calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
        }
        top1_adjudication_enabled = os.environ.get("HYBRID_TOP1_ADJUDICATION", "1").lower() not in {
            "0",
            "false",
            "no",
            "off",
        }
        top1_model = os.environ.get("HYBRID_TOP1_MODEL", focused_model)
        top1_adjudication_success = False
        top1_adjudication_error = None
        top1_adjudication_candidate_count = 0
        top1_adjudication_winner_id = None
        top1_adjudication_usage = {
            "api_calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
        }
        first_pass_rank_by_id = {
            item["candidate_id"]: rank for rank, item in enumerate(items, start=1)
        }
        first_pass_usage = dict(usage)
        if focused_rerank_enabled:
            focus_pool_size = self._env_int(
                "HYBRID_FOCUSED_POOL_SIZE", self.DEFAULT_FOCUSED_POOL_SIZE, self.FOCUSED_TOP_K
            )
            focus_ids = self._focused_candidate_ids(
                items,
                structural_pool,
                min(focus_pool_size, len(structural_pool)),
                candidate_mode=self.candidate_mode,
            )
            focus_id_set = set(focus_ids)
            focus_presented_ids = sorted(
                focus_id_set,
                key=lambda candidate_id: hashlib.sha256(
                    f"{card.crash_id}:focused:{candidate_id}".encode("utf-8")
                ).digest(),
            )
            focus_contexts = [
                contexts_by_id[candidate_id]
                for candidate_id in focus_presented_ids
                if candidate_id in contexts_by_id
            ]
            focus_context_ids: set[int] = set()
            for context in focus_contexts:
                focus_context_ids.update(context.get("first_context_ids") or [])
                focus_context_ids.update(context.get("last_context_ids") or [])
            focus_catalog = [
                item
                for item in compact_context_catalog
                if int(item["candidate_id"]) in focus_context_ids
            ]
            focus_payload = {
                "stage": "focused_causal_adjudication",
                "candidate_order": "deterministically_shuffled_and_non_ranked",
                "crash_context": self._core_evidence(card.summary),
                "compact_raw_evidence": evidence_context,
                "candidate_pool": [
                    candidate_payload_by_id[candidate_id]
                    for candidate_id in focus_presented_ids
                ],
                "local_dynamic_contexts": focus_contexts,
                "context_instruction_catalog": focus_catalog,
            }
            focus_prompt = (
                "Perform a focused causal adjudication of these firmware crash root candidates. "
                "This is a second pass over a compact, multi-source finalist pool. Rank only the five "
                "strongest root candidates; "
                "do not preserve the input order and do not "
                "assume the first pass was correct. Compare two causal archetypes: an earlier instruction "
                "that created invalid state, and a direct terminal instruction that violated memory or control "
                "safety. A terminal long-lived cross-function load/use is not merely a backtrace symptom; rank "
                "it above unrelated initialization stores when its local context directly leads to the crash. "
                "Compare first and last local contexts, memory flows, "
                "and temporal distance to the crash. Runtime memory-write anchors and long-lived state "
                "definitions are stronger than terminal/backtrace-only evidence. For each finalist identify "
                "its causal_role as state_creator, direct_violating_use, propagation, or terminal_symptom. "
                f"Return exactly {self.FOCUSED_TOP_K} distinct candidates as "
                "{\"root_instruction_candidates\":[{\"candidate_id\":integer,"
                "\"causal_role\":string,\"reason\":string}],\"rationale\":string}. "
                "Use only candidate_pool IDs, keep each string under 160 characters, and return no other keys.\n"
                + json.dumps(focus_payload, separators=(",", ":"))
            )
            focused_rerank_candidate_count = len(focus_presented_ids)
            try:
                focus_parsed, focus_usage = self._request_json(
                    focus_prompt,
                    f"{self.backend_name} focused adjudication",
                    api[0],
                    api[1],
                    focused_model,
                )
                self._add_usage(usage, focus_usage)
                focused_rerank_usage = {
                    "api_calls": int(focus_usage.get("_api_calls") or 1),
                    "prompt_tokens": int(focus_usage.get("prompt_tokens") or 0),
                    "completion_tokens": int(focus_usage.get("completion_tokens") or 0),
                }
                focus_items = self._parse_candidate_items(
                    focus_parsed.get("root_instruction_candidates"), focus_id_set
                )
                focus_returned_ids = [item["candidate_id"] for item in focus_items]
                focus_positional_echo = focus_returned_ids == focus_presented_ids[: self.FOCUSED_TOP_K]
                if len(focus_items) == self.FOCUSED_TOP_K and not focus_positional_echo:
                    selected_ids = set(focus_returned_ids)
                    items = (
                        focus_items
                        + [
                            item
                            for item in items
                            if item["candidate_id"] not in selected_ids
                        ]
                    )[:expected_count]
                    focused_rerank_success = True
                    for key in ("predicted_root_cause", "predicted_manifestation", "confidence", "rationale"):
                        if key in focus_parsed:
                            parsed[key] = focus_parsed[key]
            except Exception as exc:
                focused_rerank_error = str(exc)

        if focused_rerank_success and top1_adjudication_enabled:
            championship_items = items[: self.FOCUSED_TOP_K]
            championship_ids = [int(item["candidate_id"]) for item in championship_items]
            championship_id_set = set(championship_ids)
            top1_adjudication_candidate_count = len(championship_id_set)
            try:
                winner = self._adjudicate_exact_top1(
                    championship_items,
                    structural_pool,
                    first_pass_rank_by_id,
                    candidate_mode=self.candidate_mode,
                )
                winner_id = int(winner["candidate_id"])
                previous = next(item for item in items if int(item["candidate_id"]) == winner_id)
                winner_item = {**previous, **winner}
                items = [winner_item] + [
                    item for item in items if int(item["candidate_id"]) != winner_id
                ]
                top1_adjudication_winner_id = winner_id
                top1_adjudication_success = True
            except Exception as exc:
                top1_adjudication_error = str(exc)

        if focused_rerank_success:
            items, guardrail_count, guardrail_changed = self._protect_terminal_direct_use(
                items, structural_pool, expected_count
            )
        elif structural_mode:
            items, guardrail_count, guardrail_changed = self._final_hybrid_order(
                items, structural_pool, expected_count
            )
        else:
            guardrail_count, guardrail_changed = 0, False
        by_id = {int(item["candidate_id"]): item for item in structural_pool}
        ranked = []
        for rank, item in enumerate(items, start=1):
            original = by_id[item["candidate_id"]]
            ranked.append(
                {
                    **original,
                    "rank": rank,
                    "structural_rank": original["rank"] if structural_mode else None,
                    "structural_score": original["score"] if structural_mode else None,
                    "source": self.backend_name,
                    "score": float(101 - rank),
                    "reason": item.get("reason"),
                    "first_pass_rank": first_pass_rank_by_id.get(item["candidate_id"]),
                    "focused_causal_role": item.get("causal_role"),
                    "top1_decisive_evidence": item.get("decisive_evidence"),
                    "causal_evidence_summary": self._candidate_evidence_summary(original),
                    "llm_rank": item.get("llm_rank"),
                    "hybrid_evidence_score": item.get("hybrid_evidence_score"),
                    "hybrid_evidence_reasons": item.get("hybrid_evidence_reasons") or [],
                    "hybrid_blended_score": item.get("hybrid_blended_score"),
                }
            )
        usage.update({
            "model": api[2],
            "rule_fallback_used": False,
            "structural_fallback_used": False,
            "structural_candidate_pool": full_structural_pool,
            "structural_candidate_pool_size": len(full_structural_pool),
            "candidate_pool_mode": self.candidate_mode,
            "llm_input_candidate_pool": structural_pool,
            "llm_input_candidate_pool_size": len(structural_pool),
            "llm_input_candidate_pool_total_eligible": len(
                set(int(candidate_id) for candidate_id in (card.summary.get("instruction_trace") or []))
            ),
            "llm_only_pool_seed": sampler_seed if not structural_mode else None,
            "llm_only_pool_sampler": "sha256-v1" if not structural_mode else None,
            "llm_candidate_pool_size": len(structural_pool),
            "hybrid_context_instruction_count": len(compact_context_catalog),
            "hybrid_context_window": self._env_int("HYBRID_CONTEXT_WINDOW", self.retriever.DEFAULT_CONTEXT_WINDOW, 1),
            "hybrid_semantic_attempts": semantic_attempts_used,
            "hybrid_output_format": "integer_candidate_ids_only",
            "candidate_presentation_order": "stable_sha256_shuffle",
            "candidate_rank_and_score_exposed_to_llm": False,
            "llm_returned_candidate_count": llm_returned_count,
            "hybrid_structural_fill_count": structural_fill_count,
            "hybrid_output_completed_by_structural_fill": output_completed_by_structural_fill,
            "hybrid_candidate_fill_count": candidate_fill_count,
            "hybrid_output_completed_by_candidate_fill": output_completed_by_candidate_fill,
            "hybrid_evidence_guardrail_enabled": structural_mode,
            "hybrid_evidence_guardrail_slots": self.HYBRID_GUARDRAIL_SLOTS,
            "hybrid_evidence_guardrail_max_structural_rank": self.HYBRID_GUARDRAIL_MAX_STRUCTURAL_RANK,
            "hybrid_evidence_guardrail_min_llm_rank": self.HYBRID_GUARDRAIL_MIN_LLM_RANK,
            "hybrid_evidence_guardrail_count": guardrail_count,
            "hybrid_evidence_guardrail_changed_order": guardrail_changed,
            "hybrid_focused_rerank_enabled": focused_rerank_enabled,
            "hybrid_focused_model": focused_model,
            "hybrid_focused_rerank_success": focused_rerank_success,
            "hybrid_focused_rerank_candidate_count": focused_rerank_candidate_count,
            "hybrid_focused_rerank_top_k": self.FOCUSED_TOP_K,
            "hybrid_focused_rerank_error": focused_rerank_error,
            "hybrid_focused_pool_strategy": (
                "union_first_pass_structural_memory_flow_evidence"
                if structural_mode
                else "union_first_pass_memory_flow_runtime_anchors"
            ),
            "hybrid_first_pass_api_calls": first_pass_usage.get("api_calls", 0),
            "hybrid_first_pass_prompt_tokens": first_pass_usage.get("prompt_tokens", 0),
            "hybrid_first_pass_completion_tokens": first_pass_usage.get("completion_tokens", 0),
            "hybrid_focused_api_calls": focused_rerank_usage["api_calls"],
            "hybrid_focused_prompt_tokens": focused_rerank_usage["prompt_tokens"],
            "hybrid_focused_completion_tokens": focused_rerank_usage["completion_tokens"],
            "hybrid_top1_adjudication_enabled": top1_adjudication_enabled,
            "hybrid_top1_model": top1_model,
            "hybrid_top1_adjudication_success": top1_adjudication_success,
            "hybrid_top1_adjudication_candidate_count": top1_adjudication_candidate_count,
            "hybrid_top1_adjudication_winner_id": top1_adjudication_winner_id,
            "hybrid_top1_adjudication_error": top1_adjudication_error,
            "hybrid_top1_api_calls": top1_adjudication_usage["api_calls"],
            "hybrid_top1_prompt_tokens": top1_adjudication_usage["prompt_tokens"],
            "hybrid_top1_completion_tokens": top1_adjudication_usage["completion_tokens"],
            "llm_positional_echo_detected": positional_echo_detected,
            "llm_rerank_changed_structural_top30": (
                [item["candidate_id"] for item in items]
                != [int(item["candidate_id"]) for item in structural_pool[:expected_count]]
            ) if structural_mode else None,
            "llm_top30_structural_top30_overlap": len(
                {item["candidate_id"] for item in items}.intersection(
                    int(item["candidate_id"]) for item in structural_pool[:expected_count]
                )
            ) if structural_mode else None,
            "instruction_trace_length": len(card.summary.get("instruction_trace") or []),
            "complete_trace_coverage": True,
        })
        estimated_cost = self._estimate_cost_usd(usage)
        if estimated_cost is not None:
            usage["estimated_cost_usd"] = estimated_cost
        top = ranked[0]
        return DiagnosisResult(
            crash_id=card.crash_id,
            backend=self.backend_name,
            predicted_real_bug=True,
            predicted_root_cause=parsed.get("predicted_root_cause"),
            predicted_manifestation=parsed.get("predicted_manifestation"),
            confidence=parsed.get("confidence"),
            location_candidates=[item["frame"] for item in ranked],
            root_instruction_candidates=ranked,
            likely_fault_instruction=top["instruction"],
            likely_fault_function=top["function"],
            rationale=parsed.get("rationale"),
            metadata=usage,
        )


def build_diagnoser(name: str):
    normalized = name.lower()
    ablations = {
        "rule_no_init": {"init_state"},
        "rule_no_memory": {"memory_corruption"},
        "rule_no_timer": {"timer_event"},
        "rule_no_driver": {"driver_api_misuse"},
        "rule_no_indirect": {"indirect_control"},
    }
    if normalized == "rule":
        return RuleBasedDiagnoser()
    if normalized in ablations:
        return RuleBasedDiagnoser(disabled_rule_groups=ablations[normalized], backend_name=normalized)
    if normalized == "taint":
        return TaintBasedDiagnoser()
    if normalized == "llm":
        return LLMBasedDiagnoser()
    if normalized == "structural":
        return StructuralDiagnoser()
    if normalized == "hybrid":
        return HybridLLMDiagnoser()
    if normalized == "llm_only":
        return HybridLLMDiagnoser(
            candidate_mode="non_structural",
            backend_name="llm_only",
        )
    raise ValueError(f"unknown diagnosis backend: {name}")
