from __future__ import annotations

from dataclasses import dataclass
from collections import defaultdict
import re

from models import CrashEvidence


@dataclass
class EvidenceCard:
    crash_id: str
    summary: dict


class EvidenceExtractor:
    FRAME_RE = re.compile(r"^(0x[0-9a-fA-F]+):\s*(.+)$")
    SYMBOL_LOOKBACK_BYTES = 0x80
    USE_KEYWORDS = (
        "dispatch",
        "handler",
        "callback",
        "endpoint",
        "extract",
        "send",
        "open",
        "display",
        "fill",
        "modify",
        "prefix",
        "pkt",
        "config",
        "attach",
        "control",
        "usb",
        "timer",
        "net",
    )
    CHECK_KEYWORDS = (
        "check",
        "valid",
        "verify",
        "assert",
        "bound",
        "limit",
        "len",
        "cmp",
        "compare",
        "guard",
        "test",
    )
    INIT_KEYWORDS = (
        "init",
        "setup",
        "attach",
        "register",
        "bind",
        "config",
        "open",
        "enable",
        "start",
    )
    UNCHECKED_RETURN_API_KEYWORDS = (
        "strtok",
        "strtol",
        "strstr",
        "strchr",
        "strrchr",
        "strsep",
        "atoi",
        "get",
        "parse",
        "find",
        "lookup",
    )
    UNCHECKED_RETURN_CONTEXT_KEYWORDS = (
        "arg",
        "cmd",
        "command",
        "field",
        "imei",
        "input",
        "line",
        "menu",
        "parse",
        "prefix",
        "shell",
        "token",
        "uri",
    )
    ARBITRARY_MEMORY_ACCESS_KEYWORDS = (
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
    )
    SHARED_STATE_LIFETIME_KEYWORDS = (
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
    )

    def _extract_frame_locations(self, frames: list[str]) -> list[dict]:
        out = []
        for frame in frames:
            match = self.FRAME_RE.match(frame.strip())
            if not match:
                continue
            pc = match.group(1)
            text = match.group(2)
            function = text.split(" at ", 1)[0].strip()
            out.append({"pc": pc, "function": function, "frame": frame})
        return out

    def _pc_key(self, value: object) -> str | None:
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

    def _pc_int(self, value: object) -> int | None:
        key = self._pc_key(value)
        if key is None:
            return None
        try:
            return int(key, 16)
        except ValueError:
            return None

    def _symbol_index(self, symbols: list[str]) -> dict[str, dict]:
        index = {}
        for item in self._extract_frame_locations(symbols):
            key = self._pc_key(item["pc"])
            if key:
                index[key] = item
        return index

    def _symbol_locations(self, symbols: list[str]) -> list[dict]:
        locations = []
        for item in self._extract_frame_locations(symbols):
            pc_int = self._pc_int(item["pc"])
            if pc_int is None:
                continue
            locations.append({**item, "pc_int": pc_int})
        return sorted(locations, key=lambda item: item["pc_int"])

    def _lookup_symbol(
        self,
        pc_key: str | None,
        exact_index: dict[str, dict],
        ordered_locations: list[dict],
    ) -> dict | None:
        if pc_key is None:
            return None
        exact = exact_index.get(pc_key)
        if exact:
            return exact
        pc_int = self._pc_int(pc_key)
        if pc_int is None:
            return None
        best = None
        for item in ordered_locations:
            if item["pc_int"] > pc_int:
                break
            best = item
        if best and 0 <= pc_int - best["pc_int"] <= self.SYMBOL_LOOKBACK_BYTES:
            return best
        return None

    def _classify_function(self, function: str | None) -> list[str]:
        keywords = (
            "memcpy",
            "copy",
            "fill",
            "extract",
            "callback",
            "attach",
            "config",
            "timer",
            "evtimer",
            "ztimer",
            "list",
            "write",
            "send",
            "open",
            "init",
            "handler",
            "dispatch",
            "endpoint",
            "uart",
            "usb",
            "strtok",
            "strtol",
            "strstr",
            "parse",
            "find",
            "lookup",
            "cmd",
            "command",
            "menu",
            "shell",
            "storage",
            "memory",
            "address",
            "length",
        )
        lowered = (function or "").lower()
        return [kw for kw in keywords if kw in lowered]

    def _function_tokens(self, function: str | None) -> set[str]:
        lowered = (function or "").lower()
        return {token for token in re.split(r"[^a-z0-9]+", lowered) if token}

    def _matches_any_keyword(self, function: str | None, keywords: tuple[str, ...]) -> bool:
        lowered = (function or "").lower()
        return any(keyword in lowered for keyword in keywords)

    def _matches_keyword_pair(
        self,
        function: str | None,
        left: tuple[str, ...],
        right: tuple[str, ...],
    ) -> bool:
        lowered = (function or "").lower()
        return any(keyword in lowered for keyword in left) and any(keyword in lowered for keyword in right)

    def _execution_point_entries(
        self,
        execution_points: list[dict],
        symbol_index: dict[str, dict],
        symbols: list[dict],
    ) -> list[dict]:
        entries = []
        for point in execution_points[:4096]:
            key = self._pc_key(point.get("pc"))
            symbol = self._lookup_symbol(key, symbol_index, symbols)
            function = symbol.get("function") if symbol else None
            if not function:
                continue
            entries.append(
                {
                    "instruction": key,
                    "function": function,
                    "frame": symbol.get("frame") if symbol else (f"{key}: <unknown>" if key else None),
                    "first_icount": point.get("first_icount"),
                    "last_icount": point.get("last_icount"),
                    "hit_count": point.get("hit_count"),
                    "function_family": self._function_family_key(function),
                }
            )
        entries.sort(key=lambda item: self._icount_sort_key(item.get("first_icount")))
        return entries

    def _function_family_key(self, function: str | None) -> str | None:
        if not function:
            return None
        tokens = [
            token
            for token in re.split(r"[^a-z0-9]+", function.lower())
            if token and token not in {"stm32", "irq", "isr", "usb", "net", "can", "pkt"}
        ]
        if not tokens:
            return function.lower()
        return "_".join(tokens[:2])

    def _relevant_functions(
        self,
        *,
        stack_frames: list[str],
        last_symbols: list[str],
        execution_symbols: list[str],
        object_histories: dict[str, dict],
        control_transfers: list[dict],
    ) -> set[str]:
        functions = set()
        for frame in stack_frames + last_symbols + execution_symbols[:64]:
            for item in self._extract_frame_locations([frame]):
                if item.get("function"):
                    functions.add(item["function"])
        for history in object_histories.values():
            for function in history.get("functions") or []:
                if function:
                    functions.add(function)
        for transfer in control_transfers[:64]:
            function = transfer.get("function")
            if function:
                functions.add(function)
        return functions

    def _object_roles(self, *, function: str | None, value: object, size: object) -> list[str]:
        lowered = (function or "").lower()
        roles = []
        if any(x in lowered for x in ("callback", "handler", "dispatch", "endpoint", "irq", "isr")):
            roles.append("control_state")
        if any(x in lowered for x in ("timer", "evtimer", "ztimer", "timeout", "list")):
            roles.append("event_state")
        if any(x in lowered for x in ("config", "attach", "device", "clock", "can", "pwm", "uart", "usb")):
            roles.append("driver_state")
        if any(x in lowered for x in ("memcpy", "copy", "fill", "extract", "write", "fifo", "buffer", "modbus")):
            roles.append("memory_state")
        if self._matches_any_keyword(function, self.UNCHECKED_RETURN_API_KEYWORDS):
            roles.append("api_return")
        if self._matches_keyword_pair(
            function,
            ("cmd", "command", "menu", "shell", "storage", "modbus"),
            ("addr", "address", "len", "length", "display", "fill", "modify", "memory", "write"),
        ):
            roles.append("command_memory_access")
        if self._matches_keyword_pair(
            function,
            ("timer", "evtimer", "ztimer", "list", "state", "global"),
            ("init", "setup", "open", "register", "start"),
        ):
            roles.append("shared_lifetime")
        value_int = self._pc_int(value)
        if value_int in (0, 0xFFFFFFFF) or (value_int is not None and value_int >= 0x80000000):
            roles.append("suspicious_value")
        try:
            if int(size or 0) >= 4:
                roles.append("word_write")
        except (TypeError, ValueError):
            pass
        if self._matches_any_keyword(function, self.CHECK_KEYWORDS):
            roles.append("guard_check")
        if self._matches_any_keyword(function, self.INIT_KEYWORDS):
            roles.append("init_like")
        if self._matches_any_keyword(function, self.USE_KEYWORDS):
            roles.append("use_like")
        return sorted(set(roles))

    def _write_object_id(self, addr: object) -> str | None:
        addr_int = self._pc_int(addr)
        if addr_int is None:
            return None
        return f"0x{addr_int & ~0x3:x}"

    def _build_object_histories(self, writes: list[dict], symbol_index: dict[str, dict], symbols: list[dict]) -> dict[str, dict]:
        histories: dict[str, dict] = {}
        grouped: dict[str, list[dict]] = defaultdict(list)
        for write in writes:
            object_id = self._write_object_id(write.get("addr"))
            if object_id:
                grouped[object_id].append(write)

        for object_id, object_writes in grouped.items():
            enriched = []
            roles = set()
            functions = []
            for write in object_writes:
                key = self._pc_key(write.get("pc"))
                symbol = self._lookup_symbol(key, symbol_index, symbols)
                function = symbol.get("function") if symbol else None
                write_roles = self._object_roles(function=function, value=write.get("value"), size=write.get("size"))
                roles.update(write_roles)
                if function and function not in functions:
                    functions.append(function)
                enriched.append(
                    {
                        "instruction": key,
                        "function": function,
                        "icount": write.get("icount"),
                        "sp": self._pc_key(write.get("sp")),
                        "stack_offset": write.get("stack_offset"),
                        "size": write.get("size"),
                        "value": self._pc_key(write.get("value")),
                        "roles": write_roles,
                    }
                )
            enriched.sort(key=lambda item: self._icount_sort_key(item.get("icount")))
            histories[object_id] = {
                "object_id": object_id,
                "write_count": len(enriched),
                "roles": sorted(roles),
                "functions": functions[:8],
                "first_write": enriched[0] if enriched else None,
                "last_write": enriched[-1] if enriched else None,
                "recent_writes": enriched[-6:],
            }
        return histories

    def _build_symbol_events(self, symbols: list[str], source: str, limit: int) -> list[dict]:
        events = []
        for item in self._extract_frame_locations(symbols):
            matched = self._classify_function(item["function"])
            if not matched:
                continue
            events.append(
                {
                    "type": "symbolic_execution_point",
                    "source": source,
                    "instruction": item["pc"],
                    "function": item["function"],
                    "frame": item["frame"],
                    "matched_keywords": matched,
                }
            )
            if len(events) >= limit:
                break
        return events

    def _build_memory_write_events(
        self,
        writes: list[dict],
        symbol_index: dict[str, dict],
        symbols: list[dict],
        object_histories: dict[str, dict],
        crash_icount: int | None,
    ) -> list[dict]:
        events = []
        for index, write in enumerate(writes[:1024]):
            key = self._pc_key(write.get("pc"))
            symbol = self._lookup_symbol(key, symbol_index, symbols)
            function = symbol.get("function") if symbol else None
            frame = symbol.get("frame") if symbol else (f"{key}: <unknown>" if key else None)
            object_id = self._write_object_id(write.get("addr"))
            history = object_histories.get(object_id or "")
            roles = self._object_roles(function=function, value=write.get("value"), size=write.get("size"))
            if history:
                roles = sorted(set(roles) | set(history.get("roles") or []))
            icount = write.get("icount")
            delta_to_crash = None
            try:
                if crash_icount is not None and icount is not None:
                    delta_to_crash = max(0, int(crash_icount) - int(icount))
            except (TypeError, ValueError):
                delta_to_crash = None
            first_instruction = (history.get("first_write") or {}).get("instruction") if history else None
            last_instruction = (history.get("last_write") or {}).get("instruction") if history else None
            events.append(
                {
                    "type": "memory_write",
                    "source": "memory_write",
                    "instruction": key,
                    "function": function,
                    "frame": frame,
                    "icount": icount,
                    "delta_to_crash_icount": delta_to_crash,
                    "addr": self._pc_key(write.get("addr")),
                    "sp": self._pc_key(write.get("sp")),
                    "stack_offset": write.get("stack_offset"),
                    "object_id": object_id,
                    "size": write.get("size"),
                    "value": self._pc_key(write.get("value")),
                    "matched_keywords": self._classify_function(function),
                    "object_roles": roles,
                    "object_write_count": history.get("write_count") if history else 1,
                    "is_first_write_to_object": key == first_instruction if key else False,
                    "is_last_write_to_object": key == last_instruction if key else False,
                    "write_recency_rank": index + 1,
                }
            )
        return events

    def _build_control_transfer_events(
        self,
        transfers: list[dict],
        symbol_index: dict[str, dict],
        symbols: list[dict],
        crash_icount: int | None,
    ) -> list[dict]:
        events = []
        for index, transfer in enumerate(transfers[:1024]):
            key = self._pc_key(transfer.get("pc"))
            symbol = self._lookup_symbol(key, symbol_index, symbols)
            function = symbol.get("function") if symbol else None
            frame = symbol.get("frame") if symbol else (f"{key}: <unknown>" if key else None)
            icount = transfer.get("icount")
            delta_to_crash = None
            try:
                if crash_icount is not None and icount is not None:
                    delta_to_crash = max(0, int(crash_icount) - int(icount))
            except (TypeError, ValueError):
                delta_to_crash = None
            kind = transfer.get("kind") or "transfer"
            roles = ["control_state"]
            if kind == "call":
                roles.append("call_site")
            events.append(
                {
                    "type": "control_transfer",
                    "source": "control_transfer",
                    "instruction": key,
                    "function": function,
                    "frame": frame,
                    "icount": icount,
                    "delta_to_crash_icount": delta_to_crash,
                    "transfer_kind": kind,
                    "matched_keywords": self._classify_function(function),
                    "object_roles": roles,
                    "transfer_recency_rank": index + 1,
                }
            )
        return events

    def _build_use_events(
        self,
        *,
        execution_points: list[dict],
        symbol_index: dict[str, dict],
        symbols: list[dict],
        crash_icount: int | None,
    ) -> list[dict]:
        events = []
        for point in execution_points[:4096]:
            key = self._pc_key(point.get("pc"))
            symbol = self._lookup_symbol(key, symbol_index, symbols)
            function = symbol.get("function") if symbol else None
            if not function or not self._matches_any_keyword(function, self.USE_KEYWORDS):
                continue
            first_icount = point.get("first_icount")
            delta_to_crash = None
            try:
                if crash_icount is not None and first_icount is not None:
                    delta_to_crash = max(0, int(crash_icount) - int(first_icount))
            except (TypeError, ValueError):
                delta_to_crash = None
            events.append(
                {
                    "type": "use_event",
                    "source": "use_event",
                    "instruction": key,
                    "function": function,
                    "frame": symbol.get("frame") if symbol else (f"{key}: <unknown>" if key else None),
                    "icount": first_icount,
                    "delta_to_crash_icount": delta_to_crash,
                    "matched_keywords": self._classify_function(function),
                    "object_roles": ["use_like"],
                    "function_family": self._function_family_key(function),
                    "hit_count": point.get("hit_count"),
                }
            )
        return events

    def _build_check_events(
        self,
        *,
        execution_points: list[dict],
        symbol_index: dict[str, dict],
        symbols: list[dict],
        crash_icount: int | None,
    ) -> list[dict]:
        events = []
        for point in execution_points[:4096]:
            key = self._pc_key(point.get("pc"))
            symbol = self._lookup_symbol(key, symbol_index, symbols)
            function = symbol.get("function") if symbol else None
            if not function or not self._matches_any_keyword(function, self.CHECK_KEYWORDS):
                continue
            first_icount = point.get("first_icount")
            delta_to_crash = None
            try:
                if crash_icount is not None and first_icount is not None:
                    delta_to_crash = max(0, int(crash_icount) - int(first_icount))
            except (TypeError, ValueError):
                delta_to_crash = None
            events.append(
                {
                    "type": "check_event",
                    "source": "check_event",
                    "instruction": key,
                    "function": function,
                    "frame": symbol.get("frame") if symbol else (f"{key}: <unknown>" if key else None),
                    "icount": first_icount,
                    "delta_to_crash_icount": delta_to_crash,
                    "matched_keywords": self._classify_function(function),
                    "object_roles": ["guard_check"],
                    "function_family": self._function_family_key(function),
                    "hit_count": point.get("hit_count"),
                }
            )
        return events

    def _build_init_events(
        self,
        *,
        execution_points: list[dict],
        symbol_index: dict[str, dict],
        symbols: list[dict],
        crash_icount: int | None,
    ) -> list[dict]:
        events = []
        for point in execution_points[:4096]:
            key = self._pc_key(point.get("pc"))
            symbol = self._lookup_symbol(key, symbol_index, symbols)
            function = symbol.get("function") if symbol else None
            if not function or not self._matches_any_keyword(function, self.INIT_KEYWORDS):
                continue
            first_icount = point.get("first_icount")
            delta_to_crash = None
            try:
                if crash_icount is not None and first_icount is not None:
                    delta_to_crash = max(0, int(crash_icount) - int(first_icount))
            except (TypeError, ValueError):
                delta_to_crash = None
            events.append(
                {
                    "type": "init_event",
                    "source": "init_event",
                    "instruction": key,
                    "function": function,
                    "frame": symbol.get("frame") if symbol else (f"{key}: <unknown>" if key else None),
                    "icount": first_icount,
                    "delta_to_crash_icount": delta_to_crash,
                    "matched_keywords": self._classify_function(function),
                    "object_roles": ["init_like"],
                    "function_family": self._function_family_key(function),
                    "hit_count": point.get("hit_count"),
                }
            )
        return events

    def _build_missing_obligation_events(
        self,
        *,
        use_events: list[dict],
        check_events: list[dict],
        init_events: list[dict],
        execution_points: list[dict],
        symbol_index: dict[str, dict],
        symbols: list[dict],
    ) -> list[dict]:
        events = []
        checks_by_family: dict[str, list[dict]] = defaultdict(list)
        inits_by_family: dict[str, list[dict]] = defaultdict(list)
        points_by_family: dict[str, list[dict]] = defaultdict(list)

        for event in check_events:
            family = event.get("function_family")
            if family:
                checks_by_family[family].append(event)
        for event in init_events:
            family = event.get("function_family")
            if family:
                inits_by_family[family].append(event)

        for point in execution_points[:4096]:
            key = self._pc_key(point.get("pc"))
            symbol = self._lookup_symbol(key, symbol_index, symbols)
            function = symbol.get("function") if symbol else None
            family = self._function_family_key(function)
            if family:
                points_by_family[family].append(
                    {
                        "instruction": key,
                        "function": function,
                        "frame": symbol.get("frame") if symbol else (f"{key}: <unknown>" if key else None),
                        "first_icount": point.get("first_icount"),
                        "last_icount": point.get("last_icount"),
                        "hit_count": point.get("hit_count"),
                    }
                )

        for entries in points_by_family.values():
            entries.sort(key=lambda item: self._icount_sort_key(item.get("first_icount")))

        for use_event in use_events:
            family = use_event.get("function_family")
            if not family:
                continue
            use_icount = use_event.get("icount")
            preceding_checks = [
                event for event in checks_by_family.get(family, [])
                if self._icount_at_or_before(event.get("icount"), use_icount)
            ]
            preceding_inits = [
                event for event in init_events if self._icount_at_or_before(event.get("icount"), use_icount)
            ]
            if preceding_checks and preceding_inits:
                continue

            responsibility_point = None
            family_points = points_by_family.get(family, [])
            for point in family_points:
                if self._icount_at_or_before(point.get("first_icount"), use_icount):
                    responsibility_point = point
                else:
                    break
            if responsibility_point is None:
                responsibility_point = {
                    "instruction": use_event.get("instruction"),
                    "function": use_event.get("function"),
                    "frame": use_event.get("frame"),
                    "first_icount": use_icount,
                }

            missing_roles = ["missing_obligation", "unchecked_use"]
            if not preceding_checks:
                missing_roles.append("missing_check")
            if not preceding_inits:
                missing_roles.append("missing_init")
            events.append(
                {
                    "type": "missing_obligation",
                    "source": "missing_obligation",
                    "instruction": responsibility_point.get("instruction"),
                    "function": responsibility_point.get("function"),
                    "frame": responsibility_point.get("frame"),
                    "icount": responsibility_point.get("first_icount"),
                    "delta_to_crash_icount": use_event.get("delta_to_crash_icount"),
                    "matched_keywords": self._classify_function(responsibility_point.get("function")),
                    "object_roles": missing_roles,
                    "function_family": family,
                    "use_instruction": use_event.get("instruction"),
                    "use_function": use_event.get("function"),
                    "has_prior_check": bool(preceding_checks),
                    "has_prior_init": bool(preceding_inits),
                }
            )
        return events

    def _delta_to_crash(self, crash_icount: int | None, icount: object) -> int | None:
        try:
            if crash_icount is None or icount is None:
                return None
            return max(0, int(crash_icount) - int(icount))
        except (TypeError, ValueError):
            return None

    def _icount_sort_key(self, value: object) -> int:
        try:
            return int(value) if value is not None else -1
        except (TypeError, ValueError):
            return -1

    def _icount_at_or_before(self, candidate: object, reference: object) -> bool:
        try:
            return candidate is not None and reference is not None and int(candidate) <= int(reference)
        except (TypeError, ValueError):
            return False

    def _earliest_family_entry_before(
        self,
        entries: list[dict],
        family: str | None,
        icount: object,
    ) -> dict | None:
        if not family:
            return None
        best = None
        for entry in entries:
            if entry.get("function_family") != family:
                continue
            if icount is not None and entry.get("first_icount") is not None:
                try:
                    if int(entry["first_icount"]) > int(icount):
                        continue
                except (TypeError, ValueError):
                    pass
            best = entry
            break
        return best

    def _build_unchecked_return_events(
        self,
        *,
        execution_points: list[dict],
        check_events: list[dict],
        symbol_index: dict[str, dict],
        symbols: list[dict],
        crash_icount: int | None,
    ) -> list[dict]:
        events = []
        entries = self._execution_point_entries(execution_points, symbol_index, symbols)
        checks_by_family: dict[str, list[dict]] = defaultdict(list)
        for event in check_events:
            family = event.get("function_family")
            if family:
                checks_by_family[family].append(event)

        strong_api_keywords = {"strtok", "strtol", "strstr", "strchr", "strrchr", "strsep", "atoi"}
        for entry in entries:
            function = entry.get("function")
            lowered = (function or "").lower()
            api_hits = [kw for kw in self.UNCHECKED_RETURN_API_KEYWORDS if kw in lowered]
            if not api_hits:
                continue
            has_strong_api = any(kw in strong_api_keywords for kw in api_hits)
            has_input_context = self._matches_any_keyword(function, self.UNCHECKED_RETURN_CONTEXT_KEYWORDS)
            if not has_strong_api and not has_input_context:
                continue

            family = entry.get("function_family")
            icount = entry.get("first_icount")
            prior_checks = [
                event for event in checks_by_family.get(family or "", [])
                if self._icount_at_or_before(event.get("icount"), icount)
            ]
            if prior_checks:
                continue

            roles = ["unchecked_return", "api_return", "missing_check"]
            if has_strong_api:
                roles.append("string_api_return")
            if has_input_context:
                roles.append("input_parser_return")
            events.append(
                {
                    "type": "unchecked_return_event",
                    "source": "unchecked_return",
                    "instruction": entry.get("instruction"),
                    "function": function,
                    "frame": entry.get("frame"),
                    "icount": icount,
                    "delta_to_crash_icount": self._delta_to_crash(crash_icount, icount),
                    "matched_keywords": sorted(set(self._classify_function(function) + api_hits)),
                    "object_roles": sorted(set(roles)),
                    "function_family": family,
                    "has_prior_check": False,
                    "return_api_keywords": api_hits,
                }
            )
            if len(events) >= 96:
                break
        return events

    def _build_arbitrary_memory_access_events(
        self,
        *,
        execution_points: list[dict],
        symbol_index: dict[str, dict],
        symbols: list[dict],
        crash_icount: int | None,
    ) -> list[dict]:
        events = []
        entries = self._execution_point_entries(execution_points, symbol_index, symbols)
        input_keywords = ("cmd", "command", "menu", "shell", "input", "modbus", "storage")
        memory_keywords = ("addr", "address", "display", "fill", "length", "len", "memory", "modify", "write")
        for entry in entries:
            function = entry.get("function")
            lowered = (function or "").lower()
            if not any(keyword in lowered for keyword in input_keywords):
                continue
            if not any(keyword in lowered for keyword in memory_keywords):
                continue

            family = entry.get("function_family")
            responsibility = self._earliest_family_entry_before(entries, family, entry.get("first_icount")) or entry
            icount = responsibility.get("first_icount")
            matched_keywords = [
                keyword for keyword in self.ARBITRARY_MEMORY_ACCESS_KEYWORDS
                if keyword in (responsibility.get("function") or "").lower() or keyword in lowered
            ]
            events.append(
                {
                    "type": "arbitrary_memory_access_event",
                    "source": "arbitrary_memory_access",
                    "instruction": responsibility.get("instruction"),
                    "function": responsibility.get("function"),
                    "frame": responsibility.get("frame"),
                    "icount": icount,
                    "delta_to_crash_icount": self._delta_to_crash(crash_icount, icount),
                    "matched_keywords": sorted(set(self._classify_function(responsibility.get("function")) + matched_keywords)),
                    "object_roles": ["arbitrary_memory_access", "command_memory_access", "memory_state", "missing_check"],
                    "function_family": family,
                    "use_instruction": entry.get("instruction"),
                    "use_function": function,
                }
            )
            if len(events) >= 96:
                break
        return events

    def _build_shared_state_lifetime_events(
        self,
        *,
        execution_points: list[dict],
        init_events: list[dict],
        symbol_index: dict[str, dict],
        symbols: list[dict],
        crash_icount: int | None,
    ) -> list[dict]:
        events = []
        entries = self._execution_point_entries(execution_points, symbol_index, symbols)
        action_keywords = ("init", "setup", "open", "register", "start", "enable", "attach")
        state_keywords = ("timer", "evtimer", "ztimer", "list", "state", "global", "event", "ccnl")
        init_counts: dict[str, int] = defaultdict(int)
        for event in init_events:
            family = event.get("function_family")
            if family:
                init_counts[family] += 1

        for entry in entries:
            function = entry.get("function")
            lowered = (function or "").lower()
            has_lifetime_action = any(keyword in lowered for keyword in action_keywords)
            has_shared_state = any(keyword in lowered for keyword in state_keywords)
            if not (has_lifetime_action and has_shared_state):
                continue

            family = entry.get("function_family")
            icount = entry.get("first_icount")
            roles = ["shared_state_lifetime", "init_like", "event_state"]
            try:
                hit_count = int(entry.get("hit_count") or 0)
            except (TypeError, ValueError):
                hit_count = 0
            if hit_count > 1 or init_counts.get(family or "", 0) > 1:
                roles.append("repeated_setup")
            matched_keywords = [
                keyword for keyword in self.SHARED_STATE_LIFETIME_KEYWORDS
                if keyword in lowered
            ]
            events.append(
                {
                    "type": "shared_state_lifetime_event",
                    "source": "shared_state_lifetime",
                    "instruction": entry.get("instruction"),
                    "function": function,
                    "frame": entry.get("frame"),
                    "icount": icount,
                    "delta_to_crash_icount": self._delta_to_crash(crash_icount, icount),
                    "matched_keywords": sorted(set(self._classify_function(function) + matched_keywords)),
                    "object_roles": sorted(set(roles)),
                    "function_family": family,
                    "hit_count": hit_count,
                    "init_family_observations": init_counts.get(family or "", 0),
                }
            )
            if len(events) >= 96:
                break
        return events

    def _build_execution_point_events(
        self,
        execution_points: list[dict],
        symbol_index: dict[str, dict],
        symbols: list[dict],
        relevant_functions: set[str],
        crash_icount: int | None,
    ) -> list[dict]:
        events = []
        for point in execution_points[:4096]:
            key = self._pc_key(point.get("pc"))
            symbol = self._lookup_symbol(key, symbol_index, symbols)
            function = symbol.get("function") if symbol else None
            if not function:
                continue
            matched_keywords = self._classify_function(function)
            if function not in relevant_functions and not matched_keywords:
                continue
            first_icount = point.get("first_icount")
            last_icount = point.get("last_icount")
            delta_to_crash = None
            try:
                if crash_icount is not None and first_icount is not None:
                    delta_to_crash = max(0, int(crash_icount) - int(first_icount))
            except (TypeError, ValueError):
                delta_to_crash = None
            try:
                hit_count = int(point.get("hit_count") or 0)
            except (TypeError, ValueError):
                hit_count = 0
            roles = []
            lowered = function.lower()
            if any(x in lowered for x in ("check", "valid", "verify", "assert", "bound", "limit", "len", "cmp", "compare")):
                roles.append("guard_check")
            if hit_count <= 2:
                roles.append("rare_path")
            events.append(
                {
                    "type": "execution_point",
                    "source": "execution_point",
                    "instruction": key,
                    "function": function,
                    "frame": symbol.get("frame") if symbol else (f"{key}: <unknown>" if key else None),
                    "first_icount": first_icount,
                    "last_icount": last_icount,
                    "hit_count": hit_count,
                    "delta_to_crash_icount": delta_to_crash,
                    "matched_keywords": matched_keywords,
                    "object_roles": roles,
                }
            )
        return events

    def _dedup_events(self, events: list[dict], limit: int) -> list[dict]:
        dedup = []
        seen = set()
        for event in events:
            key = (event.get("type"), event.get("instruction"), event.get("function"), event.get("addr"))
            if key in seen:
                continue
            seen.add(key)
            dedup.append(event)
            if len(dedup) >= limit:
                break
        return dedup

    def _build_root_cause_events(
        self,
        *,
        stack_frames: list[str],
        memory_writes: list[dict],
        control_transfers: list[dict],
        execution_points: list[dict],
        execution_symbols: list[str],
        last_symbols: list[str],
        crash_icount: int | None,
    ) -> list[dict]:
        all_symbols = execution_symbols + last_symbols
        symbol_index = self._symbol_index(all_symbols)
        symbol_locations = self._symbol_locations(all_symbols)
        object_histories = self._build_object_histories(memory_writes, symbol_index, symbol_locations)
        control_transfer_events = self._build_control_transfer_events(
            control_transfers,
            symbol_index,
            symbol_locations,
            crash_icount,
        )
        relevant_functions = self._relevant_functions(
            stack_frames=stack_frames,
            last_symbols=last_symbols,
            execution_symbols=execution_symbols,
            object_histories=object_histories,
            control_transfers=control_transfer_events,
        )
        use_events = self._build_use_events(
            execution_points=execution_points,
            symbol_index=symbol_index,
            symbols=symbol_locations,
            crash_icount=crash_icount,
        )
        check_events = self._build_check_events(
            execution_points=execution_points,
            symbol_index=symbol_index,
            symbols=symbol_locations,
            crash_icount=crash_icount,
        )
        init_events = self._build_init_events(
            execution_points=execution_points,
            symbol_index=symbol_index,
            symbols=symbol_locations,
            crash_icount=crash_icount,
        )
        missing_obligation_events = self._build_missing_obligation_events(
            use_events=use_events,
            check_events=check_events,
            init_events=init_events,
            execution_points=execution_points,
            symbol_index=symbol_index,
            symbols=symbol_locations,
        )
        unchecked_return_events = self._build_unchecked_return_events(
            execution_points=execution_points,
            check_events=check_events,
            symbol_index=symbol_index,
            symbols=symbol_locations,
            crash_icount=crash_icount,
        )
        arbitrary_memory_access_events = self._build_arbitrary_memory_access_events(
            execution_points=execution_points,
            symbol_index=symbol_index,
            symbols=symbol_locations,
            crash_icount=crash_icount,
        )
        shared_state_lifetime_events = self._build_shared_state_lifetime_events(
            execution_points=execution_points,
            init_events=init_events,
            symbol_index=symbol_index,
            symbols=symbol_locations,
            crash_icount=crash_icount,
        )
        events = []
        events.extend(unchecked_return_events)
        events.extend(arbitrary_memory_access_events)
        events.extend(shared_state_lifetime_events)
        events.extend(
            self._build_memory_write_events(
                memory_writes,
                symbol_index,
                symbol_locations,
                object_histories,
                crash_icount,
            )
        )
        events.extend(control_transfer_events)
        events.extend(
            self._build_execution_point_events(
                execution_points,
                symbol_index,
                symbol_locations,
                relevant_functions,
                crash_icount,
            )
        )
        events.extend(use_events)
        events.extend(check_events)
        events.extend(init_events)
        events.extend(missing_obligation_events)
        events.extend(self._build_symbol_events(execution_symbols, "execution_block_symbol", 128))
        events.extend(self._build_symbol_events(last_symbols, "last_block_symbol", 32))
        return self._dedup_events(events, 768)

    def build_card(self, evidence: CrashEvidence) -> EvidenceCard:
        top_frame = evidence.backtrace[0] if evidence.backtrace else None
        stack_frames = evidence.backtrace[:20]
        last_block_frames = evidence.last_blocks[:10]
        last_block_symbols = evidence.last_block_symbols[:32]
        execution_block_symbols = evidence.execution_block_symbols[:4096]
        symbol_index = self._symbol_index(execution_block_symbols + evidence.last_block_symbols[:32])
        symbol_locations = self._symbol_locations(execution_block_symbols + evidence.last_block_symbols[:32])
        object_histories = self._build_object_histories(evidence.memory_writes, symbol_index, symbol_locations)
        suspicious_mmio = evidence.mmio_reads[:16]
        stack_locations = self._extract_frame_locations(stack_frames)
        top_location = stack_locations[0] if stack_locations else None

        contains_irq = any(
            any(token in frame.lower() for token in ("irq", "isr", "interrupt", "handler"))
            for frame in evidence.backtrace
        )
        contains_shell = any("shell" in frame.lower() or "handle_input_line" in frame for frame in evidence.backtrace)
        contains_memcpy = any(
            needle in frame.lower()
            for frame in evidence.backtrace
            for needle in ("memcpy", "_fill_payload", "copy", "pktbuf")
        )

        return EvidenceCard(
            crash_id=evidence.crash_id,
            summary={
                "backend_schema_version": evidence.backend_schema_version,
                "backend_version": evidence.backend_version,
                "exception_type": evidence.exception_type,
                "exception_value": evidence.exception_value,
                "fault_pc": evidence.fault_pc,
                "fault_address": evidence.fault_address,
                "icount": evidence.icount,
                "active_irq": evidence.active_irq,
                "top_frame": top_frame,
                "top_location": top_location,
                "stack_frames": stack_frames,
                "stack_locations": stack_locations,
                "last_block_frames": last_block_frames,
                "last_block_symbols": last_block_symbols,
                "execution_block_symbols": execution_block_symbols,
                "execution_points": evidence.execution_points,
                "instruction_catalog": evidence.instruction_catalog,
                "instruction_trace": evidence.instruction_trace,
                "instruction_trace_block_boundaries": evidence.instruction_trace_block_boundaries,
                "instruction_trace_length": len(evidence.instruction_trace),
                "memory_writes": evidence.memory_writes[:4096],
                "memory_flows": evidence.memory_flows[:8192],
                "control_transfers": evidence.control_transfers,
                "object_histories": object_histories,
                "root_cause_events": self._build_root_cause_events(
                    stack_frames=stack_frames,
                    memory_writes=evidence.memory_writes,
                    control_transfers=evidence.control_transfers,
                    execution_points=evidence.execution_points,
                    execution_symbols=execution_block_symbols,
                    last_symbols=last_block_symbols,
                    crash_icount=evidence.icount,
                ),
                "suspicious_mmio": suspicious_mmio,
                "contains_irq_path": contains_irq,
                "contains_shell_path": contains_shell,
                "contains_memcpy_like_frame": contains_memcpy,
                "registers": evidence.registers,
                "notes": evidence.notes,
            },
        )


def to_serializable_card(card: EvidenceCard, include_complete_trace: bool = False) -> dict:
    summary = dict(card.summary)
    if not include_complete_trace:
        summary.pop("instruction_catalog", None)
        summary.pop("instruction_trace", None)
        summary.pop("instruction_trace_block_boundaries", None)
        summary["complete_trace_storage"] = "evidence.instruction_catalog + evidence.instruction_trace"
    return {
        "crash_id": card.crash_id,
        "summary": summary,
    }
