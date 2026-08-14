from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
import platform
from pathlib import Path
import re
import subprocess
import sys

from firmwares import FirmwareSpec
from models import CrashEvidence, CrashSample


@dataclass
class ReplayInput:
    firmware: Path | None
    config: Path | None
    crashing_input: Path
    sample: CrashSample


@dataclass
class ReplayTask:
    dataset: str
    crash_id: str
    target: str
    backend: str
    firmware_root: str | None
    firmware_elf: str | None
    firmware_bin: str | None
    crashing_input: str | None
    config: str | None
    symbols: str | None
    replay_script: str | None
    suggested_command: list[str] | None
    notes: dict

    def to_dict(self) -> dict:
        return asdict(self)


class ReplayBackend:
    name = "abstract"

    def replay(self, replay_input: ReplayInput) -> CrashEvidence:
        raise NotImplementedError


class IcicleReplayBackend(ReplayBackend):
    """Local ICICLE-based replay backend."""

    name = "icicle"
    REQUIRED_SCHEMA_VERSION = 5

    def __init__(self) -> None:
        self.project_root = Path(__file__).resolve().parent
        self.ccfc_root = self.project_root.parent
        self.backend_root = self.project_root / "backend"
        self.backend_binary = self.backend_root / "target" / "release" / (
            "firmware-crash-backend.exe" if os.name == "nt" else "firmware-crash-backend"
        )

    def _to_container_path(self, path: Path) -> str:
        resolved = path.resolve()
        try:
            rel = resolved.relative_to(self.ccfc_root)
        except ValueError as exc:
            raise ValueError(f"path {resolved} is outside CCF-C root {self.ccfc_root}") from exc
        return f"/workspace/ccf-c/{rel.as_posix()}"

    def _cargo_base_command(self) -> list[str]:
        toolchain = os.environ.get("FCD_CARGO_TOOLCHAIN") or os.environ.get("RUSTUP_TOOLCHAIN")
        command = ["cargo"]
        if toolchain:
            command.append(toolchain if toolchain.startswith("+") else f"+{toolchain}")
        return command

    def _native_backend_command(self, backend_args: list[str] | None = None) -> list[str]:
        command = self._cargo_base_command() + ["run", "--release", "--quiet"]
        if backend_args:
            command.extend(["--"] + backend_args)
        return command

    def _docker_backend_command(self, backend_args: list[str] | None = None) -> list[str]:
        cargo_suffix = ""
        if backend_args:
            quoted = " ".join(json.dumps(arg) for arg in backend_args)
            cargo_suffix = f" -- {quoted}"
        return [
            "docker",
            "run",
            "--rm",
            "-i",
            "-v",
            f"{self.ccfc_root}:/workspace/ccf-c",
            "-w",
            "/workspace/ccf-c/firmware_crash_diagnosis/backend",
            "firmware-crash-diagnosis-dev:latest",
            "/bin/bash",
            "-lc",
            f"export PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; {' '.join(self._cargo_base_command())} run --release --quiet{cargo_suffix}",
        ]

    def _backend_command(self, backend_args: list[str] | None = None) -> tuple[list[str], dict]:
        if platform.system().lower() == "windows":
            return self._docker_backend_command(backend_args), {"cwd": None}
        return self._native_backend_command(backend_args), {"cwd": self.backend_root}

    def _select_backing_image(self, firmware_path: Path | None) -> Path | None:
        if firmware_path is None:
            return None
        if firmware_path.suffix.lower() == ".bin":
            return firmware_path
        sibling_bin = next(iter(sorted(firmware_path.parent.glob("*.bin"))), None)
        return sibling_bin or firmware_path

    def _materialize_config(self, replay_input: ReplayInput) -> Path | None:
        config_path = replay_input.config
        if config_path is None or not config_path.exists():
            return config_path

        firmware_image = self._select_backing_image(replay_input.firmware)
        if firmware_image is None:
            return config_path

        lowered = str(config_path).lower()
        config_text = config_path.read_text(encoding="utf-8", errors="replace")
        needs_rewrite = "../../02-comparison-with-state-of-the-art/" in config_text or "\\02-comparison-with-state-of-the-art\\" in config_text
        if not needs_rewrite and "ground-truth" not in lowered:
            return config_path

        if platform.system().lower() == "windows":
            resolved_file = self._to_container_path(firmware_image)
        else:
            resolved_file = str(firmware_image.resolve())

        rewritten = re.sub(
            r"(^\s*file:\s*).+$",
            lambda m: f"{m.group(1)}{resolved_file}",
            config_text,
            flags=re.MULTILINE,
        )

        materialized = config_path.with_name(f"{config_path.stem}.resolved.yml")
        materialized.write_text(rewritten, encoding="utf-8")
        return materialized

    def _run_backend_genconfig(self, firmware_path: Path) -> None:
        if platform.system().lower() == "windows":
            backend_args = ["--genconfig", self._to_container_path(firmware_path)]
        else:
            backend_args = ["--genconfig", str(firmware_path.resolve())]
        command, run_kwargs = self._backend_command(backend_args)

        proc = subprocess.run(
            command,
            text=True,
            capture_output=True,
            check=False,
            **run_kwargs,
        )
        if proc.returncode != 0:
            raise subprocess.CalledProcessError(
                proc.returncode,
                proc.args,
                output=proc.stdout,
                stderr=proc.stderr,
            )

    def _ensure_native_backend_built(self) -> None:
        source_paths = [self.backend_root / "Cargo.toml", self.backend_root / "Cargo.lock"]
        source_paths.extend((self.backend_root / "src").glob("**/*.rs"))
        newest_source_mtime = max(
            (path.stat().st_mtime for path in source_paths if path.exists()),
            default=0,
        )
        if (
            self.backend_binary.exists()
            and self.backend_binary.stat().st_mtime >= newest_source_mtime
        ):
            return

        print("[backend] release binary is missing or stale; building with cargo...", file=sys.stderr)
        build_cmd = self._cargo_base_command() + ["build", "--release"]
        proc = subprocess.run(
            build_cmd,
            cwd=self.backend_root,
            text=True,
        )
        if proc.returncode != 0:
            raise subprocess.CalledProcessError(proc.returncode, proc.args)

        if not self.backend_binary.exists():
            raise RuntimeError(
                f"backend build completed but binary was not produced at {self.backend_binary}"
            )

    def ensure_config(self, firmware_path: Path, config_path: Path | None) -> Path | None:
        if config_path is not None and config_path.exists():
            return config_path

        target_dir = firmware_path.parent if firmware_path.is_file() else firmware_path
        generated = target_dir / "config.yml"
        if generated.exists():
            return generated

        self._run_backend_genconfig(firmware_path)
        return generated if generated.exists() else None

    def build_replay_command(self, replay_input: ReplayInput) -> list[str]:
        command = [
            "cargo",
            "run",
            "--release",
            "--",
        ]
        if replay_input.firmware is not None:
            command.append(str(replay_input.firmware))
        else:
            command.append(str(replay_input.sample.target))
        if replay_input.config is not None:
            command.extend(["--config", str(replay_input.config)])
        if replay_input.crashing_input:
            command.extend(["--replay", str(replay_input.crashing_input)])
        return command

    def replay(self, replay_input: ReplayInput) -> CrashEvidence:
        effective_config = self._materialize_config(replay_input)
        if platform.system().lower() == "windows":
            command, run_kwargs = self._backend_command()
            request = {
                "firmware": self._to_container_path(replay_input.firmware),
                "config": self._to_container_path(effective_config) if effective_config else None,
                "crashing_input": self._to_container_path(replay_input.crashing_input),
            }
            backend_mode = "docker-dev"
        else:
            self._ensure_native_backend_built()
            command = [str(self.backend_binary)]
            run_kwargs = {"cwd": self.backend_root}
            request = {
                "firmware": str(replay_input.firmware),
                "config": str(effective_config) if effective_config else None,
                "crashing_input": str(replay_input.crashing_input),
            }
            backend_mode = "native-linux"

        if os.environ.get("FCD_VERBOSE_REPLAY") == "1":
            print(f"[backend] running replay backend ({backend_mode})...", file=sys.stderr)
        proc = subprocess.run(
            command,
            input=json.dumps(request),
            text=True,
            capture_output=True,
            check=False,
            **run_kwargs,
        )
        if proc.returncode != 0:
            stderr = (proc.stderr or "").strip()
            stdout = (proc.stdout or "").strip()
            detail = stderr or stdout or f"exit status {proc.returncode}"
            raise RuntimeError(f"backend execution failed: {detail}")
        response = json.loads(proc.stdout)
        stats = response.get("stats", {})
        schema_version = stats.get("backend_schema_version")
        if schema_version != self.REQUIRED_SCHEMA_VERSION:
            raise RuntimeError(
                "incompatible replay backend schema "
                f"{schema_version!r}; expected {self.REQUIRED_SCHEMA_VERSION}. "
                "Rebuild backend/target/release/firmware-crash-backend with cargo build --release."
            )

        instruction_catalog = stats.get("instruction_catalog") or []
        instruction_trace = stats.get("instruction_trace") or []
        block_boundaries = stats.get("instruction_trace_block_boundaries") or []
        if not instruction_catalog or not instruction_trace:
            raise RuntimeError(
                "replay backend returned an empty complete instruction track; "
                "refusing to diagnose incomplete trace data"
            )
        if not block_boundaries or block_boundaries[0] != 0:
            raise RuntimeError(
                "replay backend returned no valid dynamic basic-block boundaries for the complete trace"
            )
        catalog_ids = {entry.get("id") for entry in instruction_catalog}
        unknown_ids = set(instruction_trace).difference(catalog_ids)
        if unknown_ids:
            raise RuntimeError(
                "instruction track references unknown catalog IDs: "
                f"{sorted(unknown_ids)[:10]}"
            )

        evidence = CrashEvidence(
            crash_id=replay_input.sample.crash_id,
            backend_schema_version=schema_version,
            backend_version=stats.get("backend_version"),
            exception_type=stats.get("exception_type"),
            exception_value=stats.get("exception_value"),
            fault_pc=stats.get("fault_pc"),
            icount=stats.get("icount"),
            active_irq=stats.get("active_irq"),
            backtrace=stats.get("callstack") or [],
            last_blocks=[
                f"{entry.get('pc', 0):#x}, sp={entry.get('sp', 0):#x}, icount={entry.get('icount', 0)}, fuzz_offset={entry.get('fuzz_offset', 0)}, last_read={entry.get('last_read', 0):#x}, last_value={entry.get('last_value', 0):#x}"
                for entry in (stats.get("last_blocks") or [])
            ],
            last_block_symbols=stats.get("last_block_symbols") or [],
            execution_block_symbols=stats.get("execution_block_symbols") or [],
            execution_points=stats.get("execution_points") or [],
            instruction_catalog=instruction_catalog,
            instruction_trace=instruction_trace,
            instruction_trace_block_boundaries=block_boundaries,
            memory_writes=stats.get("memory_writes") or [],
            memory_flows=stats.get("memory_flows") or [],
            control_transfers=stats.get("control_transfers") or [],
            mmio_reads=[tuple(x) for x in (stats.get("mmio_reads") or [])],
            registers={
                line.split("=", 1)[0].strip(): line.split("=", 1)[1].strip()
                for line in (stats.get("registers") or [])
                if "=" in line
            },
            notes={
                "backend": self.name,
                "backend_mode": backend_mode,
                "backend_command": command,
                "backend_message": response.get("message"),
                "stream_count": stats.get("stream_count"),
                "total_input_bytes": stats.get("total_input_bytes"),
                "last_block_count": stats.get("last_block_count"),
                "mmio_read_count": stats.get("mmio_read_count"),
            },
        )
        return evidence


def infer_replay_task(sample: CrashSample, firmware: FirmwareSpec | None = None) -> ReplayTask:
    backend = "icicle"

    suggested_command: list[str] | None = None
    notes: dict = {}
    config = sample.config_path
    firmware_root = None
    firmware_elf = None
    firmware_bin = None
    symbols = None

    if firmware is not None:
        firmware_root = firmware.root
        firmware_elf = firmware.elf
        firmware_bin = firmware.binary
        symbols = firmware.symbols
        if config is None:
            config = firmware.config

    if sample.crashing_input_path:
        replay_input = ReplayInput(
            firmware=Path(firmware_elf or firmware_bin) if (firmware_elf or firmware_bin) else None,
            config=Path(config) if config else None,
            crashing_input=Path(sample.crashing_input_path),
            sample=sample,
        )
        suggested_command = [
            "python",
            "cli.py",
            "analyze",
            "--firmware",
            firmware_elf or firmware_bin or "<firmware>",
            "--config",
            config or "<config>",
            "--crash",
            sample.crashing_input_path,
        ]
        notes["backend_hint"] = IcicleReplayBackend().build_replay_command(replay_input)
    notes["runner"] = "firmware_crash_diagnosis analyze"

    return ReplayTask(
        dataset=sample.dataset,
        crash_id=sample.crash_id,
        target=sample.target,
        backend=backend,
        firmware_root=firmware_root,
        firmware_elf=firmware_elf,
        firmware_bin=firmware_bin,
        crashing_input=sample.crashing_input_path,
        config=config,
        symbols=symbols,
        replay_script=sample.replay_script_path,
        suggested_command=suggested_command,
        notes=notes,
    )


def task_priority(sample: CrashSample) -> tuple[int, int, str]:
    """
    Lower tuple value means higher priority.

    Current preference:
    1. real bugs over false positives
    2. samples with per-crash analysis over overview-only samples
    3. stable ordering by id
    """
    analysis_bonus = 0 if sample.analysis_excerpt else 1
    real_bug_penalty = 0 if sample.is_real_bug else 1
    return (real_bug_penalty, analysis_bonus, sample.crash_id)
