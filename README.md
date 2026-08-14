# FirmRoot

FirmRoot localizes the root instruction of a crashing ARM Cortex-M firmware
execution. It replays a crash input, collects runtime signals, retrieves a
structurally diverse candidate set, and uses two-stage language-model reasoning
to produce a ranked list of exact instruction addresses.

## Requirements

FirmRoot is intended to run on 64-bit Linux. The tested environment uses:

- Ubuntu 22.04
- Python 3.10 or later
- Rust 1.91.0
- Clang and libclang
- Git, CMake, a C/C++ build toolchain, and `pkg-config`
- An OpenAI-compatible chat-completions API for the full `hybrid` backend

On Ubuntu, install the native build dependencies with:

```bash
sudo apt update
sudo apt install -y \
    build-essential \
    clang \
    cmake \
    git \
    libclang-dev \
    llvm-dev \
    pkg-config \
    python3
```

Install and select the tested Rust toolchain:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustup toolchain install 1.91.0
rustup default 1.91.0
```

FirmRoot's Python frontend uses only the Python standard library. No `pip`
packages are required.

## Installation

Clone FirmRoot together with its Ghidra submodule:

```bash
git clone --recurse-submodules <FIRMROOT_REPOSITORY_URL> FirmRoot
cd FirmRoot
```

If FirmRoot was cloned without `--recurse-submodules`, initialize Ghidra
separately:

```bash
git submodule update --init --recursive
```

Icicle loads its processor descriptions from the Ghidra source tree. From the
FirmRoot repository root, set:

```bash
export GHIDRA_SRC="$(pwd)/backend/ghidra"
```

The following path should then exist:

```text
$GHIDRA_SRC/Ghidra/Processors/ARM
```

Build the replay backend:

```bash
cargo build --release --manifest-path backend/Cargo.toml
```

The resulting executable is written to:

```text
backend/target/release/firmware-crash-backend
```

FirmRoot also builds this executable automatically on first use if it is
missing or older than the Rust source files.

## Model Configuration

The full FirmRoot pipeline uses an OpenAI-compatible API. The configuration
below matches the models used in our evaluation:

```bash
export DEEPSEEK_API_KEY="<your-api-key>"
export LLM_MODEL="deepseek-chat"
export HYBRID_FOCUSED_MODEL="deepseek-v4-pro"
export LLM_MAX_COMPLETION_TOKENS=16384
export LLM_MAX_RETRY_COMPLETION_TOKENS=16384
export LLM_API_TIMEOUT_SECONDS=600
```

For another OpenAI-compatible provider, configure the endpoint and key
explicitly:

```bash
export LLM_API_URL="https://example.com/v1/chat/completions"
export LLM_API_KEY="<your-api-key>"
export LLM_MODEL="<global-reranking-model>"
export HYBRID_FOCUSED_MODEL="<focused-analysis-model>"
```

When one model is used for both stages, set `HYBRID_FOCUSED_MODEL` to the same
value as `LLM_MODEL`.

## Analyze a Crash

FirmRoot requires three target artifacts:

1. An ARM Cortex-M firmware image in ELF or raw binary format.
2. A Fuzzware-compatible `config.yml` describing the memory map and firmware
   image.
3. The crash-inducing input to replay.

Run the complete FirmRoot pipeline with:

```bash
python3 cli.py analyze \
    --firmware /path/to/firmware.elf \
    --config /path/to/config.yml \
    --crash /path/to/crashing_input \
    --backend hybrid \
    --output out/firmroot-report.json
```

Always pass `--backend hybrid` when using the complete FirmRoot system. The
command prints a compact summary to the terminal and writes the complete JSON
report to the path supplied through `--output`. If `--output` is omitted, the
report is stored under `out/analyze_reports/`.

The ranked exact-PC results are available in:

```text
diagnosis.root_instruction_candidates
```

Each entry records the final rank, instruction address, disassembly and the
runtime-grounded information used during localization. Timing and API usage
are recorded in `timing` and `diagnosis.metadata`.

### Configuration Generation

The `--config` argument may be omitted. FirmRoot first looks for `config.yml`
beside the firmware image and otherwise asks the replay backend to generate a
configuration:

```bash
python3 cli.py analyze \
    --firmware /path/to/firmware.elf \
    --crash /path/to/crashing_input \
    --backend hybrid
```

For reproducible analysis, review the generated configuration and pass it
explicitly in later runs.

## Structural-Only Analysis

The structural backend performs replay, runtime signal construction, and
candidate retrieval without making an API request:

```bash
python3 cli.py analyze \
    --firmware /path/to/firmware.elf \
    --config /path/to/config.yml \
    --crash /path/to/crashing_input \
    --backend structural \
    --output out/structural-report.json
```

This mode does not require `LLM_API_KEY` or `DEEPSEEK_API_KEY`.

## Useful Commands

Show the available commands and arguments:

```bash
python3 cli.py --help
python3 cli.py analyze --help
```

Enable replay progress messages when diagnosing setup problems:

```bash
export FCD_VERBOSE_REPLAY=1
```

## Troubleshooting

### Ghidra processor specification not found

Confirm that the submodule is initialized and `GHIDRA_SRC` is an absolute path:

```bash
git submodule update --init --recursive
export GHIDRA_SRC="$(pwd)/backend/ghidra"
test -d "$GHIDRA_SRC/Ghidra/Processors/ARM"
```

### Bindgen cannot locate libclang

Install `libclang-dev` and `llvm-dev`. On systems with multiple LLVM versions,
set `LIBCLANG_PATH` to the directory containing `libclang.so` before rebuilding.

### Replay backend is stale or incompatible

Rebuild the release executable:

```bash
cargo clean --manifest-path backend/Cargo.toml
cargo build --release --manifest-path backend/Cargo.toml
```

### Model request times out

Increase the timeout while keeping the same endpoint and models:

```bash
export LLM_API_TIMEOUT_SECONDS=900
```

## Repository Layout

```text
cli.py                         Command-line interface
replay.py                      Rust replay-backend wrapper
evidence.py                    Runtime signal construction
diagnosis.py                   Structural retrieval and hybrid localization
models.py                      Shared result and replay data structures
backend/src/                   FirmRoot replay instrumentation
backend/vendor/icicle-cortexm/ Cortex-M emulator integration
backend/ghidra/                Ghidra Git submodule
```

Do not commit API keys, generated reports, or `backend/target/` build artifacts
to the repository.
