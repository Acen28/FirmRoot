# FirmRoot

FirmRoot localizes likely root-cause instructions in a crashing ARM Cortex-M
firmware execution. It replays one crash input, collects runtime signals,
retrieves a diverse candidate set, and uses one semantic ranking pass to
return an ordered list of executed instruction addresses.

## Requirements

FirmRoot is intended for 64-bit Linux. The tested environment uses Ubuntu
22.04, Python 3.10 or later, Rust 1.91.0, Clang, libclang, CMake, Git, and a
standard C/C++ build toolchain.

Install the native dependencies on Ubuntu:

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

Install Rust with rustup if it is not already available:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustup toolchain install 1.91.0
rustup default 1.91.0
```

The Python frontend uses only the standard library.

## Installation

Clone FirmRoot with its Ghidra submodule:

```bash
git clone --recurse-submodules <FIRMROOT_REPOSITORY_URL> FirmRoot
cd FirmRoot
```

For a clone without submodules, initialize the required Ghidra source with:

```bash
git submodule update --init backend/ghidra
```

Set the Ghidra source path from the repository root:

```bash
export GHIDRA_SRC="$(pwd)/backend/ghidra"
```

Build the replay backend:

```bash
cargo build --release --manifest-path backend/Cargo.toml
```

The backend executable is written to
`backend/target/release/firmware-crash-backend`.

## Model Configuration

The complete `hybrid` backend uses an OpenAI-compatible chat-completions API.
For DeepSeek, configure the API key and model as follows:

```bash
export DEEPSEEK_API_KEY="<your-api-key>"
export LLM_MODEL="deepseek-v4-flash"
export LLM_THINKING_MODE="disabled"
export LLM_MAX_COMPLETION_TOKENS=16384
export LLM_MAX_RETRY_COMPLETION_TOKENS=16384
export LLM_API_TIMEOUT_SECONDS=600
```

For another OpenAI-compatible provider:

```bash
export LLM_API_URL="https://example.com/v1/chat/completions"
export LLM_API_KEY="<your-api-key>"
export LLM_MODEL="<ranking-model>"
export LLM_THINKING_MODE="omit"
```

The supported thinking modes are `enabled`, `disabled`, and `omit`. Use
`omit` when the provider does not accept a `thinking` field.

## Analyze a Crash

FirmRoot requires:

1. An ARM Cortex-M firmware image in ELF or raw binary format.
2. A Fuzzware-compatible `config.yml` describing the firmware and memory map.
3. The input that reproduces the crash.

Run the complete analysis with:

```bash
python3 cli.py analyze \
    --firmware /path/to/firmware.elf \
    --config /path/to/config.yml \
    --crash /path/to/crashing_input \
    --backend hybrid \
    --output out/firmroot-report.json
```

The command prints a summary and writes the complete JSON report to the path
given by `--output`. Without `--output`, the report is written under
`out/analyze_reports/`.

The ranked instruction results are stored in:

```text
diagnosis.root_instruction_candidates
```

Each result contains the rank, program counter, disassembly, function symbol
when available, runtime signals, and the local context used for ranking.
Timing and API usage are recorded under `timing` and `diagnosis.metadata`.

If `--config` is omitted, FirmRoot first looks for `config.yml` beside the
firmware image and otherwise asks the replay backend to generate one:

```bash
python3 cli.py analyze \
    --firmware /path/to/firmware.elf \
    --crash /path/to/crashing_input \
    --backend hybrid
```

Review a generated configuration before using it for a later analysis.

## Structural Analysis

The `structural` backend performs replay, runtime signal construction, and
candidate retrieval without making an API request:

```bash
python3 cli.py analyze \
    --firmware /path/to/firmware.elf \
    --config /path/to/config.yml \
    --crash /path/to/crashing_input \
    --backend structural \
    --output out/structural-report.json
```

This mode does not require an API key.
