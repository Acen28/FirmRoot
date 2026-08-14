use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::trace::{
    ControlTransferEvent, ExecutionPointSummary, InstructionTraceEntry, MemoryFlowEvent,
    MemoryWriteEvent, TraceEntry,
};

pub const BACKEND_SCHEMA_VERSION: u32 = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayRequest {
    pub firmware: PathBuf,
    pub config: Option<PathBuf>,
    pub crashing_input: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayResponse {
    pub ok: bool,
    pub message: String,
    pub stats: ReplayStats,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReplayStats {
    pub backend_schema_version: u32,
    pub backend_version: String,
    pub stream_count: usize,
    pub total_input_bytes: usize,
    pub exception_type: Option<String>,
    pub exception_value: Option<u64>,
    pub active_irq: Option<u64>,
    pub icount: Option<u64>,
    pub fault_pc: Option<u64>,
    pub last_block_count: usize,
    pub last_blocks: Vec<TraceEntry>,
    pub last_block_symbols: Vec<String>,
    pub execution_block_symbols: Vec<String>,
    pub execution_points: Vec<ExecutionPointSummary>,
    pub instruction_catalog: Vec<InstructionTraceEntry>,
    pub instruction_trace: Vec<u32>,
    pub instruction_trace_block_boundaries: Vec<u64>,
    pub memory_writes: Vec<MemoryWriteEvent>,
    pub memory_flows: Vec<MemoryFlowEvent>,
    pub control_transfers: Vec<ControlTransferEvent>,
    pub mmio_read_count: usize,
    pub mmio_reads: Vec<(u64, u64, u8)>,
    pub callstack: Option<Vec<String>>,
    pub registers: Option<Vec<String>>,
}

pub fn analyze_request(request: ReplayRequest) -> anyhow::Result<ReplayResponse> {
    crate::runner::replay_trace(request)
}
