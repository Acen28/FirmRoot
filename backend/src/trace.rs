use icicle_cortexm::mmio::FuzzwareMmioHandler;
use icicle_vm::{
    CodeInjector,
    cpu::{
        BlockGroup, BlockTable, Cpu, HookHandler,
        mem::{IoHandler, Mmu, ReadAfterHook, WriteHook},
    },
};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet, VecDeque},
    rc::Rc,
};

use crate::multistream::{MultiStream, StreamKey};

#[derive(Debug, Copy, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TraceEntry {
    pub icount: u64,
    pub pc: u64,
    pub sp: u64,
    pub fuzz_offset: u32,
    pub last_read: u32,
    pub last_value: u32,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemoryWriteEvent {
    pub icount: u64,
    pub pc: u64,
    pub addr: u64,
    pub sp: u64,
    pub stack_offset: i64,
    pub size: u8,
    pub value: u64,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemoryFlowEvent {
    pub addr: u64,
    pub write_pc: u64,
    pub write_icount: u64,
    pub write_sp: u64,
    pub read_pc: u64,
    pub read_icount: u64,
    pub read_sp: u64,
    pub distance: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ControlTransferEvent {
    pub icount: u64,
    pub pc: u64,
    pub kind: String,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExecutionPointSummary {
    pub pc: u64,
    pub first_icount: u64,
    pub last_icount: u64,
    pub hit_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InstructionTraceEntry {
    pub id: u32,
    pub pc: u64,
    pub disassembly: String,
    pub symbol: String,
}

pub trait IoTracer {
    fn read(&mut self, addr: StreamKey, value: &[u8]);
    fn snapshot(&self) -> Box<dyn std::any::Any>;
    fn restore(&mut self, snapshot: &Box<dyn std::any::Any>);
}

pub trait IoTracerAny: IoTracer + Send + Sync + 'static {
    fn as_any(&self) -> &dyn std::any::Any;
    fn dyn_clone(&self) -> Box<dyn IoTracerAny>;
}

impl<T: IoTracer + Send + Sync + 'static + Clone> IoTracerAny for T {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn dyn_clone(&self) -> Box<dyn IoTracerAny> {
        Box::new(self.clone())
    }
}

#[derive(Clone)]
struct MultiStreamTracer {
    reads: Vec<(StreamKey, u64, u8)>,
}

impl IoTracer for MultiStreamTracer {
    fn read(&mut self, addr: StreamKey, value: &[u8]) {
        let x = icicle_vm::cpu::utils::get_u64(value);
        self.reads.push((addr, x, value.len() as u8));
    }
    fn snapshot(&self) -> Box<dyn std::any::Any> {
        Box::new(self.clone())
    }
    fn restore(&mut self, snapshot: &Box<dyn std::any::Any>) {
        self.clone_from(snapshot.downcast_ref().unwrap());
    }
}

struct PathTracer {
    blocks: Vec<TraceEntry>,
    seen_blocks: Vec<u64>,
    seen_block_set: HashSet<u64>,
    mmio_handler: IoHandler,
    shared: SharedTraceStateRef,
}

#[derive(Default)]
struct SharedTraceState {
    current_pc: u64,
    current_icount: u64,
    current_sp: u64,
    memory_writes: VecDeque<MemoryWriteEvent>,
    memory_flows: VecDeque<MemoryFlowEvent>,
    memory_flow_keys: HashSet<(u64, u64, u64)>,
    last_writes: HashMap<u64, MemoryWriteOrigin>,
    control_transfers: VecDeque<ControlTransferEvent>,
    execution_points: HashMap<u64, ExecutionPointSummary>,
    instruction_ids: HashMap<u64, u32>,
    instruction_catalog: Vec<u64>,
    instruction_trace: Vec<u32>,
    instruction_trace_block_boundaries: Vec<u64>,
}

type SharedTraceStateRef = Rc<RefCell<SharedTraceState>>;

struct MemoryWriteTracer {
    shared: SharedTraceStateRef,
    limit: usize,
}

#[derive(Debug, Copy, Clone)]
struct MemoryWriteOrigin {
    pc: u64,
    icount: u64,
    sp: u64,
}

struct MemoryReadTracer {
    shared: SharedTraceStateRef,
    limit: usize,
}

struct StoreInstructionTracer {
    shared: SharedTraceStateRef,
}

struct ControlTransferTracer {
    shared: SharedTraceStateRef,
    limit: usize,
    kind: &'static str,
}

struct InstructionExecutionTracer {
    shared: SharedTraceStateRef,
}

fn push_limited<T>(queue: &mut VecDeque<T>, limit: usize, event: T) {
    if queue.len() >= limit {
        queue.pop_front();
    }
    queue.push_back(event);
}

fn fuzzware_stack_offset(sp: u64, addr: u64) -> i64 {
    (sp as i128 - addr as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

impl WriteHook for MemoryWriteTracer {
    fn write(&mut self, _mem: &mut Mmu, addr: u64, value: &[u8]) {
        let mut state = self.shared.borrow_mut();
        let mut packed = 0_u64;
        for (shift, byte) in value.iter().take(8).enumerate() {
            packed |= (*byte as u64) << (shift * 8);
        }
        let event = MemoryWriteEvent {
            icount: state.current_icount,
            pc: state.current_pc,
            addr,
            sp: state.current_sp,
            // Match Fuzzware's `[SP:+/-offset]` convention: SP - write address.
            stack_offset: fuzzware_stack_offset(state.current_sp, addr),
            size: value.len().min(u8::MAX as usize) as u8,
            value: packed,
        };
        let origin = MemoryWriteOrigin {
            pc: event.pc,
            icount: event.icount,
            sp: event.sp,
        };
        for offset in 0..value.len() {
            if let Some(byte_addr) = addr.checked_add(offset as u64) {
                state.last_writes.insert(byte_addr, origin);
            }
        }
        push_limited(&mut state.memory_writes, self.limit, event);
    }
}

impl ReadAfterHook for MemoryReadTracer {
    fn read(&mut self, _mem: &mut Mmu, addr: u64, value: &[u8]) {
        let mut state = self.shared.borrow_mut();
        let read_pc = state.current_pc;
        let read_icount = state.current_icount;
        let read_sp = state.current_sp;
        let mut seen = HashSet::new();
        let mut origins = Vec::new();
        for offset in 0..value.len() {
            let Some(byte_addr) = addr.checked_add(offset as u64) else {
                continue;
            };
            let Some(origin) = state.last_writes.get(&byte_addr).copied() else {
                continue;
            };
            if origin.icount >= read_icount || !seen.insert((origin.pc, origin.icount)) {
                continue;
            }
            origins.push((byte_addr, origin));
        }
        for (byte_addr, origin) in origins {
            if !state
                .memory_flow_keys
                .insert((origin.icount, read_pc, byte_addr))
            {
                continue;
            }
            let event = MemoryFlowEvent {
                addr: byte_addr,
                write_pc: origin.pc,
                write_icount: origin.icount,
                write_sp: origin.sp,
                read_pc,
                read_icount,
                read_sp,
                distance: read_icount.saturating_sub(origin.icount),
            };
            push_limited(&mut state.memory_flows, self.limit, event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fuzzware_stack_offset;

    #[test]
    fn stack_offset_matches_fuzzware_log_convention() {
        assert_eq!(fuzzware_stack_offset(0x2001_ff7f, 0x2001_ff97), -0x18);
        assert_eq!(fuzzware_stack_offset(0x2001_ff7f, 0x2001_ff67), 0x18);
    }
}

impl HookHandler for StoreInstructionTracer {
    fn call(data: &mut Self, cpu: &mut Cpu, addr: u64) {
        let mut state = data.shared.borrow_mut();
        state.current_pc = addr;
        state.current_icount = cpu.icount();
        state.current_sp = cpu.read_reg(cpu.arch.reg_sp);
    }
}

impl HookHandler for ControlTransferTracer {
    fn call(data: &mut Self, cpu: &mut Cpu, addr: u64) {
        let mut state = data.shared.borrow_mut();
        state.current_pc = addr;
        state.current_icount = cpu.icount();
        let event = ControlTransferEvent {
            icount: cpu.icount(),
            pc: addr,
            kind: data.kind.to_string(),
        };
        push_limited(&mut state.control_transfers, data.limit, event);
    }
}

impl HookHandler for InstructionExecutionTracer {
    fn call(data: &mut Self, cpu: &mut Cpu, addr: u64) {
        let mut state = data.shared.borrow_mut();
        state.current_pc = addr;
        state.current_icount = cpu.icount();
        state.current_sp = cpu.read_reg(cpu.arch.reg_sp);
        let entry = state
            .execution_points
            .entry(addr)
            .or_insert(ExecutionPointSummary {
                pc: addr,
                first_icount: cpu.icount(),
                last_icount: cpu.icount(),
                hit_count: 0,
            });
        if entry.hit_count == 0 {
            entry.first_icount = cpu.icount();
        }
        entry.last_icount = cpu.icount();
        entry.hit_count += 1;

        let trace_id = match state.instruction_ids.get(&addr) {
            Some(id) => *id,
            None => {
                let id = u32::try_from(state.instruction_catalog.len())
                    .expect("instruction catalog exceeded u32::MAX entries");
                state.instruction_catalog.push(addr);
                state.instruction_ids.insert(addr, id);
                id
            }
        };
        state.instruction_trace.push(trace_id);
    }
}

struct StoreHookInjector {
    instruction_hook: pcode::HookId,
    store_hook: pcode::HookId,
    call_hook: pcode::HookId,
    jump_hook: pcode::HookId,
    return_hook: pcode::HookId,
    tmp_block: pcode::Block,
}

impl CodeInjector for StoreHookInjector {
    fn inject(&mut self, _cpu: &mut Cpu, group: &BlockGroup, code: &mut BlockTable) {
        for id in group.range() {
            let block = &mut code.blocks[id];
            self.tmp_block.clear();
            self.tmp_block.next_tmp = block.pcode.next_tmp;
            let mut modified = false;

            for stmt in block.pcode.instructions.drain(..) {
                if matches!(stmt.op, pcode::Op::InstructionMarker) {
                    self.tmp_block.push(stmt);
                    self.tmp_block.push(pcode::Op::Hook(self.instruction_hook));
                    modified = true;
                    continue;
                }
                if matches!(stmt.op, pcode::Op::Store(space) if space == pcode::RAM_SPACE) {
                    self.tmp_block.push(pcode::Op::Hook(self.store_hook));
                    modified = true;
                }
                match stmt.op {
                    pcode::Op::Branch(pcode::BranchHint::Call) => {
                        self.tmp_block.push(pcode::Op::Hook(self.call_hook));
                        modified = true;
                    }
                    pcode::Op::Branch(pcode::BranchHint::Jump) => {
                        self.tmp_block.push(pcode::Op::Hook(self.jump_hook));
                        modified = true;
                    }
                    pcode::Op::Branch(pcode::BranchHint::Return) => {
                        self.tmp_block.push(pcode::Op::Hook(self.return_hook));
                        modified = true;
                    }
                    _ => {}
                }
                self.tmp_block.push(stmt);
            }

            if modified {
                code.modified.insert(id);
            }
            std::mem::swap(
                &mut self.tmp_block.instructions,
                &mut block.pcode.instructions,
            );
        }
    }
}

impl PathTracer {
    fn new(
        cpu: &mut icicle_vm::cpu::Cpu,
        mmio_handler: IoHandler,
        shared: SharedTraceStateRef,
    ) -> Self {
        let handler = cpu.mem.get_io_memory_mut(mmio_handler).as_mut_any();
        if let Some(handler) = handler.downcast_mut::<FuzzwareMmioHandler<MultiStream>>() {
            handler.source.tracer = Some(Box::new(MultiStreamTracer { reads: vec![] }));
        }
        Self {
            blocks: vec![],
            seen_blocks: vec![],
            seen_block_set: HashSet::new(),
            mmio_handler,
            shared,
        }
    }
}

impl HookHandler for PathTracer {
    fn call(data: &mut Self, cpu: &mut icicle_vm::cpu::Cpu, addr: u64) {
        {
            let mut shared = data.shared.borrow_mut();
            shared.current_pc = addr;
            shared.current_icount = cpu.icount();
            let boundary = shared.instruction_trace.len() as u64;
            shared.instruction_trace_block_boundaries.push(boundary);
        }
        if data.seen_block_set.insert(addr) {
            data.seen_blocks.push(addr);
        }
        let handler = cpu.mem.get_io_memory_mut(data.mmio_handler).as_any();
        let mut offset = 0;
        let mut last_read = 0;
        let mut last_value = 0;
        if let Some(handler) = handler.downcast_ref::<FuzzwareMmioHandler<MultiStream>>() {
            offset = handler.source.bytes_read();
            if let Some(tracer) = handler
                .source
                .tracer
                .as_ref()
                .and_then(|x| x.as_any().downcast_ref::<MultiStreamTracer>())
            {
                (last_read, last_value) = tracer
                    .reads
                    .last()
                    .map_or((0, 0), |(addr, value, _)| (*addr, *value))
            }
        }
        data.blocks.push(TraceEntry {
            pc: addr,
            sp: cpu.read_reg(cpu.arch.reg_sp),
            icount: cpu.icount(),
            fuzz_offset: offset as u32,
            last_read: last_read as u32,
            last_value: last_value as u32,
        });
    }
}

pub struct PathTracerRef(pcode::HookId);

impl PathTracerRef {
    fn tracer<'a>(&self, vm: &'a mut icicle_vm::Vm) -> &'a mut PathTracer {
        vm.cpu
            .get_hook_mut(self.0)
            .data_mut::<PathTracer>()
            .unwrap()
    }

    pub fn get_last_blocks(&self, vm: &mut icicle_vm::Vm) -> Vec<TraceEntry> {
        self.tracer(vm).blocks.clone()
    }

    pub fn get_mmio_reads(&self, vm: &mut icicle_vm::Vm) -> Vec<(StreamKey, u64, u8)> {
        let mmio_handle = self.tracer(vm).mmio_handler;
        let handler = vm.cpu.mem.get_io_memory_mut(mmio_handle).as_any();

        let mut mmio_reads = vec![];
        if let Some(handler) = handler.downcast_ref::<FuzzwareMmioHandler<MultiStream>>() {
            if let Some(tracer) = handler
                .source
                .tracer
                .as_ref()
                .and_then(|x| x.as_any().downcast_ref::<MultiStreamTracer>())
            {
                mmio_reads = tracer.reads.clone();
            }
        }
        mmio_reads
    }

    pub fn get_seen_blocks(&self, vm: &mut icicle_vm::Vm) -> Vec<u64> {
        self.tracer(vm).seen_blocks.clone()
    }

    pub fn get_memory_writes(&self, vm: &mut icicle_vm::Vm) -> Vec<MemoryWriteEvent> {
        self.tracer(vm)
            .shared
            .borrow()
            .memory_writes
            .iter()
            .copied()
            .collect()
    }

    pub fn get_memory_flows(&self, vm: &mut icicle_vm::Vm) -> Vec<MemoryFlowEvent> {
        self.tracer(vm)
            .shared
            .borrow()
            .memory_flows
            .iter()
            .copied()
            .collect()
    }

    pub fn get_control_transfers(&self, vm: &mut icicle_vm::Vm) -> Vec<ControlTransferEvent> {
        self.tracer(vm)
            .shared
            .borrow()
            .control_transfers
            .iter()
            .cloned()
            .collect()
    }

    pub fn get_execution_points(&self, vm: &mut icicle_vm::Vm) -> Vec<ExecutionPointSummary> {
        let mut entries = self
            .tracer(vm)
            .shared
            .borrow()
            .execution_points
            .values()
            .copied()
            .collect::<Vec<_>>();
        entries.sort_by_key(|entry| (entry.first_icount, entry.pc));
        entries
    }

    pub fn get_instruction_catalog(&self, vm: &mut icicle_vm::Vm) -> Vec<InstructionTraceEntry> {
        let pcs = self.tracer(vm).shared.borrow().instruction_catalog.clone();
        pcs.into_iter()
            .enumerate()
            .map(|(id, pc)| {
                let disassembly = vm.get_disasm(pc).unwrap_or("").to_string();
                let location = vm
                    .env
                    .symbolize_addr(&mut vm.cpu, pc)
                    .unwrap_or(icicle_vm::cpu::debug_info::SourceLocation::default());
                InstructionTraceEntry {
                    id: id as u32,
                    pc,
                    disassembly,
                    symbol: location.to_string(),
                }
            })
            .collect()
    }

    pub fn get_instruction_trace(&self, vm: &mut icicle_vm::Vm) -> Vec<u32> {
        self.tracer(vm).shared.borrow().instruction_trace.clone()
    }

    pub fn get_instruction_trace_block_boundaries(&self, vm: &mut icicle_vm::Vm) -> Vec<u64> {
        self.tracer(vm)
            .shared
            .borrow()
            .instruction_trace_block_boundaries
            .clone()
    }

    pub fn print_last_blocks(&self, vm: &mut icicle_vm::Vm, count: usize) -> String {
        use std::fmt::Write;
        let mut output = String::new();
        for entry in self.get_last_blocks(vm).iter().rev().take(count) {
            let location = vm
                .env
                .symbolize_addr(&mut vm.cpu, entry.pc)
                .unwrap_or(icicle_vm::cpu::debug_info::SourceLocation::default());
            writeln!(output, "{:#x}: {location}", entry.pc).unwrap();
        }
        output
    }

    pub fn print_seen_blocks(&self, vm: &mut icicle_vm::Vm, count: usize) -> String {
        use std::fmt::Write;
        let mut output = String::new();
        for addr in self.get_seen_blocks(vm).iter().take(count) {
            let location = vm
                .env
                .symbolize_addr(&mut vm.cpu, *addr)
                .unwrap_or(icicle_vm::cpu::debug_info::SourceLocation::default());
            writeln!(output, "{:#x}: {location}", addr).unwrap();
        }
        output
    }
}

pub fn add_path_tracer(
    vm: &mut icicle_vm::Vm,
    mmio: IoHandler,
    write_ranges: &[(u64, u64)],
) -> anyhow::Result<PathTracerRef> {
    let shared = Rc::new(RefCell::new(SharedTraceState::default()));
    let instruction_hook = vm.cpu.add_hook(InstructionExecutionTracer {
        shared: shared.clone(),
    });
    let store_hook = vm.cpu.add_hook(StoreInstructionTracer {
        shared: shared.clone(),
    });
    let call_hook = vm.cpu.add_hook(ControlTransferTracer {
        shared: shared.clone(),
        limit: 4096,
        kind: "call",
    });
    let jump_hook = vm.cpu.add_hook(ControlTransferTracer {
        shared: shared.clone(),
        limit: 4096,
        kind: "jump",
    });
    let return_hook = vm.cpu.add_hook(ControlTransferTracer {
        shared: shared.clone(),
        limit: 4096,
        kind: "return",
    });
    vm.add_injector(StoreHookInjector {
        instruction_hook,
        store_hook,
        call_hook,
        jump_hook,
        return_hook,
        tmp_block: pcode::Block::new(),
    });
    for (start, end) in write_ranges {
        vm.cpu.mem.add_write_hook(
            *start,
            *end,
            Box::new(MemoryWriteTracer {
                shared: shared.clone(),
                limit: 4096,
            }),
        );
        // Cortex-M SRAM and aliases live below the peripheral window at 0x4000_0000.
        let ram_end = (*end).min(0x4000_0000);
        if *start < ram_end {
            vm.cpu.mem.add_read_after_hook(
                *start,
                ram_end,
                Box::new(MemoryReadTracer {
                    shared: shared.clone(),
                    limit: 8192,
                }),
            );
        }
    }
    let tracer = PathTracer::new(&mut vm.cpu, mmio, shared);
    let hook = vm.cpu.add_hook(tracer);
    icicle_vm::injector::register_block_hook_injector(vm, 0, u64::MAX, hook);
    Ok(PathTracerRef(hook))
}
