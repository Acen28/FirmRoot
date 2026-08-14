use anyhow::Context;
use icicle_cortexm::CortexmTarget;
use icicle_fuzzing::{FuzzTarget, Runnable};
use icicle_vm::{Vm, VmExit};

use crate::{
    check,
    fwconfig::{Config, EnabledFeatures},
    load_resizer::LoadResizeInjector,
    multistream::MultiStream,
    replay::{BACKEND_SCHEMA_VERSION, ReplayRequest, ReplayResponse, ReplayStats},
    trace,
};

type CortexmMultiStream = CortexmTarget<icicle_cortexm::mmio::FuzzwareMmioHandler<MultiStream>>;

fn setup_vm(
    config: &mut Config,
    features: &EnabledFeatures,
) -> anyhow::Result<(CortexmMultiStream, Vm)> {
    config.firmware.use_access_contexts = features.access_contexts;

    let mut target = CortexmTarget::new();
    let mut vm = target.create_vm(&mut config.fuzzer)?;
    vm.icount_limit = config.fuzzer.icount_limit;

    target.fuzzware_init(&config.firmware, &mut vm, MultiStream::default())?;

    if features.resize_load_level > 0 {
        let multiblock = features.resize_load_level > 1;
        let optimize_upper_bits = features.resize_load_level > 2;
        let mmio = target.mmio_handler.unwrap();
        let mut resizer = LoadResizeInjector::new(mmio, multiblock, optimize_upper_bits);
        for var in &vm.cpu.arch.temporaries {
            resizer.mark_as_temporary(*var);
        }
        vm.add_injector(resizer);
    }

    if features.debug_probes {
        check::init(&mut vm)?;
    }
    Ok((target, vm))
}

pub fn replay_trace(request: ReplayRequest) -> anyhow::Result<ReplayResponse> {
    let mut config = crate::fwconfig::load_config(&request.firmware, request.config.as_deref())?;
    let features = EnabledFeatures::from_env()?;
    let (mut target, mut vm) = setup_vm(&mut config, &features)?;
    target.initialize_vm(&config.fuzzer, &mut vm)?;

    let input = MultiStream::from_path(&request.crashing_input).with_context(|| {
        format!(
            "Invalid multistream input: {}",
            request.crashing_input.display()
        )
    })?;
    let total_input_bytes = input.total_bytes();
    let stream_count = input.streams.len();
    target.get_mmio_handler(&mut vm).unwrap().clone_from(&input);

    let write_ranges = config
        .firmware
        .memory_map
        .values()
        .filter(|region| region.permissions.to_str().as_bytes().get(1) == Some(&b'w'))
        .map(|region| (region.base_addr, region.base_addr + region.size))
        .collect::<Vec<_>>();
    let path_tracer = trace::add_path_tracer(&mut vm, target.mmio_handler.unwrap(), &write_ranges)?;
    let exit = target.run(&mut vm)?;

    let xpsr = vm.cpu.arch.sleigh.get_varnode("xpsr").unwrap();
    let active_irq = vm.cpu.read_reg(xpsr) & 0x1ff;
    let last_blocks = path_tracer.get_last_blocks(&mut vm);
    let last_block_symbols_text = path_tracer.print_last_blocks(&mut vm, 32);
    let last_block_symbols = last_block_symbols_text
        .lines()
        .map(|x| x.to_string())
        .collect::<Vec<_>>();
    let execution_block_symbols_text = path_tracer.print_seen_blocks(&mut vm, 4096);
    let execution_block_symbols = execution_block_symbols_text
        .lines()
        .map(|x| x.to_string())
        .collect::<Vec<_>>();
    let execution_points = path_tracer.get_execution_points(&mut vm);
    let instruction_catalog = path_tracer.get_instruction_catalog(&mut vm);
    let instruction_trace = path_tracer.get_instruction_trace(&mut vm);
    let instruction_trace_block_boundaries =
        path_tracer.get_instruction_trace_block_boundaries(&mut vm);
    let memory_writes = path_tracer.get_memory_writes(&mut vm);
    let memory_flows = path_tracer.get_memory_flows(&mut vm);
    let control_transfers = path_tracer.get_control_transfers(&mut vm);
    let mmio_reads = path_tracer.get_mmio_reads(&mut vm);
    let backtrace = icicle_vm::debug::backtrace(&mut vm);
    let reglist = icicle_vm::debug::get_debug_regs(&vm.cpu);
    let registers = icicle_vm::debug::print_regs(&vm, &reglist);
    let fault_pc = vm.cpu.read_pc();
    let (exception_type, exception_value) = match exit {
        VmExit::UnhandledException((_code, value)) => (target.exit_string(exit), Some(value)),
        VmExit::Breakpoint => (target.exit_string(exit), None),
        VmExit::InstructionLimit => (target.exit_string(exit), None),
        VmExit::Killed => (target.exit_string(exit), None),
        VmExit::Interrupted => (target.exit_string(exit), None),
        VmExit::Halt => (target.exit_string(exit), None),
        _ => (target.exit_string(exit), None),
    };

    let message = format!(
        "[icicle] exited with: {} (icount = {}), active_irq = {}\n[icicle] callstack:\n{}\n[icicle] last blocks:\n{}\nregisters:\n{}",
        exception_type,
        vm.cpu.icount(),
        active_irq,
        backtrace,
        path_tracer.print_last_blocks(&mut vm, 10),
        registers
    );

    let stats = ReplayStats {
        backend_schema_version: BACKEND_SCHEMA_VERSION,
        backend_version: env!("CARGO_PKG_VERSION").to_string(),
        stream_count,
        total_input_bytes,
        exception_type: Some(exception_type),
        exception_value,
        active_irq: Some(active_irq),
        icount: Some(vm.cpu.icount()),
        fault_pc: Some(fault_pc),
        last_block_count: last_blocks.len(),
        last_blocks: last_blocks.into_iter().rev().take(64).collect(),
        last_block_symbols,
        execution_block_symbols,
        execution_points,
        instruction_catalog,
        instruction_trace,
        instruction_trace_block_boundaries,
        memory_writes: memory_writes.into_iter().rev().take(4096).collect(),
        memory_flows: memory_flows.into_iter().rev().take(8192).collect(),
        control_transfers: control_transfers.into_iter().rev().take(4096).collect(),
        mmio_read_count: mmio_reads.len(),
        mmio_reads: mmio_reads.into_iter().rev().take(64).collect(),
        callstack: Some(backtrace.lines().map(|x| x.to_string()).collect()),
        registers: Some(registers.lines().map(|x| x.to_string()).collect()),
    };

    Ok(ReplayResponse {
        ok: true,
        message,
        stats,
    })
}
