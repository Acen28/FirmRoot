use icicle_cortexm::{CortexmTarget, mmio::FuzzwareMmioHandler};

use crate::multistream::MultiStream;

pub type MultiStreamMmio = FuzzwareMmioHandler<MultiStream>;
pub type CortexmMultiStream = CortexmTarget<MultiStreamMmio>;
