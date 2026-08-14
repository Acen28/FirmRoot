use std::path::{Path, PathBuf};

use anyhow::Context;
use icicle_cortexm::config::FirmwareConfig;
use icicle_fuzzing::{FuzzConfig, parse_bool_env};

#[derive(Clone)]
pub struct Config {
    pub fuzzer: FuzzConfig,
    pub firmware: FirmwareConfig,
}

#[derive(Debug)]
pub struct EnabledFeatures {
    pub access_contexts: bool,
    pub resize_load_level: usize,
    pub debug_probes: bool,
}

impl EnabledFeatures {
    pub fn from_env() -> anyhow::Result<Self> {
        let access_contexts = parse_bool_env("USE_ACCESS_CONTEXTS")?.unwrap_or(false);
        let debug_probes = parse_bool_env("ENABLE_DEBUG_PROBES")?.unwrap_or(false);
        let resize_load_level = match std::env::var("ICICLE_RESIZE_LOADS").as_deref() {
            Ok("0") => 0,
            Ok("1") => 1,
            Ok("2") => 2,
            Ok("3") | Ok("true") | Err(std::env::VarError::NotPresent) => 3,
            Ok(other) => anyhow::bail!("unknown level for resize loads: {other}"),
            Err(e) => anyhow::bail!("error reading environment variable: {e}"),
        };
        Ok(Self { access_contexts, resize_load_level, debug_probes })
    }
}

pub fn load_config(firmware_path: &Path, config_path: Option<&Path>) -> anyhow::Result<Config> {
    let firmware = match config_path {
        Some(path) => FirmwareConfig::from_path(path)?,
        None => FirmwareConfig::from_path(firmware_path)?,
    };

    let mut fuzzer = FuzzConfig::load().context("invalid default icicle fuzz config")?;
    if std::env::var_os("ICICLE_ENABLE_SHADOW_STACK").is_none() {
        fuzzer.enable_shadow_stack = false;
    }

    Ok(Config { fuzzer, firmware })
}

pub fn ensure_config_exists(firmware_path: &Path, config_path: Option<&Path>) -> anyhow::Result<PathBuf> {
    if let Some(path) = config_path {
        if path.exists() {
            return Ok(path.to_path_buf());
        }
    }

    let target = if firmware_path.is_dir() {
        firmware_path.to_path_buf()
    }
    else {
        firmware_path
            .parent()
            .ok_or_else(|| anyhow::format_err!("failed to infer parent dir for firmware"))?
            .to_path_buf()
    };
    let expected = target.join("config.yml");
    if expected.exists() {
        return Ok(expected);
    }
    icicle_cortexm::genconfig::generate_and_save(firmware_path, false)?;
    Ok(expected)
}
