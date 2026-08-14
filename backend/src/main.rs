use std::path::Path;

use firmware_crash_backend::replay::{analyze_request, ReplayRequest};

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    if let Some(mode) = args.next() {
        match mode.as_str() {
            "--genconfig" => {
                let firmware = args
                    .next()
                    .ok_or_else(|| anyhow::format_err!("missing firmware path for --genconfig"))?;
                icicle_cortexm::genconfig::generate_and_save(Path::new(&firmware), false)?;
                return Ok(());
            }
            other => anyhow::bail!("unknown backend mode: {other}"),
        }
    }

    let request: ReplayRequest = serde_json::from_reader(std::io::stdin())?;
    let response = analyze_request(request)?;
    serde_json::to_writer(std::io::stdout(), &response)?;
    Ok(())
}
