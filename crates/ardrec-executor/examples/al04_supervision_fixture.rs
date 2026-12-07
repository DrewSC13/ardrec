//! Benign self-child fixture for Python/Rust interval replay. No target, no tools.
#[cfg(target_os = "linux")]
use ardrec_executor::p9_process_supervision::{Policy, Supervisor};
#[cfg(target_os = "linux")]
use std::io::{self, Read, Write};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--fixture-child" {
        return Ok(());
    }
    if args.len() != 1 {
        return Err("fixed fixture only".into());
    }
    // Keep the supervisor alive until the test has observed its process identity.
    println!("ARDREC_SUPERVISION_FIXTURE_READY");
    io::stdout().flush()?;
    let mut signal = [0u8; 1];
    io::stdin().read_exact(&mut signal)?;
    if signal != [b'1'] {
        return Err("fixture handshake rejected".into());
    }
    let child = Command::new(std::env::current_exe()?)
        .arg("--fixture-child")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut supervisor = Supervisor::adopt(child, Policy::new(5000, 10).map_err(|_| "policy")?);
    supervisor.run()?;
    let observation = supervisor.clock_observation().ok_or("no terminal")??;
    println!("{}", observation.document());
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux fixture required");
    std::process::exit(2);
}
