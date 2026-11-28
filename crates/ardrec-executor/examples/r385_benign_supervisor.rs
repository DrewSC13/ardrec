//! R385: fixed local fixture using the native P9 supervisor; no service dispatch.
use ardrec_executor::p9_process_supervision::{Outcome, Policy, Supervisor};
use serde_json::json;
use std::error::Error;
use std::io::{self, Read};
use std::process::{Command, Stdio};

const OUT: &str = "ARDREC_RUST_BENIGN_OK\n";
const ERR: &str = "ARDREC_RUST_BENIGN_TRACE\n";

fn permitted(input: &[u8]) -> bool {
    input == b"RUN\n"
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--fixed-child" {
        print!("{OUT}");
        eprint!("{ERR}");
        return Ok(());
    }
    if args.len() != 1 {
        return Err("fixed fixture only".into());
    }
    let mut gate = Vec::new();
    io::stdin().take(5).read_to_end(&mut gate)?;
    if !permitted(&gate) {
        return Err("missing fixed start signal".into());
    }
    let policy = Policy::new(3000, 10).map_err(|_| "invalid fixed policy")?;
    let mut child = Command::new(std::env::current_exe()?)
        .arg("--fixed-child")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    // Adopt before any fallible validation so Drop retains leader ownership.
    let mut supervisor = Supervisor::adopt(child, policy);
    let stdout = stdout.ok_or("missing child stdout")?;
    let stderr = stderr.ok_or("missing child stderr")?;
    let outcome = supervisor.run()?;
    if outcome
        != (Outcome::Exited {
            code: Some(0),
            success: true,
        })
    {
        return Err("fixed child did not exit successfully".into());
    }
    let mut out = Vec::new();
    let mut err = Vec::new();
    stdout.take(129).read_to_end(&mut out)?;
    stderr.take(129).read_to_end(&mut err)?;
    if out != OUT.as_bytes() || err != ERR.as_bytes() {
        return Err("fixed child output mismatch".into());
    }
    println!(
        "{}",
        json!({"schema":"ARDREC-R385-RUST-FIXTURE-v1", "child_pid":pid,
               "child_stdout":String::from_utf8(out)?, "child_stderr":String::from_utf8(err)?,
               "exit_code":0, "leader_reaped":true, "p8":"NO-GO"})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::permitted;

    #[test]
    fn exact_fixed_start_only() {
        assert!(permitted(b"RUN\n"));
        for value in [b"".as_slice(), b"RUN", b"RUN\nX", b"OTHER\n"] {
            assert!(!permitted(value));
        }
    }
}
