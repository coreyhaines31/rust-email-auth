//! The `rust-email-auth` binary: see [`email_auth::cli`].

use std::process::ExitCode;

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let resolv_conf = || std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let code = email_auth::cli::run(&argv, &resolv_conf, &mut std::io::stdout().lock(), &mut std::io::stderr());
    ExitCode::from(code)
}
