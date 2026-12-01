//! Native wrapper avoids cmd.exe argument truncation without changing rustc flags.
use std::{env, process};
fn main() {
    let mut args = env::args_os().skip(1);
    let compiler = args.next().expect("cargo rustc argument");
    let mut command = process::Command::new(compiler);
    command.args(args);
    if env::var("CARGO_PKG_NAME").as_deref() == Ok("elara-os") {
        let guest = env::var("ELARA_GUEST_MANIFEST").expect("guest path");
        command.env("CARGO_MANIFEST_DIR", guest);
    }
    let status = command.status().expect("rustc process");
    process::exit(status.code().unwrap_or(1));
}
