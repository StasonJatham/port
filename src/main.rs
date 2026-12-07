mod cli;
#[cfg(feature = "full")]
mod full;
#[cfg(all(target_os = "macos", not(feature = "full")))]
mod lean;

use std::io;
use std::process::ExitCode;

#[cfg(feature = "full")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    finish(full::command(&args).await)
}

#[cfg(all(target_os = "macos", not(feature = "full")))]
fn main() -> ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    finish(lean::command(&args))
}

#[cfg(all(not(target_os = "macos"), not(feature = "full")))]
compile_error!(
    "The discovery-only build requires macOS. Build with the full feature on other systems."
);

fn finish(result: io::Result<ExitCode>) -> ExitCode {
    match result {
        Ok(code) => code,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("port: {err}");
            ExitCode::FAILURE
        }
    }
}
