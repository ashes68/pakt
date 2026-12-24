mod signal_handler;

use pakt_cli::cli;
use pakt_engine::CancelToken;

fn main() {
    // First Ctrl+C cancels at engine brick/stripe/chunk boundaries (exit 130);
    // a second Ctrl+C exits immediately with code 130.
    let cancel = CancelToken::new();
    let _ = signal_handler::install(cancel.clone());
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(err) = cli::run_with_cancel(&args, &cancel) {
        eprintln!("pakt: {err}");
        std::process::exit(err.exit_code);
    }
}
