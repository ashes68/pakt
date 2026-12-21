use pakt_cli::cli;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(err) = cli::run(&args) {
        eprintln!("pakt: {err}");
        std::process::exit(err.exit_code);
    }
}
