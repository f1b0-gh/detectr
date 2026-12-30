mod cli;
use std::process::ExitCode;
fn main() -> ExitCode {
    // Keep an overflow argument so excess input always fails command admission.
    const MAX_DECIDE_ARGS: usize = 7 + 2 * detectr::limits::EVIDENCE_SOURCES;
    let mut args: Vec<_> = std::env::args_os()
        .skip(1)
        .take(MAX_DECIDE_ARGS + 2)
        .collect();
    let json_errors = args.first().is_some_and(|s| s == "--json-errors");
    if json_errors {
        args.remove(0);
    }
    let args: Result<Vec<_>, _> = args
        .into_iter()
        .map(|s| {
            s.into_string().map_err(|_| {
                cli::CliError::from(detectr::Error::Contract(detectr::Violation::Arguments))
            })
        })
        .collect();
    match args.and_then(|args| cli::run(&args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if json_errors {
                if let Ok(bytes) = detectr::contracts::codec::encode(&error.diagnostic()) {
                    use std::io::Write;
                    let mut stderr = std::io::stderr().lock();
                    let _ = stderr.write_all(&bytes);
                    let _ = stderr.write_all(b"\n");
                }
                return ExitCode::FAILURE;
            }
            use std::error::Error as _;
            eprintln!("detectr: {error}");
            let mut source = error.source();
            for _ in 0..8 {
                let Some(cause) = source else {
                    break;
                };
                eprintln!("  caused by: {cause}");
                source = cause.source();
            }
            eprintln!("{}", cli::help());
            ExitCode::FAILURE
        }
    }
}
