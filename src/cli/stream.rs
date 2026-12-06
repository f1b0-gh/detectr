//! Local checkpoint output; acceptance and durable custody remain with the host.
use super::CliError;
use detectr::contracts::codec::{decode, encode, read, write_stdout};
use detectr::{Error, Package, StreamCheckpoint, Violation, run_stream};
use std::{fs::OpenOptions, io::Write, path::Path};

pub(super) fn run(args: &[String]) -> Result<bool, CliError> {
    if args.first().is_none_or(|command| command != "stream")
        || !args.iter().any(|arg| arg == "--checkpoint-out")
    {
        return Ok(false);
    }
    let [_, package_path, task_path, rest @ ..] = args else {
        return Err(Error::Contract(Violation::Arguments).into());
    };
    let (previous, output) = match rest {
        [flag, output] if flag == "--checkpoint-out" => (None, output),
        [checkpoint, accepted, flag, output] if flag == "--checkpoint-out" => {
            (Some((checkpoint, accepted)), output)
        }
        _ => return Err(Error::Contract(Violation::Arguments).into()),
    };
    let package = Package::admit(&read(Path::new(package_path))?)?;
    let task = decode(&read(Path::new(task_path))?)?;
    let predecessor = previous
        .map(|(path, accepted)| StreamCheckpoint::restore(&read(Path::new(path))?, accepted))
        .transpose()?;
    let result = run_stream(&package, &task, predecessor.as_ref())?;
    write_checkpoint(&result, Path::new(output))?;
    Ok(true)
}

pub(super) fn write_checkpoint(
    result: &detectr::StreamResult,
    path: &Path,
) -> Result<(), CliError> {
    let checkpoint = encode(&result.checkpoint)?;
    // Encode the response before touching the destination, so a bounded-output
    // refusal cannot leave a file that appears successfully published.
    let response = serde_json::json!({
        "receipt": result.receipt,
        "checkpoint_artifact": {"sha256": result.checkpoint.pin(), "bytes": checkpoint.len()}
    });
    encode(&response)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(enrichr::Error::from)?;
    if let Err(error) = file.write_all(&checkpoint).and_then(|()| file.sync_all()) {
        // Do not unlink by path: a concurrent actor may have replaced it after
        // create_new. A failed proposal remains unaccepted; retry at a fresh path.
        return Err(enrichr::Error::from(error).into());
    }
    write_stdout(&response)?;
    Ok(())
}
