//! Finite publication preparation. Pipelinr owns remote writes and recovery.
use detectr::contracts::codec::{encode, read};
use detectr::publication::{StorageError, TableContract, read_batch};
use std::io::Write;
use std::{path::Path, process::ExitCode};
fn output(value: &impl serde::Serialize) -> Result<(), StorageError> {
    // No delimiter outside the bounded encoded artifact.
    std::io::stdout().lock().write_all(&encode(value)?)?;
    Ok(())
}
fn run() -> Result<(), StorageError> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [command, profile] if command == "compile" => {
            output(&TableContract::compile(&read(Path::new(profile))?, None)?)?
        }
        [command, profile, layout, pin] if command == "compile" => {
            output(&TableContract::compile(
                &read(Path::new(profile))?,
                Some((&read(Path::new(layout))?, pin)),
            )?)?
        }
        [batch, destination] => output(
            &TableContract::admit(&read(Path::new(destination))?)?
                .plan(read_batch(Path::new(batch))?)?,
        )?,
        _ => return Err(StorageError::Contract),
    }
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!(
                "publication-plan: {e}\nusage: publication-plan BATCH DESTINATION\n       publication-plan compile PROFILE [LAYOUT ACCEPTED_LAYOUT_SHA256]"
            );
            ExitCode::FAILURE
        }
    }
}
