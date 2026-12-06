use super::CliError;
use detectr::contracts::codec::{decode, read, write_stdout};
use detectr::{Error, Package, StreamCheckpoint, StreamEvaluator, Violation, evaluate};
use serde::Deserialize;
use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};

const MAX_REQUESTS: usize = 256;
const MAX_FRAME_BYTES: usize = 16 * 1024;

pub(super) enum Mode {
    Match,
    Stream,
}

impl Mode {
    pub(super) fn parse(command: &str) -> Option<Self> {
        match command {
            "match-sequence" => Some(Self::Match),
            "stream-sequence" => Some(Self::Stream),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    input: PathBuf,
    predecessor: Option<Predecessor>,
    checkpoint_out: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Predecessor {
    path: PathBuf,
    sha256: String,
}

pub(super) fn run(mode: Mode, package_path: &Path) -> Result<(), CliError> {
    let package = Package::admit(&read(package_path)?)?;
    let mut evaluator = StreamEvaluator::new(&package);
    let mut input = std::io::stdin().lock();
    let mut frame = Vec::new();
    for position in 0..=MAX_REQUESTS {
        frame.clear();
        let bytes = input
            .by_ref()
            .take(MAX_FRAME_BYTES as u64 + 1)
            .read_until(b'\n', &mut frame)
            .map_err(enrichr::Error::from)?;
        if bytes == 0 {
            return Ok(());
        }
        if position == MAX_REQUESTS || bytes > MAX_FRAME_BYTES {
            return Err(Error::Contract(Violation::Limit).into());
        }
        if frame.last() != Some(&b'\n') {
            return Err(Error::Contract(Violation::Arguments).into());
        }
        let request: Request = decode(&frame)?;
        match mode {
            Mode::Match => {
                if request.predecessor.is_some() || request.checkpoint_out.is_some() {
                    return Err(Error::Contract(Violation::Arguments).into());
                }
                write_stdout(&evaluate(&package, &decode(&read(&request.input)?)?)?)?;
            }
            Mode::Stream => {
                let task = decode(&read(&request.input)?)?;
                let checkpoint = request
                    .predecessor
                    .map(|p| StreamCheckpoint::restore(&read(&p.path)?, &p.sha256))
                    .transpose()?;
                let result = evaluator.run(&task, checkpoint.as_ref())?;
                if let Some(path) = request.checkpoint_out {
                    super::stream::write_checkpoint(&result, &path)?;
                } else {
                    write_stdout(&result)?;
                }
            }
        }
    }
    Ok(())
}
