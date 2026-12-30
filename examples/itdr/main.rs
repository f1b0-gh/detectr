//! Run the cloud withdrawal projection separately from the detection worker.
mod projection;
use detectr::contracts::codec::{read, write_stdout};
use detectr::{Error, Violation};
use std::path::Path;

fn main() -> Result<(), Error> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [tenant, endpoint, receipt, pin, path] = args.as_slice() else {
        return Err(Error::Contract(Violation::Arguments));
    };
    let batch = projection::project(&read(Path::new(path))?, pin, tenant, endpoint, receipt)?;
    Ok(write_stdout(&batch)?)
}
