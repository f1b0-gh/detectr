use detectr::Error;
use detectr::contracts::codec::{digest, read, write_stdout};
use std::path::Path;
pub(super) fn run(args: &[String]) -> Result<bool, Error> {
    if let [command, source, rest @ ..] = args
        && command == "check"
    {
        let checker = match rest {
            [] => None,
            [option, path] if option == "--lo-spec" => Some(Path::new(path)),
            _ => return Err(Error::Contract(detectr::Violation::Arguments)),
        };
        write_stdout(&detectr::check_package(Path::new(source), checker)?)?;
        return Ok(true);
    }
    if let [command, specs] = args
        && command == "runtime-inventory"
    {
        write_stdout(&detectr::runtime_specification_inventory(Path::new(specs))?)?;
        return Ok(true);
    }
    if let [
        command,
        specs,
        accepted_specs_sha256,
        report,
        accepted_report_sha256,
    ] = args
        && command == "qualify-runtime"
    {
        write_stdout(&detectr::qualify_runtime(
            Path::new(specs),
            accepted_specs_sha256,
            &read(Path::new(report))?,
            accepted_report_sha256,
        )?)?;
        return Ok(true);
    }
    if let [
        command,
        built,
        accepted_build_sha256,
        report,
        accepted_sha256,
    ] = args
        && command == "qualify"
    {
        write_stdout(&detectr::qualify_package(
            Path::new(built),
            accepted_build_sha256,
            &read(Path::new(report))?,
            accepted_sha256,
        )?)?;
        return Ok(true);
    }
    if let [command, source, output, option, checker] = args
        && command == "build"
        && option == "--lo-spec"
    {
        detectr::build_package_with_specs(
            Path::new(source),
            Path::new(output),
            Some(Path::new(checker)),
        )?;
        write_build_result(output)?;
        return Ok(true);
    }
    if let [command, source, output] = args
        && command == "build"
    {
        detectr::build_package(Path::new(source), Path::new(output))?;
        write_build_result(output)?;
        return Ok(true);
    }
    Ok(false)
}

fn write_build_result(output: &str) -> Result<(), Error> {
    let lock = read(&Path::new(output).join("package.lock"))?;
    write_stdout(
        &serde_json::json!({"format":"detectr.build-result/1", "output":output, "package_lock_sha256":digest(&lock)}),
    )?;
    Ok(())
}
