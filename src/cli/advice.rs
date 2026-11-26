use super::CliError;
use detectr::{
    Batch, Error, Package, Violation,
    advice::{AdviceConfig, AdviceRequest, ModelProfile, UnavailableReason},
};
use enrichr::{decode, read, write_stdout};
use std::path::Path;

pub(super) fn run(args: &[String]) -> Result<bool, CliError> {
    let Some(command) = args.first().filter(|s| s.starts_with("advice-")) else {
        return Ok(false);
    };
    if command == "advice-prepare" && args.get(1).is_some_and(|flag| flag == "--config") {
        let [_, _, config, config_pin, rest @ ..] = args else {
            return Err(Error::Contract(Violation::Arguments).into());
        };
        if !matches!(rest.len(), 0 | 7) {
            return Err(Error::Contract(Violation::Arguments).into());
        }
        let config = AdviceConfig::admit(&read(Path::new(config))?, config_pin)?;
        let result = config.prepare(|| {
            let [
                profile,
                profile_pin,
                package,
                batch,
                context,
                context_pin,
                estimators,
            ] = rest
            else {
                return Err(Error::Contract(Violation::Arguments).into());
            };
            let profile = ModelProfile::admit(&read(Path::new(profile))?, profile_pin)?;
            let package = Package::admit(&read(Path::new(package))?)?;
            let batch: Batch = decode(&read(Path::new(batch))?)?;
            let estimators = estimators
                .parse::<u8>()
                .map_err(|_| Error::Contract(Violation::Arguments))?;
            AdviceRequest::prepare(
                &profile,
                &package,
                &batch,
                &read(Path::new(context))?,
                context_pin,
                estimators,
            )
        })?;
        write_stdout(&result)?;
        return Ok(true);
    }
    let [_, profile, profile_pin, rest @ ..] = args else {
        return Err(Error::Contract(Violation::Arguments).into());
    };
    let profile = ModelProfile::admit(&read(Path::new(profile))?, profile_pin)?;
    match (command.as_str(), rest) {
        ("advice-prepare", [package, batch, context, context_pin, estimators]) => {
            let package = Package::admit(&read(Path::new(package))?)?;
            let batch: Batch = decode(&read(Path::new(batch))?)?;
            let estimators = estimators
                .parse::<u8>()
                .map_err(|_| Error::Contract(Violation::Arguments))?;
            write_stdout(&AdviceRequest::prepare(
                &profile,
                &package,
                &batch,
                &read(Path::new(context))?,
                context_pin,
                estimators,
            )?)?;
        }
        ("advice-wire", [request, request_pin]) => {
            write_stdout(
                &AdviceRequest::admit(&read(Path::new(request))?, request_pin, &profile)?.wire()?,
            )?;
        }
        ("advice-check", [request, request_pin, response, response_pin]) => {
            let request = AdviceRequest::admit(&read(Path::new(request))?, request_pin, &profile)?;
            write_stdout(&request.check_response(&read(Path::new(response))?, response_pin)?)?;
        }
        ("advice-unavailable", [request, request_pin, reason]) => {
            let reason: UnavailableReason = decode(&enrichr::encode(reason)?)?;
            write_stdout(
                &AdviceRequest::admit(&read(Path::new(request))?, request_pin, &profile)?
                    .unavailable(reason)?,
            )?;
        }
        _ => return Err(Error::Contract(Violation::Arguments).into()),
    }
    Ok(true)
}
