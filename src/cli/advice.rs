use super::CliError;
use detectr::contracts::codec::{decode, read, write_stdout};
use detectr::{
    Batch, Error, Package, Violation,
    advice::{AdviceConfig, AdviceRequest, ModelProfile, RetainedMatches, UnavailableReason},
};
use std::path::Path;

pub(super) fn run(args: &[String]) -> Result<bool, CliError> {
    let Some(command) = args.first().filter(|s| s.starts_with("advice-")) else {
        return Ok(false);
    };
    let from_receipt = command == "advice-prepare-receipt";
    if from_receipt
        || (command == "advice-prepare" && args.get(1).is_some_and(|flag| flag == "--config"))
    {
        let [_, flag, config, config_pin, rest @ ..] = args else {
            return Err(Error::Contract(Violation::Arguments).into());
        };
        if flag != "--config" {
            return Err(Error::Contract(Violation::Arguments).into());
        }
        let config = AdviceConfig::admit(&read(Path::new(config))?, config_pin)?;
        let expected =
            if from_receipt { 8 } else { 7 } - usize::from(config.num_estimators().is_some());
        if !rest.is_empty() && rest.len() != expected {
            return Err(Error::Contract(Violation::Arguments).into());
        }
        let result = config.prepare(|| {
            let [profile, profile_pin, rest @ ..] = rest else {
                return Err(Error::Contract(Violation::Arguments).into());
            };
            let profile = ModelProfile::admit(&read(Path::new(profile))?, profile_pin)?;
            let (rest, positional_estimators) = if config.num_estimators().is_some() {
                (rest, None)
            } else {
                let (estimators, rest) = rest
                    .split_last()
                    .ok_or(Error::Contract(Violation::Arguments))?;
                (rest, Some(estimators))
            };
            let (input, receipt_pin, batch, context, context_pin) = match (from_receipt, rest) {
                (false, [input, batch, context, context_pin]) => {
                    (input, None, batch, context, context_pin)
                }
                (true, [input, pin, batch, context, context_pin]) => {
                    (input, Some(pin), batch, context, context_pin)
                }
                _ => return Err(Error::Contract(Violation::Arguments).into()),
            };
            let batch: Batch = decode(&read(Path::new(batch))?)?;
            let estimators = match (config.num_estimators(), positional_estimators) {
                (Some(n), None) => n,
                (None, Some(value)) => value
                    .parse::<u8>()
                    .map_err(|_| Error::Contract(Violation::Arguments))?,
                _ => return Err(Error::Contract(Violation::Arguments).into()),
            };
            let context = read(Path::new(context))?;
            match receipt_pin {
                Some(pin) => AdviceRequest::prepare_from_receipt(
                    &profile,
                    &RetainedMatches::admit(&read(Path::new(input))?, pin, &batch)?,
                    &batch,
                    &context,
                    context_pin,
                    estimators,
                ),
                None => AdviceRequest::prepare(
                    &profile,
                    &Package::admit(&read(Path::new(input))?)?,
                    &batch,
                    &context,
                    context_pin,
                    estimators,
                ),
            }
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
        ("advice-publications", [request, request_pin, response, response_pin]) => {
            let request = AdviceRequest::admit(&read(Path::new(request))?, request_pin, &profile)?;
            super::write_publications(
                &request.advice_publications(&read(Path::new(response))?, response_pin)?,
            )?;
        }
        ("advice-check", [request, request_pin, response, response_pin]) => {
            let request = AdviceRequest::admit(&read(Path::new(request))?, request_pin, &profile)?;
            write_stdout(&request.check_response(&read(Path::new(response))?, response_pin)?)?;
        }
        ("advice-unavailable", [request, request_pin, reason]) => {
            let reason: UnavailableReason = decode(&detectr::contracts::codec::encode(reason)?)?;
            write_stdout(
                &AdviceRequest::admit(&read(Path::new(request))?, request_pin, &profile)?
                    .unavailable(reason)?,
            )?;
        }
        _ => return Err(Error::Contract(Violation::Arguments).into()),
    }
    Ok(true)
}
