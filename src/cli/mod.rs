use detectr::contracts::codec::{decode, digest, read, write_stdout};
use detectr::{
    AnalystGuide, Batch, Error, IocPackage, Package, ProjectionPlan, RetainedNormalizedInput,
    StreamCheckpoint, Violation, evaluate, match_iocs, project_events, run_stream,
};
mod advice;
mod decision;
mod sequence;
mod stream;
#[cfg(feature = "authoring")]
mod tooling;
#[cfg(feature = "sql")]
use detectr::plan_sql;
use std::{io::Write, path::Path};

pub(super) fn run(args: &[String]) -> Result<(), CliError> {
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        std::io::stdout()
            .lock()
            .write_all(format!("{}\n", help()).as_bytes())
            .map_err(enrichr::Error::from)?;
        return Ok(());
    }
    if matches!(args, [command] if command == "capabilities") {
        write_stdout(&detectr::inspection::capabilities())?;
        return Ok(());
    }
    if let [command, path] = args
        && command == "inspect"
    {
        write_stdout(&detectr::inspection::inspect_package(&read(Path::new(
            path,
        ))?)?)?;
        return Ok(());
    }
    if let [command, tenant, endpoint, receipt, pin, path] = args
        && command == "itdr-batch"
    {
        write_stdout(&detectr::itdr::project(
            &read(Path::new(path))?,
            pin,
            tenant,
            endpoint,
            receipt,
        )?)?;
        return Ok(());
    }
    if let [command, receipt, pin, batch] = args
        && command == "finding-publications"
    {
        let rows = detectr::finding_publications(
            &read(Path::new(receipt))?,
            pin,
            &decode(&read(Path::new(batch))?)?,
        )?;
        return write_publications(&rows);
    }
    if args.first().is_some_and(|command| command == "decide") {
        return decision::run(args);
    }
    if let [command, package] = args
        && let Some(mode) = sequence::Mode::parse(command)
    {
        return sequence::run(mode, Path::new(package));
    }
    if advice::run(args)? {
        return Ok(());
    }
    if stream::run(args)? {
        return Ok(());
    }
    if let Some(command) = args.first() {
        let feature = match command.as_str() {
            "plan-sql" if !cfg!(feature = "sql") => Some("sql"),
            "match-ursus" if !cfg!(feature = "ursus") => Some("ursus"),
            "check" | "build" | "qualify" | "qualify-runtime" | "runtime-inventory"
                if !cfg!(feature = "authoring") =>
            {
                Some("authoring")
            }
            _ => None,
        };
        if let Some(feature) = feature {
            return Err(CliError::Disabled {
                command: command.clone(),
                feature,
            });
        }
    }
    #[cfg(feature = "authoring")]
    if tooling::run(args)? {
        return Ok(());
    }
    #[cfg(feature = "ursus")]
    if args.first().is_some_and(|command| command == "match-ursus") {
        let [_, package, source, pin, parquet, runner] = args else {
            return Err(Error::Contract(Violation::Arguments).into());
        };
        let package = Package::admit(&read(Path::new(package))?)?;
        write_stdout(&detectr::ursus::match_snapshot(
            &package,
            &read(Path::new(source))?,
            pin,
            Path::new(parquet),
            Path::new(runner),
        )?)?;
        return Ok(());
    }

    if let [command, input] = args
        && command == "spec-observe"
    {
        let output = detectr::encode_specification_case(&read(Path::new(input))?)?;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&output).map_err(enrichr::Error::from)?;
        stdout.write_all(b"\n").map_err(enrichr::Error::from)?;
        return Ok(());
    }
    if args
        .first()
        .is_some_and(|s| matches!(s.as_str(), "guide-index" | "guide" | "guide-reference"))
    {
        return guide_command(args).map_err(Into::into);
    }
    if let [command, package, task, checkpoint, accepted_sha256] = args {
        if command == "project" {
            let plan = ProjectionPlan::admit(&read(Path::new(package))?)?;
            let input = RetainedNormalizedInput::admit(&read(Path::new(task))?, checkpoint)?;
            let evaluated_at = accepted_sha256
                .parse::<u64>()
                .map_err(|_| Error::Contract(Violation::Arguments))?;
            write_stdout(&project_events(&plan, &input, evaluated_at)?)?;
            return Ok(());
        }
        if command != "stream" {
            return Err(Error::Contract(Violation::Arguments).into());
        }
        let package = Package::admit(&read(Path::new(package))?)?;
        let task = decode(&read(Path::new(task))?)?;
        let checkpoint = StreamCheckpoint::restore(&read(Path::new(checkpoint))?, accepted_sha256)?;
        write_stdout(&run_stream(&package, &task, Some(&checkpoint))?)?;
        return Ok(());
    }
    if let [command, package, snapshot, batch] = args {
        if command != "match-iocs" {
            return Err(Error::Contract(Violation::Arguments).into());
        }
        let package = IocPackage::admit(&read(Path::new(package))?)?;
        write_stdout(&match_iocs(
            &package,
            &decode(&read(Path::new(snapshot))?)?,
            &decode(&read(Path::new(batch))?)?,
        )?)?;
        return Ok(());
    }
    let [command, package, input] = args else {
        return Err(Error::Contract(Violation::Arguments).into());
    };
    let package = Package::admit(&read(Path::new(package))?)?;
    let input = read(Path::new(input))?;
    match command.as_str() {
        "match" => {
            let batch: Batch = decode(&input)?;
            write_stdout(&evaluate(&package, &batch)?)?;
        }
        #[cfg(feature = "sql")]
        "plan-sql" => write_stdout(&plan_sql(&package, &decode(&input)?)?)?,
        "stream" => write_stdout(&run_stream(&package, &decode(&input)?, None)?)?,
        _ => return Err(Error::Contract(Violation::Arguments).into()),
    }
    Ok(())
}

// A full native receipt can expand beyond the single-artifact codec ceiling.
// All rows have been validated before opening stdout. The native task ceiling
// bounds row count. The closed fields, text and class limits bound each row.
fn write_publications(rows: &[serde_json::Value]) -> Result<(), CliError> {
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    serde_json::to_writer(&mut out, rows).map_err(enrichr::Error::from)?;
    out.write_all(b"\n").map_err(enrichr::Error::from)?;
    out.flush().map_err(enrichr::Error::from)?;
    Ok(())
}

fn guide_command(args: &[String]) -> Result<(), Error> {
    let [command, package_path, rule_id, guide_path, rest @ ..] = args else {
        return Err(Error::Contract(Violation::Arguments));
    };
    if !matches!(
        (command.as_str(), rest.len()),
        ("guide-index" | "guide", 0) | ("guide-reference", 2)
    ) {
        return Err(Error::Contract(Violation::Arguments));
    }
    let package = Package::admit(&read(Path::new(package_path))?)?;
    let bytes = read(Path::new(guide_path))?;
    let pin = digest(&bytes);
    let attachment = package
        .guidance()
        .iter()
        .find(|binding| binding.rule_id == *rule_id && binding.guide_sha256 == pin)
        .ok_or(Error::Contract(Violation::Guidance))?;
    let guide = AnalystGuide::admit(&bytes, &attachment.guide_sha256)?;
    let bound = guide.bind(&package, rule_id)?;
    match command.as_str() {
        "guide-index" => write_stdout(&bound.index())?,
        "guide" => write_stdout(
            &serde_json::json!({"index":bound.index(),"skill_markdown":bound.skill_markdown()?}),
        )?,
        "guide-reference" => {
            let [id, path] = rest else {
                return Err(Error::Contract(Violation::Arguments));
            };
            let bytes = read(Path::new(path))?;
            write_stdout(&bound.reference(id, &bytes)?)?;
        }
        _ => return Err(Error::Contract(Violation::Arguments)),
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub(super) enum CliError {
    #[error(transparent)]
    Worker(#[from] detectr::Error),
    #[error(transparent)]
    Advice(#[from] detectr::advice::AdviceError),
    #[error(transparent)]
    Artifact(#[from] enrichr::Error),
    #[error("command {command} requires disabled feature {feature}")]
    Disabled {
        command: String,
        feature: &'static str,
    },
}
pub(super) fn help() -> String {
    let mut lines = vec![
        "usage: detectr [--json-errors] COMMAND ...",
        "       detectr capabilities",
        "       detectr advice-prepare-receipt --config CONFIG CONFIG_SHA [PROFILE PROFILE_SHA RECEIPT RECEIPT_SHA BATCH CONTEXT CONTEXT_SHA [V1_ESTIMATORS]]",
        "       detectr advice-prepare --config CONFIG CONFIG_SHA [PROFILE PROFILE_SHA PACKAGE BATCH CONTEXT CONTEXT_SHA [V1_ESTIMATORS]]",
        "       detectr advice-prepare PROFILE PROFILE_SHA PACKAGE BATCH CONTEXT CONTEXT_SHA ESTIMATORS",
        "       detectr advice-wire PROFILE PROFILE_SHA REQUEST REQUEST_SHA",
        "       detectr itdr-batch TENANT ENDPOINT RECEIPT_SHA INPUT_SHA INPUT",
        "       detectr finding-publications RECEIPT RECEIPT_SHA BATCH",
        "       detectr advice-publications PROFILE PROFILE_SHA REQUEST REQUEST_SHA RESPONSE RESPONSE_SHA",
        "       detectr advice-check PROFILE PROFILE_SHA REQUEST REQUEST_SHA RESPONSE RESPONSE_SHA",
        "       detectr advice-unavailable PROFILE PROFILE_SHA REQUEST REQUEST_SHA REASON",
        "       detectr inspect PACKAGE",
        "       detectr match PACKAGE BATCH",
        "       detectr match-sequence|stream-sequence PACKAGE < REQUESTS.jsonl",
        "       detectr decide PACKAGE BATCH RULE_ID EVENT_ID POLICY POLICY_SHA [SNAPSHOT SNAPSHOT_SHA]...",
        "       detectr match-iocs PACKAGE SNAPSHOT BATCH",
        "       detectr stream PACKAGE TASK [CHECKPOINT ACCEPTED_SHA256] [--checkpoint-out FILE]",
        "       detectr project PLAN INPUT ACCEPTED_SHA256 EVALUATED_AT",
        "       detectr spec-observe INPUT",
        "       detectr guide-index|guide PACKAGE RULE GUIDE",
        "       detectr guide-reference PACKAGE RULE GUIDE REFERENCE_ID FILE",
    ];
    if cfg!(feature = "sql") {
        lines.push("       detectr plan-sql PACKAGE SOURCE");
    }
    if cfg!(feature = "ursus") {
        lines.push("       detectr match-ursus PACKAGE SOURCE SOURCE_SHA PARQUET RUNNER");
    }
    if cfg!(feature = "authoring") {
        lines.extend(["       detectr check SOURCE [--lo-spec EXECUTABLE]", "       detectr build SOURCE OUTPUT [--lo-spec EXECUTABLE]", "       detectr qualify BUILT ACCEPTED_BUILD_SHA256 REPORT ACCEPTED_REPORT_SHA256", "       detectr runtime-inventory SPECS", "       detectr qualify-runtime SPECS ACCEPTED_SPEC_SHA256 REPORT ACCEPTED_REPORT_SHA256"]);
    }
    lines.join("\n")
}

impl CliError {
    pub(super) fn diagnostic(&self) -> detectr::diagnostics::Diagnostic {
        match self {
            Self::Worker(e) => e.diagnostic(),
            Self::Advice(e) => detectr::diagnostics::Diagnostic::from_error(e),
            Self::Artifact(e) => detectr::diagnostics::Diagnostic::from_error(e),
            Self::Disabled { feature, .. } => detectr::diagnostics::Diagnostic::new(
                "command.feature_disabled",
                "command requires a feature absent from this build",
                Some(feature),
            ),
        }
    }
}
