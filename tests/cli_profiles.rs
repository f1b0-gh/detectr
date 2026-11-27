use std::{path::PathBuf, process::Command};
#[test]
fn help_reports_the_compiled_commands() -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_detectr"))
        .arg("--help")
        .output()?;
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout)?;
    assert!(help.contains("match-iocs"));
    assert!(help.contains("stream"));
    assert_eq!(help.contains("plan-sql"), cfg!(feature = "sql"));
    assert_eq!(
        help.contains("qualify-runtime"),
        cfg!(feature = "authoring")
    );
    Ok(())
}
#[test]
fn worker_commands_run_without_tooling() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for (command, package, input) in [
        ("match", "sigma-package.json", "sigma-batch.json"),
        ("stream", "stream-package.json", "stream-task.json"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_detectr"))
            .arg(command)
            .arg(root.join("examples").join(package))
            .arg(root.join("examples").join(input))
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: serde_json::Value = enrichr::decode(&output.stdout)?;
        assert!(value["format"].is_string() || value["receipt"]["format"].is_string());
    }
    Ok(())
}
#[test]
fn disabled_commands_refuse_before_opening_files() -> Result<(), Box<dyn std::error::Error>> {
    for (command, feature, enabled) in [
        ("plan-sql", "sql", cfg!(feature = "sql")),
        ("build", "authoring", cfg!(feature = "authoring")),
    ] {
        if enabled {
            continue;
        }
        let output = Command::new(env!("CARGO_BIN_EXE_detectr"))
            .args([command, "/missing/source", "/missing/output"])
            .output()?;
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr)?;
        assert!(error.contains(feature));
        assert!(error.contains("disabled"));
    }
    Ok(())
}
