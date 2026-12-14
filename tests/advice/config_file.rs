use super::*;

#[test]
fn config_file_estimators_reach_prepared_and_retained_receipt_wire() -> Result {
    for command in ["advice-prepare", "advice-prepare-receipt"] {
        let c = Case::new()?;
        let package = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/sigma-package.json");
        let matched = c.run(&["match", package, "batch"])?;
        assert!(matched.status.success());
        fs::write(c.dir.join("receipt"), matched.stdout)?;
        let mut previous = None;
        for estimators in [1, 7, 32] {
            c.put("config", &json!({"format":"detectr.advice-config/2","enabled":true,"num_estimators":estimators}))?;
            let config_pin = c.pin("config")?;
            let profile_pin = c.pin("profile")?;
            let context_pin = c.pin("context")?;
            let receipt_pin = c.pin("receipt")?;
            let mut args = vec![
                command,
                "--config",
                "config",
                &config_pin,
                "profile",
                &profile_pin,
            ];
            if command == "advice-prepare" {
                args.push(package);
            } else {
                args.extend(["receipt", &receipt_pin]);
            }
            args.extend(["batch", "context", &context_pin]);
            let output = c.run(&args)?;
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let preparation: Value = serde_json::from_slice(&output.stdout)?;
            assert_eq!(preparation["config_sha256"], config_pin);
            assert_eq!(preparation["request"]["num_estimators"], estimators);
            c.put("request", &preparation["request"])?;
            let request_pin = c.pin("request")?;
            assert_ne!(previous.as_ref(), Some(&request_pin));
            previous = Some(request_pin.clone());
            let wire = c.run(&[
                "advice-wire",
                "profile",
                &profile_pin,
                "request",
                &request_pin,
            ])?;
            assert!(wire.status.success());
            let body: Value = serde_json::from_slice(&wire.stdout)?;
            assert_eq!(body["payload"]["num_estimators"], estimators);
            assert_eq!(body["request_sha256"], request_pin);
            assert_eq!(body["execution_authorized"], false);
            args.push("4");
            let conflict = c.run(&args)?;
            assert!(!conflict.status.success());
            assert!(conflict.stdout.is_empty());
        }
    }
    Ok(())
}

#[test]
fn config_file_preparation_checks_callback_estimator_choice() -> Result {
    use detectr::advice::{AdviceConfig, AdviceError, AdviceRequest, ModelProfile, Violation};
    let c = Case::new()?;
    c.request()?;
    let profile = ModelProfile::admit(&fs::read(c.dir.join("profile"))?, &c.pin("profile")?)?;
    for configured in [1, 7] {
        let raw = enrichr::encode(
            &json!({"format":"detectr.advice-config/2","enabled":true,"num_estimators":configured}),
        )?;
        let config = AdviceConfig::admit(&raw, &enrichr::digest(&raw))?;
        let result = config.prepare(|| {
            AdviceRequest::admit(
                &fs::read(c.dir.join("request")).map_err(enrichr::Error::from)?,
                &c.pin("request").map_err(enrichr::Error::from)?,
                &profile,
            )
        });
        if configured == 1 {
            assert!(result?.request().is_some());
        } else {
            assert!(matches!(
                result,
                Err(AdviceError::Contract(Violation::Config))
            ));
        }
    }
    Ok(())
}

#[test]
fn config_file_rejects_missing_null_unknown_duplicate_and_out_of_range_settings() -> Result {
    use detectr::advice::AdviceConfig;
    for raw in [
        r#"{"format":"detectr.advice-config/2","enabled":true}"#,
        r#"{"format":"detectr.advice-config/2","enabled":true,"num_estimators":null}"#,
        r#"{"format":"detectr.advice-config/2","enabled":true,"num_estimators":true}"#,
        r#"{"format":"detectr.advice-config/2","enabled":true,"num_estimators":0}"#,
        r#"{"format":"detectr.advice-config/2","enabled":false,"num_estimators":33}"#,
        r#"{"format":"detectr.advice-config/2","enabled":true,"num_estimators":4,"extra":1}"#,
        r#"{"format":"detectr.advice-config/2","enabled":true,"num_estimators":4,"num_estimators":7}"#,
        r#"{"format":"detectr.advice-config/1","enabled":true,"num_estimators":4}"#,
    ] {
        assert!(
            AdviceConfig::admit(raw.as_bytes(), &enrichr::digest(raw.as_bytes())).is_err(),
            "{raw}"
        );
    }
    Ok(())
}

#[test]
fn config_file_disabled_is_lazy_and_zero_candidates_need_no_inference() -> Result {
    use detectr::advice::{AdviceConfig, AdviceError, Violation};
    let c = Case::new()?;
    let raw = enrichr::encode(
        &json!({"format":"detectr.advice-config/2","enabled":false,"num_estimators":4}),
    )?;
    let config = AdviceConfig::admit(&raw, &enrichr::digest(&raw))?;
    let invoked = std::cell::Cell::new(false);
    assert!(
        config
            .prepare(|| {
                invoked.set(true);
                Err(AdviceError::Contract(Violation::Request))
            })?
            .request()
            .is_none()
    );
    assert!(!invoked.get());
    fs::write(c.dir.join("config"), &raw)?;
    for command in ["advice-prepare", "advice-prepare-receipt"] {
        let output = c.run(&[command, "--config", "config", &c.pin("config")?])?;
        assert!(output.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout)?["outcome"],
            "disabled"
        );
    }
    for command in ["advice-prepare", "advice-prepare-receipt"] {
        let pin = c.pin("config")?;
        let mut args = vec![
            command,
            "--config",
            "config",
            &pin,
            "missing-profile",
            "bad-pin",
            "missing-source",
        ];
        if command == "advice-prepare-receipt" {
            args.push("bad-receipt-pin");
        }
        args.extend(["missing-batch", "missing-context", "bad-context-pin"]);
        let out = c.run(&args)?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout)?["outcome"],
            "disabled"
        );
        args.push("4");
        let out = c.run(&args)?;
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
    }
    c.put(
        "config",
        &json!({"format":"detectr.advice-config/2","enabled":true,"num_estimators":4}),
    )?;
    let mut batch: Value = serde_json::from_slice(&fs::read(c.dir.join("batch"))?)?;
    batch["events"] = json!([]);
    c.put("batch", &batch)?;
    let output = c.run(&[
        "advice-prepare",
        "--config",
        "config",
        &c.pin("config")?,
        "profile",
        &c.pin("profile")?,
        concat!(env!("CARGO_MANIFEST_DIR"), "/examples/sigma-package.json"),
        "batch",
        "context",
        &c.pin("context")?,
    ])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let preparation: Value = serde_json::from_slice(&output.stdout)?;
    c.put("request", &preparation["request"])?;
    let wire = c.run(&[
        "advice-wire",
        "profile",
        &c.pin("profile")?,
        "request",
        &c.pin("request")?,
    ])?;
    assert!(wire.status.success());
    let wire: Value = serde_json::from_slice(&wire.stdout)?;
    assert_eq!(wire["outcome"], "no_candidates");
    assert!(wire["payload"].is_null());
    Ok(())
}
