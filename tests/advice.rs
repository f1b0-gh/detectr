//! Advice stays optional and cannot change deterministic matching.
mod support;
use serde_json::{Value, json};
use std::{
    fs,
    process::{Command, Output},
};
type Result = std::result::Result<(), Box<dyn std::error::Error>>;
struct Case {
    dir: support::OwnedDir,
}
impl Case {
    fn new() -> std::result::Result<Self, Box<dyn std::error::Error>> {
        let case = Self {
            dir: support::OwnedDir::new()?,
        };
        case.put("profile", &json!({"format":"detectr.model-profile/1","resource_server":"urn:gnap:rs:process-advice-test","model_revision":"process-advice-test-v1","device":"cuda","model_size":"large","recipe":"process_summary_v1","target":"label","classes":["benign","suspicious"],"fields":{"image":"Image","command_line":"CommandLine","user":"User","integrity":"IntegrityLevel"}}))?;
        case.put("batch", &json!({"format":"detectr.batch/1","tenant":"acme","evaluated_at":100,"events":[{"id":"current","at":90,"logsource":{"product":"windows","category":"process_creation"},"fields":{"CommandLine":"cmd /c whoami","Image":"C:\\Windows\\cmd.exe"}}]}))?;
        case.put("context", &json!({"format":"detectr.advice-context/1","tenant":"acme","profile_sha256":case.pin("profile")?,"rows":[{"event_id":"old-a","event_at":10,"known_at":20,"label":"benign","features":features()},{"event_id":"old-b","event_at":11,"known_at":21,"label":"suspicious","features":features()}]}))?;
        Ok(case)
    }
    fn put(&self, name: &str, value: &Value) -> Result {
        fs::write(self.dir.join(name), serde_json::to_vec(value)?)?;
        Ok(())
    }
    fn pin(&self, name: &str) -> std::io::Result<String> {
        Ok(enrichr::digest(&fs::read(self.dir.join(name))?))
    }
    fn run(&self, args: &[&str]) -> std::io::Result<Output> {
        Command::new(env!("CARGO_BIN_EXE_detectr"))
            .arg("--json-errors")
            .args(args)
            .current_dir(&self.dir.0)
            .output()
    }
    fn prepare(&self) -> std::result::Result<Output, Box<dyn std::error::Error>> {
        Ok(self.run(&[
            "advice-prepare",
            "profile",
            &self.pin("profile")?,
            concat!(env!("CARGO_MANIFEST_DIR"), "/examples/sigma-package.json"),
            "batch",
            "context",
            &self.pin("context")?,
            "1",
        ])?)
    }
    fn request(&self) -> Result {
        let output = self.prepare()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        fs::write(self.dir.join("request"), output.stdout)?;
        Ok(())
    }
    fn response(&self) -> Result {
        let request: Value = serde_json::from_slice(&fs::read(self.dir.join("request"))?)?;
        let profile: Value = serde_json::from_slice(&fs::read(self.dir.join("profile"))?)?;
        let ids: Vec<_> = request["candidates"]
            .as_array()
            .ok_or("candidates")?
            .iter()
            .map(|c| c["id"].clone())
            .collect();
        self.put("response", &json!({"format":"detectr.advice-response/2","request_sha256":self.pin("request")?,"profile_sha256":self.pin("profile")?,"model_revision":profile["model_revision"],"candidate_ids":ids,"result":{"task":"classification","columns":["suspicious","benign"],"predictions":[[0.8,0.2]],"rows":1,"elapsed_ms":1.0,"device":"cuda","model_size":"large"}}))
    }
    fn check(&self) -> std::result::Result<Output, Box<dyn std::error::Error>> {
        Ok(self.run(&[
            "advice-check",
            "profile",
            &self.pin("profile")?,
            "request",
            &self.pin("request")?,
            "response",
            &self.pin("response")?,
        ])?)
    }
}
fn features() -> Value {
    json!({"cmdline_len":12,"cmdline_entropy":2.5,"n_args":3,"is_lolbin":0,"is_script_host":1,"is_office":0,"is_system_user":null,"integrity_level":null})
}
#[test]
fn configured_disabled_advice_needs_no_model_artifacts() -> Result {
    let c = Case::new()?;
    c.put(
        "config",
        &json!({"format":"detectr.advice-config/1","enabled":false}),
    )?;
    for name in ["profile", "batch", "context"] {
        fs::remove_file(c.dir.join(name))?;
    }
    let pin = c.pin("config")?;
    for extra in [
        vec![],
        vec![
            "profile",
            "missing-pin",
            "package",
            "batch",
            "context",
            "missing-pin",
            "1",
        ],
    ] {
        let mut args = vec!["advice-prepare", "--config", "config", &pin];
        args.extend(extra);
        let out = c.run(&args)?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let result: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(
            result,
            json!({"format":"detectr.advice-preparation/1","config_sha256":pin,"outcome":"disabled","request":null})
        );
    }
    let mut excess = vec!["advice-prepare", "--config", "config", &pin];
    excess.extend(["unexpected"; 100]);
    let out = c.run(&excess)?;
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn configured_enabled_advice_preserves_the_request_and_score_checks() -> Result {
    let c = Case::new()?;
    c.put(
        "config",
        &json!({"format":"detectr.advice-config/1","enabled":true}),
    )?;
    let original = c.prepare()?;
    assert!(original.status.success());
    let out = c.run(&[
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
        "1",
    ])?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let result: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(result["outcome"], "prepared");
    assert_eq!(result["config_sha256"], c.pin("config")?);
    assert_eq!(
        result["request"],
        serde_json::from_slice::<Value>(&original.stdout)?
    );
    c.put("request", &result["request"])?;
    c.response()?;
    let checked = c.check()?;
    assert!(checked.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&checked.stdout)?["scores"][0]["classes"]["suspicious"],
        0.8
    );
    let missing = c.run(&["advice-prepare", "--config", "config", &c.pin("config")?])?;
    assert!(!missing.status.success());
    assert!(missing.stdout.is_empty());
    Ok(())
}

#[test]
fn configured_advice_refuses_invalid_or_substituted_configuration() -> Result {
    let c = Case::new()?;
    for args in [
        vec!["advice-prepare", "--config"],
        vec!["advice-prepare", "--config", "config.json"],
    ] {
        let out = c.run(&args)?;
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr)?["code"],
            "command.arguments"
        );
    }
    for raw in [
        r#"{"format":"detectr.advice-config/1"}"#,
        r#"{"format":"detectr.advice-config/2","enabled":false}"#,
        r#"{"format":"detectr.advice-config/1","enabled":"false"}"#,
        r#"{"format":"detectr.advice-config/1","enabled":false,"extra":true}"#,
        r#"{"format":"detectr.advice-config/1","enabled":true,"enabled":false}"#,
    ] {
        fs::write(c.dir.join("config"), raw)?;
        let out = c.run(&["advice-prepare", "--config", "config", &c.pin("config")?])?;
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
    }
    c.put(
        "config",
        &json!({"format":"detectr.advice-config/1","enabled":false}),
    )?;
    let pin = c.pin("config")?;
    c.put(
        "config",
        &json!({"format":"detectr.advice-config/1","enabled":true}),
    )?;
    let out = c.run(&["advice-prepare", "--config", "config", &pin])?;
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn configured_preparation_is_lazy_and_preserves_typed_failures() -> Result {
    use detectr::advice::{AdviceConfig, AdviceError, Violation};
    use std::{cell::Cell, error::Error as _};
    for enabled in [false, true] {
        let bytes =
            enrichr::encode(&json!({"format":"detectr.advice-config/1","enabled":enabled}))?;
        let config = AdviceConfig::admit(&bytes, &enrichr::digest(&bytes))?;
        let calls = Cell::new(0);
        let result = config.prepare(|| {
            calls.set(calls.get() + 1);
            Err(AdviceError::Detection(detectr::Error::Contract(
                detectr::Violation::Arguments,
            )))
        });
        assert_eq!(calls.get(), u8::from(enabled));
        if enabled {
            let error = result.err().ok_or("accepted preparation failure")?;
            assert!(matches!(error, AdviceError::Detection(_)));
            assert!(error.source().is_some());
        } else {
            assert!(result?.request().is_none());
        }
    }
    let oversized = vec![b' '; enrichr::MAX_BYTES + 1];
    assert!(matches!(
        AdviceConfig::admit(&oversized, &enrichr::digest(&oversized)),
        Err(AdviceError::Contract(Violation::Limit))
    ));
    Ok(())
}

#[test]
fn configured_zero_matches_still_need_no_model_call() -> Result {
    let c = Case::new()?;
    c.put(
        "config",
        &json!({"format":"detectr.advice-config/1","enabled":true}),
    )?;
    let mut batch: Value = serde_json::from_slice(&fs::read(c.dir.join("batch"))?)?;
    batch["events"] = json!([]);
    c.put("batch", &batch)?;
    let out = c.run(&[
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
        "1",
    ])?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let preparation: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(preparation["outcome"], "prepared");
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
    assert_eq!(wire["execution_authorized"], false);
    Ok(())
}

#[test]
fn prepares_minimized_features_and_validates_named_scores() -> Result {
    let c = Case::new()?;
    c.request()?;
    let out = c.run(&[
        "advice-wire",
        "profile",
        &c.pin("profile")?,
        "request",
        &c.pin("request")?,
    ])?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(v["resource_server"], "urn:gnap:rs:process-advice-test");
    assert_eq!(v["execution_authorized"], false);
    assert_eq!(
        v["payload"]["query"][0],
        json!({"cmdline_len":13,"cmdline_entropy":3.2389,"n_args":3,"is_lolbin":0,"is_script_host":1,"is_office":0,"is_system_user":null,"integrity_level":null})
    );
    let wire = serde_json::to_string(&v["payload"])?;
    for secret in ["acme", "current", "whoami", "cmd.exe", "old-a"] {
        assert!(!wire.contains(secret));
    }
    c.response()?;
    let out = c.check()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let result: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(result["outcome"], "scored");
    assert_eq!(result["scores"][0]["classes"]["suspicious"], 0.8);
    assert_eq!(result["scores"][0]["event_id"], "current");
    assert!(result.get("decision").is_none());
    assert_eq!(result["response_sha256"], c.pin("response")?);
    Ok(())
}
#[test]
fn zero_matches_do_not_dispatch_and_unavailability_is_explicit() -> Result {
    let c = Case::new()?;
    c.request()?;
    let out = c.run(&[
        "advice-unavailable",
        "profile",
        &c.pin("profile")?,
        "request",
        &c.pin("request")?,
        "timeout",
    ])?;
    assert!(out.status.success());
    let result: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(result["outcome"], "unavailable");
    assert_eq!(result["reason"], "timeout");
    let mut batch: Value = serde_json::from_slice(&fs::read(c.dir.join("batch"))?)?;
    batch["events"] = json!([]);
    c.put("batch", &batch)?;
    c.request()?;
    let out = c.run(&[
        "advice-wire",
        "profile",
        &c.pin("profile")?,
        "request",
        &c.pin("request")?,
    ])?;
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert!(v["payload"].is_null());
    assert_eq!(v["outcome"], "no_candidates");
    c.response()?;
    assert!(!c.check()?.status.success());
    Ok(())
}
#[test]
fn rejects_future_labels_tenant_mismatch_and_current_event_leakage() -> Result {
    let c = Case::new()?;
    let original: Value = serde_json::from_slice(&fs::read(c.dir.join("context"))?)?;
    for (pointer, value) in [
        ("/rows/0/known_at", json!(101)),
        ("/rows/0/event_at", json!(30)),
        ("/tenant", json!("other")),
        ("/rows/0/event_id", json!("current")),
        ("/rows/0/label", json!("other")),
        ("/rows/0/features/cmdline_len", json!(-1)),
    ] {
        let mut doc = original.clone();
        *doc.pointer_mut(pointer).ok_or("pointer")? = value;
        c.put("context", &doc)?;
        assert!(!c.prepare()?.status.success(), "accepted {pointer}");
    }
    Ok(())
}
#[test]
fn rejects_malformed_partial_and_wrong_backend_responses() -> Result {
    let c = Case::new()?;
    c.request()?;
    c.response()?;
    let original: Value = serde_json::from_slice(&fs::read(c.dir.join("response"))?)?;
    for (pointer, value) in [
        ("/result/columns", json!(["benign", "benign"])),
        ("/result/columns", json!(["benign", "foreign"])),
        ("/result/predictions", json!([])),
        ("/result/predictions", json!([[0.9, 0.9]])),
        ("/result/predictions", json!([[null, 1.0]])),
        ("/result/predictions", json!([[1.0]])),
        ("/result/rows", json!(2)),
        ("/result/task", json!("regression")),
        ("/result/device", json!("cpu")),
        ("/result/model_size", json!("small")),
        ("/result/elapsed_ms", json!(-1)),
    ] {
        let mut doc = original.clone();
        *doc.pointer_mut(pointer).ok_or("pointer")? = value;
        c.put("response", &doc)?;
        assert!(!c.check()?.status.success(), "accepted {pointer}");
    }
    Ok(())
}
#[test]
fn rejects_pin_substitution_credentials_and_duplicate_keys() -> Result {
    let c = Case::new()?;
    c.request()?;
    let accepted = c.pin("request")?;
    let mut doc: Value = serde_json::from_slice(&fs::read(c.dir.join("request"))?)?;
    doc["tenant"] = json!("other");
    c.put("request", &doc)?;
    assert!(
        !c.run(&[
            "advice-wire",
            "profile",
            &c.pin("profile")?,
            "request",
            &accepted
        ])?
        .status
        .success()
    );
    let mut profile: Value = serde_json::from_slice(&fs::read(c.dir.join("profile"))?)?;
    profile["access_token"] = json!("SECRET");
    c.put("profile", &profile)?;
    let out = c.prepare()?;
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("SECRET"));
    fs::write(
        c.dir.join("profile"),
        b"{\"format\":\"a\",\"format\":\"b\"}",
    )?;
    assert!(!c.prepare()?.status.success());
    Ok(())
}
#[test]
fn bounded_requests_reject_invalid_profile_context_and_feature_shapes() -> Result {
    let c = Case::new()?;
    let original: Value = serde_json::from_slice(&fs::read(c.dir.join("profile"))?)?;
    for (pointer, value) in [
        ("/classes", json!(["only"])),
        ("/classes", json!(["a", "a"])),
        ("/device", json!("auto")),
        ("/recipe", json!("future")),
        ("/target", json!("n_args")),
        ("/resource_server", json!("")),
    ] {
        let mut doc = original.clone();
        *doc.pointer_mut(pointer).ok_or("pointer")? = value;
        c.put("profile", &doc)?;
        assert!(!c.prepare()?.status.success());
    }
    c.put("profile", &original)?;
    let mut context: Value = serde_json::from_slice(&fs::read(c.dir.join("context"))?)?;
    let row = context["rows"][0].clone();
    context["rows"] = Value::Array(
        (0..513)
            .map(|i| {
                let mut r = row.clone();
                r["event_id"] = json!(format!("old-{i}"));
                r
            })
            .collect(),
    );
    c.put("context", &context)?;
    assert!(!c.prepare()?.status.success());
    Ok(())
}
#[test]
fn absent_observations_are_unknown_and_non_string_input_is_rejected() -> Result {
    let c = Case::new()?;
    let mut batch: Value = serde_json::from_slice(&fs::read(c.dir.join("batch"))?)?;
    batch["events"][0]["fields"]
        .as_object_mut()
        .ok_or("fields")?
        .remove("Image");
    c.put("batch", &batch)?;
    c.request()?;
    let out = c.run(&[
        "advice-wire",
        "profile",
        &c.pin("profile")?,
        "request",
        &c.pin("request")?,
    ])?;
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert!(v["payload"]["query"][0]["is_script_host"].is_null());
    batch["events"][0]["fields"]["User"] = json!(true);
    c.put("batch", &batch)?;
    assert!(!c.prepare()?.status.success());
    Ok(())
}
#[test]
fn supports_cpu_profiles_and_requires_complete_feature_columns() -> Result {
    let c = Case::new()?;
    let mut profile: Value = serde_json::from_slice(&fs::read(c.dir.join("profile"))?)?;
    profile["device"] = json!("cpu");
    c.put("profile", &profile)?;
    let mut context: Value = serde_json::from_slice(&fs::read(c.dir.join("context"))?)?;
    context["profile_sha256"] = json!(c.pin("profile")?);
    c.put("context", &context)?;
    c.request()?;
    c.response()?;
    let mut response: Value = serde_json::from_slice(&fs::read(c.dir.join("response"))?)?;
    response["result"]["device"] = json!("cpu");
    c.put("response", &response)?;
    assert!(c.check()?.status.success());
    context["rows"][0]["features"]
        .as_object_mut()
        .ok_or("features")?
        .remove("is_office");
    c.put("context", &context)?;
    assert!(!c.prepare()?.status.success());
    Ok(())
}
#[test]
fn identities_survive_batch_changes_and_limits_never_truncate_matches() -> Result {
    let c = Case::new()?;
    c.request()?;
    let first: Value = serde_json::from_slice(&fs::read(c.dir.join("request"))?)?;
    let mut batch: Value = serde_json::from_slice(&fs::read(c.dir.join("batch"))?)?;
    batch["evaluated_at"] = json!(101);
    c.put("batch", &batch)?;
    c.request()?;
    let second: Value = serde_json::from_slice(&fs::read(c.dir.join("request"))?)?;
    assert_eq!(first["candidates"][0]["id"], second["candidates"][0]["id"]);
    assert_ne!(first["batch_sha256"], second["batch_sha256"]);
    let event = batch["events"][0].clone();
    batch["events"] = Value::Array(
        (0..129)
            .map(|i| {
                let mut e = event.clone();
                e["id"] = json!(format!("current-{i}"));
                e
            })
            .collect(),
    );
    c.put("batch", &batch)?;
    assert!(!c.prepare()?.status.success());
    let output = c.run(&[
        "match",
        concat!(env!("CARGO_MANIFEST_DIR"), "/examples/sigma-package.json"),
        "batch",
    ])?;
    assert!(output.status.success());
    let receipt: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(receipt["matches"].as_array().ok_or("matches")?.len(), 129);
    Ok(())
}
#[test]
fn projection_has_explicit_empty_unicode_and_category_semantics() -> Result {
    use detectr::advice::ModelProfile;
    let c = Case::new()?;
    let profile = ModelProfile::admit(&fs::read(c.dir.join("profile"))?, &c.pin("profile")?)?;
    let fields = json!({"Image":"C:\\TOOLS\\CERTUTIL.EXE","CommandLine":"éé","User":"NT AUTHORITY\\SYSTEM","IntegrityLevel":"High"});
    let features =
        serde_json::to_value(profile.project_process(fields.as_object().ok_or("fields")?)?)?;
    assert_eq!(
        features,
        json!({"cmdline_len":2,"cmdline_entropy":0.0,"n_args":1,"is_lolbin":1,"is_script_host":0,"is_office":0,"is_system_user":1,"integrity_level":3})
    );
    let fields = json!({"CommandLine":"","IntegrityLevel":"unknown"});
    let features =
        serde_json::to_value(profile.project_process(fields.as_object().ok_or("fields")?)?)?;
    assert_eq!(features["cmdline_len"], 0);
    assert_eq!(features["n_args"], 0);
    assert_eq!(features["cmdline_entropy"], 0.0);
    assert!(features["integrity_level"].is_null());
    Ok(())
}
#[test]
fn raw_response_bounds_and_typed_causes_are_preserved() -> Result {
    use detectr::advice::{AdviceError, AdviceRequest, ModelProfile, Violation};
    use std::error::Error as _;
    let c = Case::new()?;
    c.request()?;
    let profile = ModelProfile::admit(&fs::read(c.dir.join("profile"))?, &c.pin("profile")?)?;
    let request = AdviceRequest::admit(
        &fs::read(c.dir.join("request"))?,
        &c.pin("request")?,
        &profile,
    )?;
    let bytes = vec![b' '; detectr::advice::MAX_RESPONSE_BYTES + 1];
    assert!(matches!(
        request.check_response(&bytes, &enrichr::digest(&bytes)),
        Err(AdviceError::Contract(Violation::Limit))
    ));
    let error = request
        .check_response(b"{", &enrichr::digest(b"{"))
        .err()
        .ok_or("accepted malformed JSON")?;
    assert!(error.source().is_some());
    Ok(())
}
#[test]
fn process_advice_refuses_unrelated_or_unobserved_matches_without_losing_detection() -> Result {
    let c = Case::new()?;
    let package = json!({"format":"detectr.package/1","id":"dns","revision":"1","mode":"streaming","rules":"title: DNS\nid: dns\nlogsource: {product: windows, category: dns_query}\ndetection:\n  selected:\n    QueryName: example.invalid\n  condition: selected\n","checks":[]});
    c.put("package", &package)?;
    let batch = json!({"format":"detectr.batch/1","tenant":"acme","evaluated_at":100,"events":[{"id":"current","at":90,"logsource":{"product":"windows","category":"dns_query"},"fields":{"QueryName":"example.invalid","CommandLine":"whoami"}}]});
    c.put("batch", &batch)?;
    assert!(c.run(&["match", "package", "batch"])?.status.success());
    let out = c.run(&[
        "advice-prepare",
        "profile",
        &c.pin("profile")?,
        "package",
        "batch",
        "context",
        &c.pin("context")?,
        "1",
    ])?;
    assert!(!out.status.success(), "accepted non-process match");
    let mut package = package;
    package["rules"] = json!(
        "title: Process\nid: process\nlogsource: {product: windows, category: process_creation}\ndetection:\n  selected:\n    marker: true\n  condition: selected\n"
    );
    c.put("package", &package)?;
    let mut batch = batch;
    batch["events"][0]["logsource"]["category"] = json!("process_creation");
    batch["events"][0]["fields"] = json!({"marker":true});
    c.put("batch", &batch)?;
    assert!(c.run(&["match", "package", "batch"])?.status.success());
    assert!(
        !c.run(&[
            "advice-prepare",
            "profile",
            &c.pin("profile")?,
            "package",
            "batch",
            "context",
            &c.pin("context")?,
            "1"
        ])?
        .status
        .success(),
        "accepted unobserved process"
    );
    Ok(())
}
#[test]
fn rs_identity_is_a_logical_name_not_a_credential_bearing_url() -> Result {
    let c = Case::new()?;
    let mut profile: Value = serde_json::from_slice(&fs::read(c.dir.join("profile"))?)?;
    let mut context: Value = serde_json::from_slice(&fs::read(c.dir.join("context"))?)?;
    for id in [
        "https://user:SECRET@rs.invalid/predict?access_token=SECRET",
        "https://rs.invalid/path",
        "rs name",
        "urn:rs:example#secret",
        "urn:rs:example?secret",
    ] {
        profile["resource_server"] = json!(id);
        c.put("profile", &profile)?;
        context["profile_sha256"] = json!(c.pin("profile")?);
        c.put("context", &context)?;
        let output = c.prepare()?;
        assert!(
            !output.status.success(),
            "accepted endpoint or invalid name"
        );
        assert!(!String::from_utf8_lossy(&output.stderr).contains("SECRET"));
    }
    Ok(())
}
#[cfg(unix)]
#[test]
fn direct_rust_advice_handles_deep_unmapped_values_without_recursion() -> Result {
    if let Ok(mode) = std::env::var("DETECTR_ADVICE_DEPTH_CHILD") {
        use detectr::advice::{AdviceRequest, ModelProfile};
        let c = Case::new()?;
        let profile = ModelProfile::admit(&fs::read(c.dir.join("profile"))?, &c.pin("profile")?)?;
        let mut batch: detectr::Batch = enrichr::decode(&fs::read(c.dir.join("batch"))?)?;
        let mut value = Value::Null;
        for _ in 0..100_000 {
            value = Value::Array(vec![value]);
        }
        batch.events[0].fields.insert("ignored".into(), value);
        if mode == "project" {
            let result = profile.project_process(&batch.events[0].fields);
            std::mem::forget(batch);
            assert!(
                result.is_ok(),
                "projection must inspect mapped scalars only"
            );
        } else {
            let package =
                detectr::Package::admit(include_bytes!("../examples/sigma-package.json"))?;
            let result = AdviceRequest::prepare(
                &profile,
                &package,
                &batch,
                &fs::read(c.dir.join("context"))?,
                &c.pin("context")?,
                1,
            );
            std::mem::forget(batch);
            assert!(
                result.is_err(),
                "batch admission must refuse depth before serialization"
            );
        }
        return Ok(());
    }
    for mode in ["project", "prepare"] {
        let output = Command::new("sh")
            .args(["-c", "ulimit -c 0; exec \"$@\"", "advice-depth"])
            .arg(std::env::current_exe()?)
            .args([
                "--exact",
                "direct_rust_advice_handles_deep_unmapped_values_without_recursion",
                "--nocapture",
            ])
            .env("DETECTR_ADVICE_DEPTH_CHILD", mode)
            .output()?;
        assert!(
            output.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}
#[test]
fn context_rejects_impossible_process_summaries() -> Result {
    let c = Case::new()?;
    let original: Value = serde_json::from_slice(&fs::read(c.dir.join("context"))?)?;
    let mut context = original.clone();
    context["rows"][0]["features"]["cmdline_len"] = json!(1);
    context["rows"][0]["features"]["n_args"] = json!(1);
    context["rows"][0]["features"]["cmdline_entropy"] = json!(17.0);
    c.put("context", &context)?;
    assert!(
        !c.prepare()?.status.success(),
        "impossible character entropy"
    );
    let mut context = original;
    context["rows"][0]["features"]["is_lolbin"] = json!(1);
    c.put("context", &context)?;
    assert!(
        !c.prepare()?.status.success(),
        "impossible disjoint executable flags"
    );
    Ok(())
}

#[path = "advice/dispatch.rs"]
mod dispatch;

#[path = "advice/config_file.rs"]
mod config_file;

#[path = "advice/publications.rs"]
mod publications;
