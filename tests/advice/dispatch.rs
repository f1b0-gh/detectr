use super::*;

#[test]
fn bound_response_rejects_same_shape_substitution_and_legacy_results() -> Result {
    let c = Case::new()?;
    c.request()?;
    c.response()?;
    assert!(c.check()?.status.success());
    let original: Value = serde_json::from_slice(&fs::read(c.dir.join("response"))?)?;
    for (key, value) in [
        ("request_sha256", json!("a".repeat(64))),
        ("profile_sha256", json!("b".repeat(64))),
        ("model_revision", json!("other-revision")),
        ("candidate_ids", json!(["c".repeat(64)])),
        ("format", json!("detectr.advice-response/1")),
    ] {
        let mut changed = original.clone();
        changed[key] = value;
        c.put("response", &changed)?;
        let out = c.check()?;
        assert!(!out.status.success(), "accepted substituted {key}");
        assert!(out.stdout.is_empty());
    }
    c.put("response", &original["result"])?;
    assert!(
        !c.check()?.status.success(),
        "accepted unbound legacy result"
    );
    Ok(())
}

#[test]
fn retained_matches_prepare_without_rule_package_and_bind_the_receipt() -> Result {
    let c = Case::new()?;
    c.put(
        "config",
        &json!({"format":"detectr.advice-config/1","enabled":true}),
    )?;
    let receipt = c.run(&[
        "match",
        concat!(env!("CARGO_MANIFEST_DIR"), "/examples/sigma-package.json"),
        "batch",
    ])?;
    assert!(receipt.status.success());
    fs::write(c.dir.join("receipt"), &receipt.stdout)?;
    let original: Value = serde_json::from_slice(&c.prepare()?.stdout)?;
    let out = c.run(&[
        "advice-prepare-receipt",
        "--config",
        "config",
        &c.pin("config")?,
        "profile",
        &c.pin("profile")?,
        "receipt",
        &c.pin("receipt")?,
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
    let envelope: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(envelope["request"]["format"], "detectr.advice-request/2");
    assert_eq!(envelope["request"]["receipt_sha256"], c.pin("receipt")?);
    assert_eq!(envelope["request"]["candidates"], original["candidates"]);
    c.put("request", &envelope["request"])?;
    c.response()?;
    assert!(c.check()?.status.success());
    Ok(())
}

#[test]
fn retained_matches_refuse_scope_substitution_and_disable_without_inputs() -> Result {
    let c = Case::new()?;
    c.put(
        "config",
        &json!({"format":"detectr.advice-config/1","enabled":true}),
    )?;
    let out = c.run(&[
        "match",
        concat!(env!("CARGO_MANIFEST_DIR"), "/examples/sigma-package.json"),
        "batch",
    ])?;
    assert!(out.status.success());
    let original: Value = serde_json::from_slice(&out.stdout)?;
    for (pointer, value) in [
        ("/batch_sha256", json!("a".repeat(64))),
        ("/processed", json!(0)),
        ("/mode", json!("sql")),
        ("/matches/0/package_sha256", json!("b".repeat(64))),
        ("/matches/0/batch_sha256", json!("c".repeat(64))),
        ("/matches/0/event_id", json!("absent")),
        (
            "/matches",
            json!([original["matches"][0], original["matches"][0]]),
        ),
    ] {
        let mut receipt = original.clone();
        *receipt.pointer_mut(pointer).ok_or("pointer")? = value;
        c.put("receipt", &receipt)?;
        let out = c.run(&[
            "advice-prepare-receipt",
            "--config",
            "config",
            &c.pin("config")?,
            "profile",
            &c.pin("profile")?,
            "receipt",
            &c.pin("receipt")?,
            "batch",
            "context",
            &c.pin("context")?,
            "1",
        ])?;
        assert!(!out.status.success(), "accepted {pointer}");
        assert!(out.stdout.is_empty());
    }
    // The accepted receipt is the source of matching decisions; do not rerun
    // the rule that would match this batch and invent candidates absent from it.
    let mut empty = original;
    empty["matches"] = json!([]);
    c.put("receipt", &empty)?;
    let out = c.run(&[
        "advice-prepare-receipt",
        "--config",
        "config",
        &c.pin("config")?,
        "profile",
        &c.pin("profile")?,
        "receipt",
        &c.pin("receipt")?,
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
    let envelope: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(envelope["request"]["candidates"], json!([]));
    c.put(
        "config",
        &json!({"format":"detectr.advice-config/1","enabled":false}),
    )?;
    for name in ["profile", "batch", "context", "receipt"] {
        fs::remove_file(c.dir.join(name))?;
    }
    let out = c.run(&[
        "advice-prepare-receipt",
        "--config",
        "config",
        &c.pin("config")?,
    ])?;
    assert!(out.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout)?["outcome"],
        "disabled"
    );
    Ok(())
}

#[test]
fn bound_response_preserves_candidate_order_and_legacy_request_restore() -> Result {
    let c = Case::new()?;
    let mut batch: Value = serde_json::from_slice(&fs::read(c.dir.join("batch"))?)?;
    let mut second = batch["events"][0].clone();
    second["id"] = json!("second");
    batch["events"].as_array_mut().ok_or("events")?.push(second);
    c.put("batch", &batch)?;
    c.request()?;
    c.response()?;
    let mut response: Value = serde_json::from_slice(&fs::read(c.dir.join("response"))?)?;
    response["result"]["rows"] = json!(2);
    response["result"]["predictions"] = json!([[0.8, 0.2], [0.1, 0.9]]);
    c.put("response", &response)?;
    assert!(c.check()?.status.success());
    response["candidate_ids"]
        .as_array_mut()
        .ok_or("ids")?
        .reverse();
    c.put("response", &response)?;
    assert!(!c.check()?.status.success());
    let mut request: Value = serde_json::from_slice(&fs::read(c.dir.join("request"))?)?;
    request
        .as_object_mut()
        .ok_or("request")?
        .remove("receipt_sha256");
    c.put("request", &request)?;
    assert!(
        !c.run(&[
            "advice-wire",
            "profile",
            &c.pin("profile")?,
            "request",
            &c.pin("request")?
        ])?
        .status
        .success()
    );
    request["format"] = json!("detectr.advice-request/1");
    c.put("request", &request)?;
    let wire = c.run(&[
        "advice-wire",
        "profile",
        &c.pin("profile")?,
        "request",
        &c.pin("request")?,
    ])?;
    assert!(wire.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&wire.stdout)?["request_sha256"],
        c.pin("request")?
    );
    Ok(())
}

#[test]
fn admitted_matches_cannot_be_reused_with_a_mutated_batch() -> Result {
    use detectr::advice::{AdviceRequest, ModelProfile, RetainedMatches};
    let c = Case::new()?;
    let out = c.run(&[
        "match",
        concat!(env!("CARGO_MANIFEST_DIR"), "/examples/sigma-package.json"),
        "batch",
    ])?;
    assert!(out.status.success());
    let mut batch: detectr::Batch = enrichr::decode(&fs::read(c.dir.join("batch"))?)?;
    assert!(RetainedMatches::admit(&out.stdout, &"0".repeat(64), &batch).is_err());
    let receipt = RetainedMatches::admit(&out.stdout, &enrichr::digest(&out.stdout), &batch)?;
    let profile = ModelProfile::admit(&fs::read(c.dir.join("profile"))?, &c.pin("profile")?)?;
    batch.events[0]
        .fields
        .insert("CommandLine".into(), json!("changed"));
    assert!(
        AdviceRequest::prepare_from_receipt(
            &profile,
            &receipt,
            &batch,
            &fs::read(c.dir.join("context"))?,
            &c.pin("context")?,
            1
        )
        .is_err()
    );
    Ok(())
}
