use super::*;

type TestResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn matched(c: &Case) -> Result {
    let out = c.run(&[
        "match",
        concat!(env!("CARGO_MANIFEST_DIR"), "/examples/sigma-package.json"),
        "batch",
    ])?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::write(c.dir.join("receipt"), out.stdout)?;
    Ok(())
}

fn findings(c: &Case) -> TestResult<Output> {
    Ok(c.run(&[
        "finding-publications",
        "receipt",
        &c.pin("receipt")?,
        "batch",
    ])?)
}

fn advice(c: &Case) -> TestResult<Output> {
    Ok(c.run(&[
        "advice-publications",
        "profile",
        &c.pin("profile")?,
        "request",
        &c.pin("request")?,
        "response",
        &c.pin("response")?,
    ])?)
}

fn rows(out: Output) -> TestResult<Vec<Value>> {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn rejected(out: Output) {
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
}

#[test]
fn base_and_verified_scores_share_the_exact_retained_occurrence() -> Result {
    let c = Case::new()?;
    let mut batch: Value = serde_json::from_slice(&fs::read(c.dir.join("batch"))?)?;
    batch["events"][0]["fields"]["detectr.timestamp_ns"] = json!(90_123_456_789u64);
    c.put("batch", &batch)?;
    matched(&c)?;
    let findings = rows(findings(&c)?)?;
    assert_eq!(findings.len(), 1);
    let base = &findings[0];
    assert_eq!(base["format"], "detectr.finding-publication/1");
    assert_eq!(base["kind"], "finding");
    assert_eq!(base["tenant"], "acme");
    assert_eq!(base["source_event_id"], "current");
    assert_eq!(base["receipt_sha256"], c.pin("receipt")?);
    assert_eq!(base["observed_at"], "1970-01-01T00:01:30.123456789Z");
    assert_eq!(
        base["event"],
        json!({
            "@timestamp":base["observed_at"], "ecspect":{"class":"detection","activity":"alert"},
            "event":{"id":base["publication_id"],"kind":"alert","dataset":"detectr.matches","action":"alert","category":["intrusion_detection"]},
            "rule":{"id":"whoami"}
        })
    );
    c.put(
        "config",
        &json!({"format":"detectr.advice-config/2","enabled":true,"num_estimators":1}),
    )?;
    let prepared = c.run(&[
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
    ])?;
    assert!(
        prepared.status.success(),
        "{}",
        String::from_utf8_lossy(&prepared.stderr)
    );
    let envelope: Value = serde_json::from_slice(&prepared.stdout)?;
    let mut request = envelope["request"].clone();
    c.put("request", &request)?;
    c.response()?;
    let first = rows(advice(&c)?)?;
    assert_eq!(first.len(), 1);
    let score = &first[0];
    let checked = c.check()?;
    assert!(checked.status.success());
    assert_eq!(score["result_sha256"], enrichr::digest(&checked.stdout));
    assert_eq!(score["kind"], "advice");
    assert_eq!(score["receipt_sha256"], base["receipt_sha256"]);
    assert_eq!(score["candidate_id"], base["candidate_id"]);
    assert_eq!(score["base_publication_id"], base["publication_id"]);
    assert_eq!(score["classes"], json!({"benign":0.2,"suspicious":0.8}));
    let profile: Value = serde_json::from_slice(&fs::read(c.dir.join("profile"))?)?;
    assert_eq!(score["model_revision"], profile["model_revision"]);
    assert_eq!(score["profile_sha256"], c.pin("profile")?);
    assert_eq!(first, rows(advice(&c)?)?);

    let mut response: Value = serde_json::from_slice(&fs::read(c.dir.join("response"))?)?;
    response["result"]["predictions"] = json!([[0.7, 0.3]]);
    c.put("response", &response)?;
    let second = rows(advice(&c)?)?;
    assert_ne!(score["publication_id"], second[0]["publication_id"]);
    assert_eq!(
        score["base_publication_id"],
        second[0]["base_publication_id"]
    );
    response["request_sha256"] = json!("a".repeat(64));
    c.put("response", &response)?;
    rejected(advice(&c)?);

    request
        .as_object_mut()
        .ok_or("request")?
        .remove("receipt_sha256");
    request["format"] = json!("detectr.advice-request/1");
    c.put("request", &request)?;
    c.response()?;
    rejected(advice(&c)?);
    Ok(())
}

#[test]
fn base_publications_cover_every_admitted_match_and_zero() -> Result {
    let c = Case::new()?;
    let mut batch: Value = serde_json::from_slice(&fs::read(c.dir.join("batch"))?)?;
    let template = batch["events"][0].clone();
    let count = detectr::limits::MAX_TASK_MATCHES;
    batch["limits"] = json!({"max_matches":count,"max_events":count});
    batch["events"] = (0..count)
        .map(|index| {
            let mut event = template.clone();
            event["id"] = json!(format!("event-{index}"));
            event
        })
        .collect();
    c.put("batch", &batch)?;
    matched(&c)?;
    let found = rows(findings(&c)?)?;
    assert_eq!(found.len(), count);
    let unique: std::collections::BTreeSet<_> = found
        .iter()
        .map(|row| row["publication_id"].as_str())
        .collect();
    assert_eq!(unique.len(), count);
    assert_eq!(found[0]["observed_at"], "1970-01-01T00:01:30Z");
    batch["events"] = json!([]);
    c.put("batch", &batch)?;
    let changed = findings(&c)?;
    let diagnostic: Value = serde_json::from_slice(&changed.stderr)?;
    assert_eq!(diagnostic["code"], "contract.source");
    rejected(changed);
    matched(&c)?;
    assert!(rows(findings(&c)?)?.is_empty());
    Ok(())
}

#[test]
fn native_nanos_keep_the_original_batch_pin_and_reserved_time_must_agree() -> Result {
    let c = Case::new()?;
    let mut batch: Value = serde_json::from_slice(&fs::read(c.dir.join("batch"))?)?;
    batch["format"] = json!("detectr.batch/2");
    batch["events"][0]["at"] = json!(90_000_000_000u64);
    batch["evaluated_at"] = json!(100_000_000_000u64);
    c.put("batch", &batch)?;
    matched(&c)?;
    let base = rows(findings(&c)?)?;
    assert_eq!(base[0]["observed_at"], "1970-01-01T00:01:30Z");
    let prepared = c.prepare()?;
    assert!(prepared.status.success());
    let request: Value = serde_json::from_slice(&prepared.stdout)?;
    assert_eq!(request["candidates"][0]["id"], base[0]["candidate_id"]);
    assert_eq!(request["candidates"][0]["event_at"], 90);
    assert_eq!(request["evaluated_at"], 100);

    let mut receipt = fs::read(c.dir.join("receipt"))?;
    receipt.push(b' ');
    fs::write(c.dir.join("receipt"), receipt)?;
    let rebound = rows(findings(&c)?)?;
    assert_ne!(base[0]["publication_id"], rebound[0]["publication_id"]);
    assert_eq!(base[0]["candidate_id"], rebound[0]["candidate_id"]);
    rejected(c.run(&["finding-publications", "receipt", &"0".repeat(64), "batch"])?);
    batch["format"] = json!("detectr.batch/1");
    batch["events"][0]["at"] = json!(90);
    batch["evaluated_at"] = json!(100);
    batch["events"][0]["fields"]["detectr.timestamp_ns"] = json!(91_123_456_789u64);
    c.put("batch", &batch)?;
    matched(&c)?;
    rejected(findings(&c)?);
    Ok(())
}
