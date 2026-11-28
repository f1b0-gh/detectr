#![cfg(feature = "registry")]
use detectr::{
    Batch, Event, LogSource,
    registry::{NativeConfig, RegistryPackage, processing_digest},
};
use rsigma_data::registry::{Context, Scope, package_digest};
use serde_json::{Value, json};

#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error(transparent)]
    Detectr(#[from] detectr::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Clock(#[from] std::time::SystemTimeError),
    #[error(transparent)]
    Int(#[from] std::num::TryFromIntError),
}
fn fixture(mode: &str, config: &NativeConfig) -> Result<(Vec<u8>, Scope, Context), TestError> {
    let mut v: Value = serde_json::from_str(include_str!(
        "../../rsigma-antalya/tests/registry/fixtures/site-v1.json"
    ))?;
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs(),
    )?;
    v["snapshot"]["issued_at"] = json!(now - 1);
    v["snapshot"]["valid_until"] = json!(now + 200);
    v["snapshot"]["exceptions"][0]["valid_from"] = json!(now - 10);
    v["snapshot"]["exceptions"][0]["valid_until"] = json!(now + 100);
    v["snapshot"]["exceptions"][0]["mode"] = json!(mode);
    v["context"]["processing"] = json!(processing_digest(config)?);
    Ok((
        serde_json::to_vec(&v)?,
        serde_json::from_value(v["scope"].clone())?,
        serde_json::from_value(v["context"].clone())?,
    ))
}
fn batch() -> Result<Batch, TestError> {
    let sites = [
        json!("paris"),
        json!("lyon"),
        Value::Null,
        json!(""),
        json!("PARIS"),
    ];
    let mut events = Vec::new();
    for (i, site) in sites.into_iter().enumerate() {
        let fields = serde_json::from_value(
            json!({"Event":"login", "User":"admin", "site.id":"paris", "ecspect.target.ingestion_site.id":site}),
        )?;
        events.push(Event {
            id: format!("event-{i}"),
            at: 100,
            logsource: LogSource {
                product: "test".into(),
                category: "test".into(),
                service: None,
            },
            fields,
        });
    }
    let fields = serde_json::from_value(json!({"Event":"login","User":"admin","site.id":"paris"}))?;
    events.push(Event {
        id: "missing".into(),
        at: 100,
        logsource: LogSource {
            product: "test".into(),
            category: "test".into(),
            service: None,
        },
        fields,
    });
    Ok(Batch {
        format: "detectr.batch/1".into(),
        tenant: "tenant-1".into(),
        evaluated_at: 101,
        events,
        limits: Default::default(),
    })
}
#[test]
fn enforce_uses_only_trusted_site_and_never_payload_alias() -> Result<(), TestError> {
    let config = NativeConfig::default();
    let (bytes, scope, context) = fixture("enforce", &config)?;
    let package =
        RegistryPackage::admit(&bytes, &package_digest(&bytes), &scope, &context, config)?;
    let result = package.evaluate(&batch()?)?;
    let ids: Vec<_> = result
        .result
        .matches
        .iter()
        .map(|m| m.event_id.as_str())
        .collect();
    assert_eq!(ids, ["event-1", "event-2", "event-3", "event-4", "missing"]);
    assert!(result.observations.is_empty());
    Ok(())
}
#[test]
fn observe_preserves_original_matches_and_reports_positive_candidate() -> Result<(), TestError> {
    let config = NativeConfig::default();
    let (bytes, scope, context) = fixture("observe", &config)?;
    let package =
        RegistryPackage::admit(&bytes, &package_digest(&bytes), &scope, &context, config)?;
    let result = package.evaluate(&batch()?)?;
    assert_eq!(result.result.matches.len(), 6);
    assert_eq!(result.observations.len(), 1);
    assert_eq!(result.observations[0].exception_id, "maintenance-paris");
    assert_eq!(result.observations[0].event_id, "event-0");
    Ok(())
}
#[test]
fn reject_context_digest_tenant_and_expiry() -> Result<(), TestError> {
    let config = NativeConfig::default();
    let (bytes, scope, context) = fixture("enforce", &config)?;
    assert!(
        RegistryPackage::admit(&bytes, &"0".repeat(64), &scope, &context, config.clone()).is_err()
    );
    let mut bad = context.clone();
    bad.processing = "0".repeat(64);
    assert!(
        RegistryPackage::admit(
            &bytes,
            &package_digest(&bytes),
            &scope,
            &bad,
            config.clone()
        )
        .is_err()
    );
    let package = RegistryPackage::admit(
        &bytes,
        &package_digest(&bytes),
        &scope,
        &context,
        config.clone(),
    )?;
    let mut wrong = batch()?;
    wrong.tenant = "another".into();
    assert!(package.evaluate(&wrong).is_err());
    let forged = detectr::Observation {
        package_sha256: package.package_id().into(),
        batch_sha256: enrichr::digest(&enrichr::encode(&wrong).map_err(detectr::Error::from)?),
        rule_id: "b4467492-8bdc-420f-a680-875f8eb47db2".into(),
        event_id: "event-1".into(),
    };
    assert!(package.assess(&wrong, &forged, &[]).is_err());
    let mut v: Value = serde_json::from_slice(&bytes)?;
    v["snapshot"]["issued_at"] = json!(1);
    v["snapshot"]["valid_until"] = json!(100);
    let expired = serde_json::to_vec(&v)?;
    assert!(
        RegistryPackage::admit(
            &expired,
            &package_digest(&expired),
            &scope,
            &context,
            config
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn enforcement_changes_only_target_contributions_and_binds_checkpoints() -> Result<(), TestError> {
    let config = NativeConfig {
        stream: Some(Default::default()),
        ..Default::default()
    };
    let (bytes, scope, context) = fixture("enforce", &config)?;
    let mut value: Value = serde_json::from_slice(&bytes)?;
    let base = value["rules"][0]["content"]
        .as_str()
        .ok_or(detectr::Error::Contract(detectr::Violation::Rules))?;
    value["rules"][0]["content"] = json!(format!(
        "{base}---\ntitle: Other\nid: other\nlogsource: {{category: test}}\ndetection: {{sel: {{Event: login}}, condition: sel}}\n---\ntitle: Three logins\nid: count\ncorrelation:\n  type: event_count\n  rules: [b4467492-8bdc-420f-a680-875f8eb47db2]\n  group-by: [host]\n  timespan: 10s\n  condition: {{gte: 3}}\n"
    ));
    let bytes = serde_json::to_vec(&value)?;
    let p = RegistryPackage::admit(
        &bytes,
        &package_digest(&bytes),
        &scope,
        &context,
        config.clone(),
    )?;
    let mut b = batch()?;
    b.events.truncate(3);
    b.events[0].at = 98;
    for event in &mut b.events {
        event.fields.insert("host".into(), json!("same"));
    }
    let task = detectr::StreamTask {
        format: "detectr.stream-task/1".into(),
        stream_id: "logs".into(),
        from_offset: 0,
        predecessor_sha256: None,
        watermark: 100,
        batch: b,
    };
    let first = p.run_stream(&task, None)?;
    assert!(
        !first
            .result
            .receipt
            .matches
            .iter()
            .any(|m| m.rule_id == "count")
    );
    value["snapshot"]["exceptions"][0]["mode"] = json!("observe");
    value["snapshot"]["generation"] = json!(12);
    let rules = value["rules"][0]["content"]
        .as_str()
        .ok_or(detectr::Error::Contract(detectr::Violation::Rules))?;
    value["rules"][0]["content"] = json!(format!(
        "{rules}---\ntitle: Newly installed control\nid: generation-two-only\nlogsource: {{category: test}}\ndetection: {{sel: {{User: admin}}, condition: sel}}\n"
    ));
    let observed = serde_json::to_vec(&value)?;
    let observing = RegistryPackage::admit(
        &observed,
        &package_digest(&observed),
        &scope,
        &context,
        config,
    )?;
    let full = observing.run_stream(&task, None)?;
    let count = full
        .result
        .receipt
        .matches
        .iter()
        .find(|m| m.rule_id == "count")
        .ok_or(detectr::Error::Contract(detectr::Violation::Rules))?;
    assert_eq!(count.correlation.as_ref().map(|c| c.aggregate), Some(3.0));
    assert_eq!(full.observations.len(), 1);
    let mut next = task.clone();
    next.from_offset = 3;
    next.predecessor_sha256 = Some(first.result.checkpoint.pin().into());
    next.batch.events.clear();
    next.watermark = 101;
    assert!(
        observing
            .run_stream(&next, Some(&first.result.checkpoint))
            .is_err()
    );
    let continued = p.run_stream(&next, Some(&first.result.checkpoint))?;
    assert_eq!(continued.result.receipt.processed, 0);
    // A late member arrived after the old watermark. Rebuild the complete
    // frozen interval under the newly admitted package, preserving event clocks.
    let mut late_event = task.batch.events[1].clone();
    late_event.id = "late-lyon".into();
    late_event.at = 99;
    let mut late = task.clone();
    late.batch.events = vec![late_event.clone()];
    late.from_offset = 3;
    late.predecessor_sha256 = Some(first.result.checkpoint.pin().into());
    assert!(matches!(
        p.run_stream(&late, Some(&first.result.checkpoint)),
        Err(detectr::Error::Contract(detectr::Violation::Event))
    ));
    let original = serde_json::to_value(&task.batch.events)?;
    let mut inventory = task.clone();
    inventory.batch.events.insert(1, late_event);
    let retained_originals: Vec<_> = inventory
        .batch
        .events
        .iter()
        .filter(|e| e.id != "late-lyon")
        .collect();
    assert_eq!(serde_json::to_value(retained_originals)?, original);
    let mut prefix = inventory.clone();
    prefix.batch.events.truncate(2);
    prefix.watermark = 99;
    let rebuilt = observing.run_stream(&prefix, None)?;
    assert_eq!((first.generation, rebuilt.generation), (11, 12));
    assert_eq!(rebuilt.package_sha256, package_digest(&observed));
    assert_eq!(
        rebuilt
            .observations
            .iter()
            .map(|o| (o.exception_id.as_str(), o.event_id.as_str()))
            .collect::<Vec<_>>(),
        [("maintenance-paris", "event-0")]
    );
    let saved = serde_json::to_vec(&rebuilt.result.checkpoint)?;
    let restored = detectr::StreamCheckpoint::restore(&saved, rebuilt.result.checkpoint.pin())?;
    let mut suffix = inventory.clone();
    suffix.batch.events = inventory.batch.events[2..].to_vec();
    suffix.from_offset = 2;
    suffix.predecessor_sha256 = Some(restored.pin().into());
    let resumed = observing.run_stream(&suffix, Some(&restored))?;
    let together = observing.run_stream(&inventory, None)?;
    assert!(
        !first
            .result
            .receipt
            .matches
            .iter()
            .any(|m| m.rule_id == "generation-two-only")
    );
    let mut expected = Vec::new();
    assert_eq!(first.package_sha256, package_digest(&bytes));
    assert!(first.observations.is_empty());
    assert_eq!(
        first
            .result
            .receipt
            .matches
            .iter()
            .map(|m| (m.rule_id.as_str(), m.trigger_event_id.as_str(), m.at))
            .collect::<Vec<_>>(),
        [
            ("other", "event-0", 98),
            ("other", "event-1", 100),
            ("other", "event-2", 100)
        ]
    );
    // The referenced base detection contributes to count. Only the standalone
    // unrelated rules emit direct occurrences in this Sigma collection.
    for (event, at) in [
        ("event-0", 98),
        ("late-lyon", 99),
        ("event-1", 100),
        ("event-2", 100),
    ] {
        for rule in ["other", "generation-two-only"] {
            expected.push((rule, event, at));
        }
    }
    expected.extend([("count", "event-1", 100), ("count", "event-2", 100)]);
    expected.sort_unstable();
    let mut actual: Vec<_> = together
        .result
        .receipt
        .matches
        .iter()
        .map(|m| (m.rule_id.as_str(), m.trigger_event_id.as_str(), m.at))
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, expected);
    let ids: std::collections::BTreeSet<_> = together
        .result
        .receipt
        .matches
        .iter()
        .map(|m| m.id.as_str())
        .collect();
    assert_eq!(ids.len(), expected.len());
    for (m, count) in resumed
        .result
        .receipt
        .matches
        .iter()
        .filter(|m| m.rule_id == "count")
        .zip([3, 4])
    {
        let c = m
            .correlation
            .as_ref()
            .ok_or(detectr::Error::Contract(detectr::Violation::Evidence))?;
        assert_eq!(c.aggregate, f64::from(count as u32));
        assert_eq!(c.timespan_seconds, 10);
        assert_eq!(c.group, [("host".to_owned(), "same".to_owned())]);
        let refs = [
            ("event-0", 98),
            ("late-lyon", 99),
            ("event-1", 100),
            ("event-2", 100),
        ];
        assert_eq!(
            c.matching_events
                .iter()
                .map(|e| (e.event_id.as_str(), e.at))
                .collect::<Vec<_>>(),
            refs[..count]
        );
    }
    let split: Vec<_> = rebuilt
        .result
        .receipt
        .matches
        .iter()
        .chain(&resumed.result.receipt.matches)
        .collect();
    assert_eq!(
        serde_json::to_value(split)?,
        serde_json::to_value(&together.result.receipt.matches)?
    );
    assert_eq!(
        resumed.result.checkpoint.pin(),
        together.result.checkpoint.pin()
    );
    Ok(())
}

fn scenar_batch(label: &str, row: &str) -> Result<Batch, TestError> {
    let metadata: Value =
        serde_json::from_str(include_str!("fixtures/normalizr-site/sources.json"))?;
    let info = &metadata[label];
    let windows = label.ends_with("windows");
    let logsource = if windows {
        json!({"product":"windows","category":"process_access"})
    } else {
        json!({"product":"zeek","category":"network_connection"})
    };
    let fields = if windows {
        json!([
            {"path":["event","code"],"field":"EventID","kind":"text","required":true},
            {"path":["process","executable"],"field":"Image","kind":"text","required":true},
            {"path":["ecspect","target","sysmon_process_access","target_executable"],"field":"TargetImage","kind":"text","required":true}
        ])
    } else {
        json!([{ "path":["network","transport"],"field":"Transport","kind":"text","required":true}])
    };
    let plan = detectr::ProjectionPlan::admit(&serde_json::to_vec(
        &json!({"format":"detectr.projection-plan/1","id":"site-scenar","revision":"1","schema_id":"normalizr.windows-zeek/4","schema_sha256":info["source"]["schema_sha256"],"timestamp_policy":"floor_seconds","profiles":[{"profile":info["profile"],"logsource":logsource,"fields":fields}]}),
    )?)?;
    let input = serde_json::to_vec(
        &json!({"format":"detectr.normalized-input/1","tenant":"tenant-1","source":info["source"],"accepted_offset":info["accepted_offset"],"rows":[{"ordinal":info["ordinal"],"profile":info["profile"],"payload":serde_json::from_str::<Value>(row)?}]}),
    )?;
    let retained = detectr::RetainedNormalizedInput::admit(&input, &enrichr::digest(&input))?;
    Ok(detectr::project_events(&plan, &retained, 2_000_000_000)?.batch)
}
#[test]
fn actual_scenar_normalizr_rows_preserve_site_semantics_across_families() -> Result<(), TestError> {
    let paris = scenar_batch(
        "paris-windows",
        include_str!("fixtures/normalizr-site/paris-windows.json"),
    )?;
    let lyon = scenar_batch(
        "lyon-windows",
        include_str!("fixtures/normalizr-site/lyon-windows.json"),
    )?;
    let zeek = scenar_batch(
        "paris-zeek",
        include_str!("fixtures/normalizr-site/paris-zeek.json"),
    )?;
    let config = NativeConfig::default();
    let (bytes, scope, context) = fixture("enforce", &config)?;
    let mut v: Value = serde_json::from_slice(&bytes)?;
    v["rules"][0]["content"] = json!(
        "title: LSASS access\nid: b4467492-8bdc-420f-a680-875f8eb47db2\nlogsource: {product: windows, category: process_access}\ndetection:\n  sel: {EventID: '10', TargetImage|endswith: '/lsass.exe'}\n  condition: sel\n---\ntitle: Network\nid: unrelated-network\nlogsource: {product: zeek, category: network_connection}\ndetection: {sel: {Transport: udp}, condition: sel}\n"
    );
    v["snapshot"]["exceptions"][0]["filter_yaml"] = json!(
        "title: Site process access\nlogsource: {product: windows, category: process_access}\nfilter:\n  rules: [b4467492-8bdc-420f-a680-875f8eb47db2]\n  site: {'site.id|cased': paris}\n  behavior: {Image|endswith: '/csrss.exe', TargetImage|endswith: '/lsass.exe'}\n  condition: not (site and behavior)\n"
    );
    for mode in ["enforce", "observe"] {
        v["snapshot"]["exceptions"][0]["mode"] = json!(mode);
        let bytes = serde_json::to_vec(&v)?;
        let p = RegistryPackage::admit(
            &bytes,
            &package_digest(&bytes),
            &scope,
            &context,
            config.clone(),
        )?;
        let a = p.evaluate(&paris)?;
        assert_eq!(a.result.matches.len(), usize::from(mode == "observe"));
        assert_eq!(a.observations.len(), usize::from(mode == "observe"));
        assert_eq!(p.evaluate(&lyon)?.result.matches.len(), 1);
        assert_eq!(p.evaluate(&zeek)?.result.matches.len(), 1);
    }
    Ok(())
}
