use detectr::{
    CorpusSelection, Error, Package, ProjectionPlan, SqlRoleSelection, prepare_sql_roles,
};
use enrichr::encode;
use serde_json::{Value, json};
fn source() -> Value {
    json!({"version":1,"source":{"dataset":"mixed.events","tenant":"dmz","tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{
    "database":"lake","table":"events","version":{"kind":"iceberg","table_uuid":"00000000-0000-0000-0000-000000000001","snapshot_id":42},
    "columns":{"tenant":"String","event_id":"String","ts":"DateTime64(6,'UTC')","process.executable":"String","process.entity_id":"String","destination.port":"Int64","profile":"String","mapping":"String","schema_sha256":"String","implementation_sha256":"String","normalized_record_id":"String"}}]},
    "window":{"from":1000000,"to":2000000,"history":1000000,"scan_from":0,"as_of":1999999}})
}
fn selection() -> CorpusSelection {
    CorpusSelection {
        profile: "sysmon/1".into(),
        mapping: "windows-zeek/3".into(),
        schema_sha256: "e658eb58756a1f412b80b5eb911408431e716dc7cef7d68bda04dcadfe81bf02".into(),
        implementation_sha256: "92d946b4085c8602cd793bf45aa021a037038fe04ed8e77bd9120e2c8a8274a3"
            .into(),
    }
}
fn projection() -> Result<ProjectionPlan, Error> {
    ProjectionPlan::admit(include_bytes!("fixtures/normalizr-v3/projection.json"))
}

fn package(condition: &str) -> Result<Package, Error> {
    Package::admit(&encode(
        &json!({"format":"detectr.package/2","id":"process-network","revision":"1","mode":"sql","checks":[],"rules":format!("title: process\nid: proc\nlogsource: {{product: windows, category: process_creation}}\ndetection: {{sel: {{process.executable: tool.exe}}, condition: '{condition}'}}\n---\ntitle: network\nid: net\nlogsource: {{product: network, category: connection}}\ndetection: {{sel: {{destination.port: 443}}, condition: sel}}\n---\ntitle: connection after creation\nid: chain\ncorrelation:\n  type: temporal_ordered\n  rules: [proc, net]\n  group-by: [process.entity_id]\n  timespan: 1s\n") }),
    )?)
}
fn roles() -> Vec<SqlRoleSelection> {
    let process = selection();
    let mut network = selection();
    network.profile = "sysmon/3".into();
    vec![
        SqlRoleSelection {
            role: "process".into(),
            rule_ids: vec!["proc".into()],
            selection: process,
        },
        SqlRoleSelection {
            role: "network".into(),
            rule_ids: vec!["net".into()],
            selection: network,
        },
    ]
}
#[test]
fn roles_select_before_identity_and_bind_original_scope() -> Result<(), Error> {
    let tasks = prepare_sql_roles(&package("1 of them")?, &source(), &projection()?, &roles())?;
    assert!(!tasks.is_empty());
    for task in tasks {
        let saved = task
            .query()
            .source_manifest()
            .ok_or(Error::Contract(detectr::Violation::Source))?;
        assert_eq!(saved["version"], 9);
        assert_eq!(
            saved["source"]["row_selection"]["any_of"]
                .as_array()
                .map(Vec::len),
            Some(2)
        );
        let sql = task.query().sql();
        assert!(sql.find("sysmon/1") < sql.find("GROUP BY"));
        assert!(sql.contains("sysmon/3"));
        assert!(rsigma_antalya_runner::source::SourceManifest::restore(saved).is_ok());
        let mut old = saved.clone();
        old["version"] = json!(8);
        assert!(rsigma_antalya_runner::source::SourceManifest::restore(&old).is_err());
    }
    Ok(())
}
#[test]
fn missing_conflicting_and_incompatible_roles_are_refused() -> Result<(), Error> {
    let p = package("sel")?;
    let s = source();
    let projection = projection()?;
    let mut r = roles();
    r[0].rule_ids.clear();
    assert!(prepare_sql_roles(&p, &s, &projection, &r).is_err());
    let mut r = roles();
    r[0].rule_ids.push("net".into());
    assert!(prepare_sql_roles(&p, &s, &projection, &r).is_err());
    let mut r = roles();
    r[1].selection.profile = "sysmon/1".into();
    assert!(prepare_sql_roles(&p, &s, &projection, &r).is_err());
    let mut r = roles();
    r[1].selection.schema_sha256 = "0".repeat(64);
    assert!(prepare_sql_roles(&p, &s, &projection, &r).is_err());
    Ok(())
}
#[test]
fn covered_roles_require_every_role_and_withhold_uncertain_temporal_work() -> Result<(), Error> {
    use detectr::coverage::*;
    let roles = roles();
    let p = package("sel")?;
    let projection = projection()?;
    let needs = vec![
        CoverageRequirement {
            tenant: "dmz".into(),
            role: "process".into(),
            source: "process-source".into(),
            window: Interval {
                from: 0,
                to: 2_000_000,
            },
            max_clock_error_us: 5,
            max_observation_age_us: 10,
        },
        CoverageRequirement {
            tenant: "dmz".into(),
            role: "network".into(),
            source: "network-source".into(),
            window: Interval {
                from: 0,
                to: 2_000_000,
            },
            max_clock_error_us: 5,
            max_observation_age_us: 10,
        },
    ];
    let mut evidence: Vec<_> = needs
        .iter()
        .map(|r| SourceCoverage {
            tenant: "dmz".into(),
            source: r.source.clone(),
            evidence_sha256: "a".repeat(64),
            observed_at_us: 2_000_010,
            complete: Some(Interval {
                from: -5,
                to: 2_000_005,
            }),
            progress_us: Some(2_000_005),
            clock_error_us: Some(0),
            gaps: vec![],
        })
        .collect();
    let coverage = detectr::SqlCoverageInput {
        requirements: &needs,
        sources: &evidence,
        evaluated_at_us: 2_000_010,
    };
    let result = detectr::prepare_sql_roles_covered(&p, &source(), &projection, &roles, &coverage)?;
    assert!(!result.tasks.is_empty());
    assert_eq!(result.role_selection_pins.len(), 2);
    let mut nanos = source();
    nanos["source"]["sources"][0]["columns"]["ts"] = json!("DateTime64(9,'UTC')");
    nanos["window"] = json!({"unit":"nanoseconds","from":1_000_000_001,"to":1_999_999_999,
        "as_of":1_999_999_998,"history":1_000_000_000,"scan_from":1});
    let exact = detectr::prepare_sql_roles_covered(&p, &nanos, &projection, &roles, &coverage)?;
    assert!(!exact.tasks.is_empty());
    let mut truncated = needs.clone();
    for requirement in &mut truncated {
        requirement.window.to -= 1;
    }
    let short = detectr::SqlCoverageInput {
        requirements: &truncated,
        ..coverage
    };
    assert!(detectr::prepare_sql_roles_covered(&p, &nanos, &projection, &roles, &short).is_err());
    let missing = detectr::SqlCoverageInput {
        requirements: &needs[..1],
        sources: &evidence[..1],
        evaluated_at_us: 2_000_010,
    };
    assert!(
        detectr::prepare_sql_roles_covered(&p, &source(), &projection, &roles, &missing).is_err()
    );
    let silence = detectr::SqlCoverageInput {
        requirements: &needs,
        sources: &evidence[..1],
        evaluated_at_us: 2_000_010,
    };
    assert!(
        detectr::prepare_sql_roles_covered(&p, &source(), &projection, &roles, &silence)?
            .tasks
            .is_empty()
    );
    // Even one microsecond can invert a close pair or change window membership.
    // This first authoritative profile conservatively requires zero clock error.
    for uncertainty in [1, 5] {
        evidence[0].clock_error_us = Some(uncertainty);
        let uncertain = detectr::SqlCoverageInput {
            requirements: &needs,
            sources: &evidence,
            evaluated_at_us: 2_000_010,
        };
        let result =
            detectr::prepare_sql_roles_covered(&p, &source(), &projection, &roles, &uncertain)?;
        assert!(result.temporal_uncertainty);
        assert!(result.tasks.is_empty());
    }
    Ok(())
}
