use detectr::{Error, Package, plan_sql};
use enrichr::encode;
use serde_json::json;

fn execution_source() -> serde_json::Value {
    json!({"version":1,"source":{"dataset":"events-v1","tenant":"acme",
        "tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{
        "database":"default","table":"detectr_fixture",
        "version":{"kind":"sealed_hot","table_uuid":"00000000-0000-0000-0000-000000000001"},
        "columns":{"tenant":"String","event_id":"String","ts":"DateTime64(6,'UTC')","E":"String"}}]},
        "window":{"from":1000000,"to":2000000,"history":0,"scan_from":1000000,"as_of":1999999}})
}

#[test]
fn executable_tasks_keep_the_prepared_parameters_and_authority_binding() -> Result<(), Error> {
    let package = Package::admit(&encode(
        &json!({"format":"detectr.package/1","id":"sql","revision":"v1","mode":"sql","checks":[],
        "rules":"title: selected\nid: selected\nlogsource: {product: network, category: connection}\ndetection: {sel: {E: a}, condition: sel}\n"}),
    )?)?;
    let mut tasks = detectr::prepare_sql(&package, &execution_source())?;
    assert_eq!(tasks.len(), 1);
    let task = tasks
        .pop()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    assert_eq!(task.query().rule_id(), "selected");
    let parameters = task.query().parameters();
    assert!(
        matches!(parameters.get("rsigma_tenant"), Some(antalya_rs::Parameter::String(s)) if s=="acme")
    );
    for (name, expected) in [
        ("rsigma_scan_from", 1_000_000),
        ("rsigma_as_of", 1_999_999),
        ("rsigma_emit_from", 1_000_000),
    ] {
        assert!(
            matches!(parameters.get(name), Some(antalya_rs::Parameter::Int64(value)) if *value==expected)
        );
    }
    let query_id = task.query().query_id().to_owned();
    let (approved, binding) = task.authorize(
        antalya_rs::Endpoint::parse("https://localhost:8443")?,
        antalya_rs::AuthorizationContext {
            receipt_id: "grant-1".into(),
            expected_principal: "reader".into(),
        },
        "task-1",
    )?;
    assert_eq!(approved.query_id(), query_id);
    let descriptor = serde_json::to_value(binding.descriptor()).map_err(enrichr::Error::from)?;
    assert_eq!(descriptor["package_sha256"], package.pin());
    assert_eq!(
        descriptor["source_sha256"],
        enrichr::digest(&encode(&execution_source())?)
    );
    assert_eq!(descriptor["logical_run"], "task-1");
    assert_eq!(descriptor["tenant"], "acme");
    assert_eq!(descriptor["rule_id"], "selected");
    assert_eq!(descriptor["window"]["as_of"], 1999999);
    let denied = detectr::prepare_sql(&package, &execution_source())?
        .pop()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    assert!(
        denied
            .authorize(
                antalya_rs::Endpoint::parse("https://localhost:8443")?,
                antalya_rs::AuthorizationContext {
                    receipt_id: "grant-1".into(),
                    expected_principal: "reader".into()
                },
                ""
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn sql_planning_binds_snapshot_tenant_and_time_without_execution() -> Result<(), Error> {
    let p = json!({"format":"detectr.package/1","id":"sql","revision":"v1","mode":"sql","checks":[],
        "rules":"title: selected\nid: 49f487da-7466-4025-9ee0-55ac847e418c\nlogsource: {category: process_access, product: windows}\ndetection:\n  sel:\n    target.process.executable|endswith: '/lsass.exe'\n  condition: sel\n"});
    let p = Package::admit(&encode(&p)?)?;
    let mut source = json!({"version":1,"source":{"dataset":"normalizr.event/2","tenant":"acme",
        "tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{
        "database":"default","table":"detectr_fixture",
        "version":{"kind":"sealed_hot","table_uuid":"00000000-0000-0000-0000-000000000001"},
        "columns":{"tenant":"String","event_id":"String","ts":"DateTime64(6,'UTC')","target.process.executable":"String"}}]},
        "window":{"from":1000000,"to":2000000,"history":0,"scan_from":1000000,"as_of":1999999}});
    let plan = plan_sql(&p, &source)?;
    assert_eq!(plan.queries.len(), 1);
    assert!(plan.queries[0].sql.contains("rsigma_scan_from"));
    assert!(plan.queries[0].sql.contains("tenant"));
    assert_eq!(plan.source["window"]["as_of"], 1999999);
    source["window"]["to"] = json!(0);
    assert!(plan_sql(&p, &source).is_err());
    Ok(())
}

fn correlation_package(window: &str) -> serde_json::Value {
    let window = if window == "session" {
        "session\n  gap: 1s"
    } else {
        window
    };
    json!({"format":"detectr.package/2","id":"sql-correlations","revision":"v1","mode":"sql","checks":[],
        "rules":format!("title: selected\nid: selected\nlogsource: {{product: network, category: connection}}\ndetection: {{sel: {{E: a}}, condition: sel}}\n---\ntitle: repeated\nid: repeated\ncorrelation:\n  type: event_count\n  rules: [selected]\n  group-by: [E]\n  timespan: 1s\n  window: {window}\n  condition: {{gte: 2}}\n")})
}

#[test]
fn sql_correlations_use_the_backends_window_profiles() -> Result<(), Error> {
    use rsigma_antalya_runner::alerts::{HitAnchor, HitProfile};
    for window in ["sliding", "tumbling", "session"] {
        let p = Package::admit(&encode(&correlation_package(window))?)?;
        let mut source = execution_source();
        source["window"]["history"] = json!(1_000_000);
        source["window"]["scan_from"] = json!(0);
        if window == "session" {
            source["version"] = json!(5);
            source["window"]["session_history"] = json!(0);
        }
        let tasks = detectr::prepare_sql(&p, &source)?;
        let correlation = tasks
            .iter()
            .find(|t| t.query().rule_id() == "repeated")
            .ok_or(Error::Contract(detectr::Violation::Rules))?;
        let Some(HitProfile::Correlation { groups, anchor }) = correlation.query().hit_profile()
        else {
            return Err(Error::Contract(detectr::Violation::Mode));
        };
        assert_eq!(groups, &["E"]);
        assert!(matches!(
            (window, anchor),
            ("sliding", HitAnchor::Evaluation)
                | ("tumbling", HitAnchor::Bucket { .. })
                | ("session", HitAnchor::Session { .. })
        ));
        source["window"]["history"] = json!(0);
        source["window"]["scan_from"] = json!(1_000_000);
        assert!(detectr::prepare_sql(&p, &source).is_err());
    }
    Ok(())
}

#[test]
fn sql_correlation_admission_refuses_unsupported_evidence_and_ambiguous_ids() -> Result<(), Error> {
    let base = correlation_package("sliding");
    for (key, value) in [
        ("format", json!("detectr.package/1")),
        ("stream", json!({})),
    ] {
        let mut invalid = base.clone();
        invalid[key] = value;
        assert!(Package::admit(&encode(&invalid)?).is_err(), "{key}");
    }
    let mut invalid = base.clone();
    let rules = base["rules"]
        .as_str()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    invalid["rules"] = json!(rules.replace("id: repeated", "id: selected"));
    assert!(Package::admit(&encode(&invalid)?).is_err());
    Ok(())
}

#[test]
fn sql_correlation_bounds_and_engine_attributes_are_explicit() -> Result<(), Error> {
    let base = correlation_package("session");
    let rules = base["rules"]
        .as_str()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    for changed in [
        rules.replace("gap: 1s", "gap: 86401s"),
        rules.replace("timespan: 1s", "timespan: 86401s"),
        rules.replace("id: repeated", "id: repeated\nrsigma.suppress: 10s"),
        rules.replace("group-by: [E]", "group-by: [E,E]"),
        rules.replace("group-by: [E]", "group-by: [a,b,c,d,e,f,g,h,i]"),
        rules.replace("id: selected", "id: selected\nname: repeated"),
    ] {
        let mut p = base.clone();
        p["rules"] = json!(changed);
        assert!(Package::admit(&encode(&p)?).is_err(), "{}", p["rules"]);
    }
    let original = rules.to_owned();
    let mut many = base;
    let (_, correlation) = original
        .split_once("---")
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    let mut rules = original.clone();
    for i in 0..8 {
        rules.push_str(&format!(
            "---{}",
            correlation.replace("id: repeated", &format!("id: extra-{i}"))
        ));
    }
    many["rules"] = json!(rules);
    assert!(Package::admit(&encode(&many)?).is_err());
    Ok(())
}

#[test]
fn sql_preparation_preserves_all_eight_correlation_kinds() -> Result<(), Error> {
    for kind in [
        "event_count",
        "value_count",
        "value_sum",
        "value_avg",
        "value_median",
        "value_percentile",
        "temporal",
        "temporal_ordered",
    ] {
        let mut doc = correlation_package("sliding");
        let rules = doc["rules"]
            .as_str()
            .ok_or(Error::Contract(detectr::Violation::Rules))?;
        let rules = rules.replace("type: event_count", &format!("type: {kind}"));
        doc["rules"] = json!(if kind.starts_with("value_") {
            rules.replace("condition: {gte: 2}", "condition: {field: N, gte: 2}")
        } else {
            rules
        });
        let p = Package::admit(&encode(&doc)?)?;
        let mut source = execution_source();
        source["source"]["sources"][0]["columns"]["N"] = json!("Int64");
        source["window"]["history"] = json!(1_000_000);
        source["window"]["scan_from"] = json!(0);
        let tasks = detectr::prepare_sql(&p, &source)?;
        assert!(
            tasks.iter().any(|t| t.query().rule_id() == "repeated"),
            "{kind}"
        );
    }
    Ok(())
}

#[test]
fn evidence_tasks_bind_explicit_deployment_and_exact_interval() -> Result<(), Error> {
    let mut doc = correlation_package("sliding");
    doc["checks"] = json!([{"rule_id":"repeated","role":"asset_criticality","source":"cmdb","subject_field":"E","max_age":30}]);
    let p = Package::admit(&encode(&doc)?)?;
    let mut source = execution_source();
    source["window"]["history"] = json!(1_000_000);
    source["window"]["scan_from"] = json!(0);
    let config = rsigma_antalya_runner::deployment::DeploymentConfig {
        tenant: "acme".into(),
        stream: "connections".into(),
        release: p.pin().into(),
        rule_id: "repeated".into(),
        compiler: [7; 32],
        origin: 0,
        cadence: 1_000_000,
        allowed_lateness: 0,
        page_limit: 1,
        session_history: None,
    };
    assert!(detectr::prepare_sql(&p, &source).is_err());
    let task = detectr::prepare_sql_evidence(&p, &source, config.clone())?;
    assert_eq!(task.query().rule_id(), "repeated");
    let retained: serde_json::Value = enrichr::decode(&task.deployment_bytes()?)?;
    assert_eq!(retained["config"]["compiler"], json!([7; 32].to_vec()));
    assert_eq!(retained["config"]["release"], p.pin());
    for field in ["tenant", "release", "rule", "interval"] {
        let mut invalid = config.clone();
        match field {
            "tenant" => invalid.tenant = "other".into(),
            "release" => invalid.release = "other".into(),
            "rule" => invalid.rule_id = "selected".into(),
            _ => invalid.cadence = 2_000_000,
        }
        assert!(
            detectr::prepare_sql_evidence(&p, &source, invalid).is_err(),
            "{field}"
        );
    }
    Ok(())
}
