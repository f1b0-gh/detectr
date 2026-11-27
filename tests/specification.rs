use detectr::{DecisionDisposition, Error, observe_specification};
use enrichr::{digest, encode};
use serde_json::{Value, json};

fn input() -> Result<Value, Error> {
    let package: Value =
        enrichr::decode(include_bytes!("../examples/guidance/lsass/package.json"))?;
    let mut policy: Value =
        enrichr::decode(include_bytes!("../examples/guidance/lsass/policy.json"))?;
    policy["package_sha256"] = json!(digest(&encode(&package)?));
    Ok(
        json!({"format":"detectr.spec-case/1","implementation_sha256":"a".repeat(64),"package":package,"policy":policy,
        "batch":enrichr::decode::<Value>(include_bytes!("../examples/process-pivot-batch.json"))?,
        "snapshots":enrichr::decode::<Value>(include_bytes!("../examples/decision-snapshots.json"))?}),
    )
}
#[test]
fn specification_observes_the_real_guard_and_exact_process_request() -> Result<(), Error> {
    let mut input = input()?;
    let observation = observe_specification(&encode(&input)?)?;
    assert_eq!(observation.disposition, DecisionDisposition::Dismiss);
    assert!(observation.requests.is_empty());
    assert_eq!(
        observation.package_sha256,
        digest(&encode(&input["package"])?)
    );
    input["snapshots"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Evidence))?
        .retain(|s| s["source"] != "process");
    let observation = observe_specification(&encode(&input)?)?;
    assert_eq!(observation.disposition, DecisionDisposition::NeedsEvidence);
    let cases: Value = enrichr::decode(include_bytes!("../examples/guidance/lsass/cases.json"))?;
    let expected = cases["cases"]
        .as_array()
        .and_then(|a| a.iter().find(|c| c["id"] == "missing-process"))
        .ok_or(Error::Contract(detectr::Violation::Evidence))?;
    assert_eq!(
        enrichr::decode::<Value>(&encode(&observation.requests)?)?,
        expected["expected_requests"]
    );
    Ok(())
}
#[test]
fn specification_requires_the_actual_package_policy_and_one_matched_event() -> Result<(), Error> {
    for field in ["policy", "package", "batch", "format"] {
        let mut input = input()?;
        match field {
            "policy" => input["policy"]["package_sha256"] = json!("0".repeat(64)),
            "package" => input["package"]["revision"] = json!("changed"),
            "batch" => input["batch"]["events"] = json!([]),
            _ => input["format"] = json!("unsupported"),
        }
        assert!(observe_specification(&encode(&input)?).is_err(), "{field}");
    }
    Ok(())
}

#[test]
fn guard_boundary_agrees_with_full_native_path_and_keeps_matching_out_of_scope() -> Result<(), Error>
{
    let mut case = input()?;
    let native = observe_specification(&encode(&case)?)?;
    let guard = detectr::observe_guard_specification(&encode(&case)?)?;
    assert_eq!(encode(&native)?, encode(&guard)?);
    case["package"]["rules"] = json!("not a Sigma rule");
    case["policy"]["package_sha256"] = json!(digest(&encode(&case["package"])?));
    assert!(observe_specification(&encode(&case)?).is_err());
    // Qualification of the guard does not claim Sigma admission or matching.
    assert!(detectr::observe_guard_specification(&encode(&case)?).is_ok());
    Ok(())
}

#[cfg(not(feature = "sql"))]
#[test]
fn portable_admission_refuses_sql_explicitly() -> Result<(), Error> {
    let mut case = input()?;
    case["package"]["mode"] = json!("sql");
    assert!(matches!(
        detectr::Package::admit(&encode(&case["package"])?),
        Err(Error::Contract(detectr::Violation::Mode))
    ));
    Ok(())
}

#[test]
fn guard_preserves_all_authored_lsass_decisions_and_exact_requests() -> Result<(), Error> {
    let cases: Vec<Value> = enrichr::decode(include_bytes!(
        "../examples/authoring/lsass/specs/references/native-cases.json"
    ))?;
    assert_eq!(cases.len(), 10);
    for case in cases {
        let input = encode(&case["input"])?;
        let native = observe_specification(&input)?;
        let guard = detectr::observe_guard_specification(&input)?;
        assert_eq!(encode(&native)?, encode(&guard)?, "{}", case["id"]);
        assert_eq!(
            enrichr::decode::<Value>(&encode(&guard)?)?,
            case["expect"],
            "{}",
            case["id"]
        );
    }
    Ok(())
}

#[test]
fn qualification_observation_binds_declared_implementation_identity() -> Result<(), Error> {
    let mut case = input()?;
    case["implementation_sha256"] = json!("b".repeat(64));
    let guard = detectr::observe_guard_specification(&encode(&case)?)?;
    assert_eq!(
        enrichr::decode::<Value>(&encode(&guard)?)?["implementation_sha256"],
        case["implementation_sha256"]
    );
    case["implementation_sha256"] = json!("invalid");
    assert!(detectr::observe_guard_specification(&encode(&case)?).is_err());
    Ok(())
}
