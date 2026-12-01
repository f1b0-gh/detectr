use detectr::{Error, Violation, observe_specification_case};
use enrichr::{decode, digest, encode};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

#[test]
fn runtime_examples_match_independently_declared_complete_results()
-> Result<(), Box<dyn std::error::Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/specification-profiles");
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Inventory {
        format: String,
        cases: Vec<String>,
    }
    let inventory: Inventory = decode(&std::fs::read(root.join("cases.json"))?)?;
    assert_eq!(inventory.format, "detectr.specification-examples/1");
    assert!((1..=128).contains(&inventory.cases.len()));
    assert_eq!(
        inventory.cases.iter().collect::<BTreeSet<_>>().len(),
        inventory.cases.len()
    );
    for name in inventory.cases {
        assert!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        );
        let bytes = std::fs::read(root.join(format!("{name}.json")))?;
        let mut input: Value = decode(&bytes)?;
        input.sort_all_objects();
        let mut expected: Value =
            decode(&std::fs::read(root.join(format!("{name}.expected.json")))?)?;
        let observation = observe_specification_case(&encode(&input)?)
            .map_err(|error| format!("{name}: {error}"))?;
        assert_eq!(observation, expected, "{name}");
        if input["format"] == "detectr.stream-spec-case/1" {
            expected["input_sha256"] = Value::String(digest(&bytes));
            let from_file = observe_specification_case(&bytes)
                .map_err(|error| format!("{name}.json: {error}"))?;
            assert_eq!(from_file, expected, "{name}.json");
        }
    }
    Ok(())
}

#[test]
fn v8_stream_refuses_the_archived_v3_predecessor() -> Result<(), Box<dyn std::error::Error>> {
    let mut case: Value = decode(include_bytes!(
        "../examples/specification-profiles/rsigma-snapshot-3/stream.json"
    ))?;
    case.sort_all_objects();
    let archived: Value = decode(include_bytes!(
        "../examples/specification-profiles/rsigma-snapshot-3/stream.expected.json"
    ))?;
    let original = &archived["steps"][0];
    assert_eq!(original["checkpoint"]["state"]["version"], 3);
    assert_eq!(
        case["steps"][1]["task"]["predecessor_sha256"],
        original["receipt"]["checkpoint_sha256"]
    );
    assert!(matches!(
        observe_specification_case(&encode(&case)?),
        Err(Error::Contract(Violation::Source))
    ));
    Ok(())
}
