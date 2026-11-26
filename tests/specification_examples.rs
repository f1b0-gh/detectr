use detectr::observe_specification_case;
use enrichr::{decode, encode};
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
        let input: Value = decode(&std::fs::read(root.join(format!("{name}.json")))?)?;
        let expected: Value = decode(&std::fs::read(root.join(format!("{name}.expected.json")))?)?;
        assert_eq!(
            observe_specification_case(&encode(&input)?)?,
            expected,
            "{name}"
        );
    }
    Ok(())
}
