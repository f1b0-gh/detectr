#[path = "../examples/itdr/projection.rs"]
mod projection;
use detectr::{Error, Package, contracts::codec::digest, evaluate};
use projection::project;
use serde_json::{Value, json};

fn row(id: &str, actor: &str, outcome: &str, boundary: &str) -> Value {
    let mut v = json!({"kind":"itdr.cloud/1","fields":{"provider":"aws","source":"floci","event_id":id,"request_id":id,"actor":actor,"action":"object.write","outcome":outcome,"method":"PutObject","resource":"reports/selected/a","observed_at":"2026-12-17T10:00:00Z","time_source":"event","source_sha256":digest(id.as_bytes()),"withdrawal":boundary}});
    if boundary == "after" {
        v["fields"]["marker_sha256"] = json!(digest(b"marker"));
    }
    v
}

fn input(rows: &[Value]) -> Vec<u8> {
    rows.iter()
        .map(|r| format!("{r}\n"))
        .collect::<String>()
        .into_bytes()
}
#[test]
fn same_second_different_order_subject_and_outcome() -> Result<(), Error> {
    let bytes = input(&[
        row("1", "a", "success", "after"),
        row("2", "b", "success", "none"),
        row("3", "a", "denied", "none"),
        row("4", "a", "success", "none"),
    ]);
    let batch = project(
        &bytes,
        &digest(&bytes),
        "tenant",
        "local",
        &digest(b"receipt"),
    )?;
    let pkg = Package::admit(include_bytes!("../examples/itdr/package.json"))?;
    let result = evaluate(&pkg, &batch)?;
    assert_eq!(result.matches.len(), 1);
    assert_eq!(result.matches[0].event_id, batch.events[3].id);
    assert_eq!(result.matches[0].rule_id, "itdr-write-after-withdrawal");
    let other = project(
        &bytes,
        &digest(&bytes),
        "other",
        "local",
        &digest(b"receipt"),
    )?;
    assert_ne!(other.events[3].id, batch.events[3].id);
    Ok(())
}
#[test]
fn rejects_duplicate_unpinned_or_injected_rows() {
    let mut v = row("1", "a", "success", "after");
    let attempt = |bytes: Vec<u8>, pin: Option<String>| {
        project(
            &bytes,
            &pin.unwrap_or_else(|| digest(&bytes)),
            "tenant",
            "local",
            &digest(b"receipt"),
        )
    };
    assert!(attempt(input(&[v.clone(), v.clone()]), None).is_err());
    assert!(attempt(input(&[v.clone()]), Some(digest(b"bad"))).is_err());
    v["fields"]["itdr.withdrawn"] = json!("yes");
    assert!(attempt(input(&[v]), None).is_err());
}

#[test]
fn distinguishes_key_inventory_from_access() -> Result<(), Error> {
    let snapshot = |id: &str, state: &str| {
        json!({"kind":"itdr.cloud/1","fields":{
        "provider":"scaleway","source":"mockway","actor":"application","resource":id,
        "event_id":digest(id.as_bytes()),"source_sha256":digest(id.as_bytes()),"method":"ListApiKeys",
        "action":"credential.inventory","time_source":"acquisition","observed_at":"2026-12-17T10:00:00Z",
        "withdrawal":"before","outcome":state}})
    };
    let bytes = input(&[snapshot("removed", "absent"), snapshot("kept", "present")]);
    let batch = project(
        &bytes,
        &digest(&bytes),
        "tenant",
        "local",
        &digest(b"receipt"),
    )?;
    let pkg = Package::admit(include_bytes!("../examples/itdr/package.json"))?;
    let result = evaluate(&pkg, &batch)?;
    assert_eq!(result.matches.len(), 1);
    assert_eq!(result.matches[0].event_id, batch.events[1].id);
    assert_eq!(result.matches[0].rule_id, "itdr-key-after-withdrawal");
    Ok(())
}
