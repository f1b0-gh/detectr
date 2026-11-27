use detectr::{AnalystGuide, Error, Package, Violation};
use enrichr::{digest, encode};
use serde_json::{Value, json};

fn guide_doc() -> Value {
    json!({"format":"detectr.analyst-guide/1","id":"process-context","version":"1.0.0",
        "name":"Process context","description":"Establish the process instance before asking about its binary.",
        "type":"investigation","body":"# Process identity\nUse the original process instance and event time.\n",
        "required_roles":["process_provenance"],"references":[]})
}
fn package_doc(pin: &str) -> Value {
    json!({"format":"detectr.package/1","id":"test","revision":"1","mode":"streaming",
        "rules":"title: LSASS access\nid: lsass\nlogsource: {product: windows, category: process_access}\ndetection: {sel: {TargetImage|endswith: '\\lsass.exe'}, condition: sel}\n---\ntitle: Other\nid: other\nlogsource: {product: windows, category: process_access}\ndetection: {sel: {Image: whoami.exe}, condition: sel}\n",
        "checks":[{"rule_id":"lsass","role":"process_provenance","source":"process","subject_field":"process.id","max_age":30}],
        "guidance":[{"rule_id":"lsass","guide_sha256":pin}]})
}
fn admit(doc: &Value) -> Result<AnalystGuide, Error> {
    let bytes = encode(doc)?;
    AnalystGuide::admit(&bytes, &digest(&bytes))
}

#[test]
fn guide_binds_exact_rule_package_and_required_roles() -> Result<(), Error> {
    let bytes = encode(&guide_doc())?;
    let guide = AnalystGuide::admit(&bytes, &digest(&bytes))?;
    let p = Package::admit(&encode(&package_doc(guide.pin()))?)?;
    assert_eq!(guide.pin(), digest(&bytes));
    assert_eq!(p.guidance().len(), 1);
    assert_eq!(p.guidance()[0].guide_sha256, guide.pin());
    assert!(guide.bind(&p, "lsass").is_ok());
    assert!(guide.bind(&p, "other").is_err());
    assert!(guide.bind(&p, "missing").is_err());
    let mut changed = package_doc(guide.pin());
    changed["checks"] = json!([]);
    let changed = Package::admit(&encode(&changed)?)?;
    assert!(guide.bind(&changed, "lsass").is_err());
    let mut changed_guide = guide_doc();
    changed_guide["body"] = json!("Changed guidance");
    let different = admit(&changed_guide);
    // A changed body is a different artifact even if its declared version is unchanged.
    assert!(different.is_ok());
    assert!(different?.bind(&p, "lsass").is_err());
    assert!(AnalystGuide::admit(&bytes, &"0".repeat(64)).is_err());
    Ok(())
}

#[test]
fn attachment_admission_refuses_unknown_rules_duplicates_and_bad_pins() -> Result<(), Error> {
    let pin = digest(&encode(&guide_doc())?);
    let base = package_doc(&pin);
    let mut cases = Vec::new();
    for (field, value) in [
        ("rule_id", json!("absent")),
        ("guide_sha256", json!("abc")),
        ("guide_sha256", json!("A".repeat(64))),
    ] {
        let mut doc = base.clone();
        doc["guidance"][0][field] = value;
        cases.push(doc);
    }
    let mut duplicate = base.clone();
    duplicate["guidance"] = json!([base["guidance"][0], base["guidance"][0]]);
    cases.push(duplicate);
    let mut extra = base.clone();
    extra["guidance"][0]["execute"] = json!(true);
    cases.push(extra);
    for doc in cases {
        assert!(Package::admit(&encode(&doc)?).is_err(), "{doc}");
    }
    let mut legacy = base.clone();
    legacy
        .as_object_mut()
        .ok_or(Error::Contract(Violation::Package))?
        .remove("guidance");
    let p = Package::admit(&encode(&legacy)?)?;
    assert!(p.guidance().is_empty());
    assert_ne!(p.pin(), Package::admit(&encode(&base)?)?.pin());
    for version in ["detectr.package/1", "detectr.package/2"] {
        let mut doc = base.clone();
        doc["format"] = json!(version);
        assert!(Package::admit(&encode(&doc)?).is_ok());
        doc["mode"] = json!("sql");
        assert_eq!(
            Package::admit(&encode(&doc)?).is_ok(),
            cfg!(feature = "sql")
        );
    }
    Ok(())
}

#[test]
fn guide_schema_is_closed_and_metadata_cannot_supply_execution_authority() -> Result<(), Error> {
    for (field, value) in [
        ("format", json!("detectr.analyst-guide/2")),
        ("id", json!("../process")),
        ("version", json!("01.2.3")),
        ("version", json!("1.0")),
        ("version", json!("1.0.0\nexecute: yes")),
        ("name", json!("Process\nversion: 9.0.0")),
        ("description", json!("")),
        ("type", json!("response")),
        ("body", json!("\u{0}")),
        (
            "required_roles",
            json!(["process_provenance", "process_provenance"]),
        ),
        ("required_roles", json!(["confidence"])),
        ("scripts", json!(["run.sh"])),
    ] {
        let mut doc = guide_doc();
        doc[field] = value;
        assert!(admit(&doc).is_err(), "{field}: {doc}");
    }
    let duplicate = br#"{"format":"detectr.analyst-guide/1","format":"detectr.analyst-guide/1"}"#;
    assert!(AnalystGuide::admit(duplicate, &digest(duplicate)).is_err());
    Ok(())
}

#[test]
fn guide_and_attachment_limits_are_exact() -> Result<(), Error> {
    let mut doc = guide_doc();
    doc["body"] = json!("x".repeat(32768));
    assert!(admit(&doc).is_ok());
    doc["body"] = json!("x".repeat(32769));
    assert!(admit(&doc).is_err());
    let mut bytes = encode(&guide_doc())?;
    bytes.resize(65536, b' ');
    assert!(AnalystGuide::admit(&bytes, &digest(&bytes)).is_ok());
    bytes.push(b' ');
    assert!(AnalystGuide::admit(&bytes, &digest(&bytes)).is_err());
    let pin = digest(&encode(&guide_doc())?);
    let mut p = package_doc(&pin);
    p["guidance"] = json!(
        (0..16)
            .map(|n| json!({"rule_id":"lsass","guide_sha256":digest(&[n])}))
            .collect::<Vec<_>>()
    );
    assert!(Package::admit(&encode(&p)?).is_ok());
    p["guidance"]
        .as_array_mut()
        .ok_or(Error::Contract(Violation::Package))?
        .push(json!({"rule_id":"lsass","guide_sha256":digest(&[16])}));
    assert!(Package::admit(&encode(&p)?).is_err());
    Ok(())
}

#[test]
fn one_guide_can_be_reused_but_roles_are_checked_per_rule() -> Result<(), Error> {
    let guide = admit(&guide_doc())?;
    let mut doc = package_doc(guide.pin());
    doc["guidance"] = json!([
        {"rule_id":"lsass","guide_sha256":guide.pin()},
        {"rule_id":"other","guide_sha256":guide.pin()}
    ]);
    let package = Package::admit(&encode(&doc)?)?;
    assert!(guide.bind(&package, "lsass").is_ok());
    assert!(guide.bind(&package, "other").is_err());
    let mut check = doc["checks"][0].clone();
    check["rule_id"] = json!("other");
    doc["checks"]
        .as_array_mut()
        .ok_or(Error::Contract(Violation::Package))?
        .push(check);
    let package = Package::admit(&encode(&doc)?)?;
    assert_eq!(guide.bind(&package, "other")?.index().rule_id, "other");
    assert_eq!(
        guide.bind(&package, "lsass")?.index().guide_sha256,
        guide.pin()
    );
    #[cfg(feature = "sql")]
    {
        let mut correlation_guide = guide_doc();
        correlation_guide["required_roles"] = json!([]);
        let guide = admit(&correlation_guide)?;
        let mut doc: Value =
            enrichr::decode(include_bytes!("../examples/sql-correlation-package.json"))?;
        doc["guidance"] = json!([{"rule_id":"repeated","guide_sha256":guide.pin()}]);
        let package = Package::admit(&encode(&doc)?)?;
        assert!(guide.bind(&package, "repeated").is_ok());
        assert!(guide.bind(&package, "selected").is_err());
    }
    Ok(())
}
