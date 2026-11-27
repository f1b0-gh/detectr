//! Synthetic association-contract reports only; genuine lo-spec evidence is external.
#![allow(clippy::unwrap_used)]
use super::*;

fn put(files: &mut Files, name: &str, value: &Value) {
    files.insert(name.into(), encode(value).unwrap());
}
fn baseline(files: &mut Files) {
    let manifest = value(file(files, "references/cases.json").unwrap()).unwrap();
    let coverage: BTreeMap<_, _> = manifest["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| {
            (
                format!("{}:wasip3", case["id"].as_str().unwrap()),
                pin(case).unwrap(),
            )
        })
        .collect();
    let sources: BTreeMap<_, _> = files
        .iter()
        .filter(|(name, _)| name.ends_with(".md"))
        .map(|(name, bytes)| (name, digest(bytes)))
        .collect();
    let declarations = value(file(files, "bindings.json").unwrap()).unwrap();
    let lock = json!({"format":1,"spec_digest":pin(&sources).unwrap(),
        "bindings_digest":pin(&declarations).unwrap(),"coverage":coverage});
    put(files, "lo-spec.lock.json", &lock);
}
fn fixture() -> Files {
    let mut files = Files::from([
        (
            "index.md".into(),
            b"synthetic source: not a genuine lo-spec run".to_vec(),
        ),
        ("cases.md".into(), b"synthetic source locations".to_vec()),
        (
            "references/runtime.wasm".into(),
            b"synthetic component".to_vec(),
        ),
        (
            "references/Cargo.lock".into(),
            b"synthetic guest lock".to_vec(),
        ),
    ]);
    put(
        &mut files,
        "bindings.json",
        &json!({"format":1,"bindings":{"detectr.runtime":{
        "target":"wasip3","export":"evaluate","component":"references/runtime.wasm",
        "component_profile":"bounded-analysis-v1"}}}),
    );
    let implementation = json!({"format":"detectr.spec-implementation/1",
        "profile":"detectr.runtime-specification/1","lo_spec_target":"wasip3",
        "component_sha256":digest(file(&files,"references/runtime.wasm").unwrap()),
        "guest_lock_sha256":digest(file(&files,"references/Cargo.lock").unwrap()),
        "sources":{"historical/source.rs":digest(b"historical source")}});
    put(
        &mut files,
        "references/implementation.json",
        &implementation,
    );
    let implementation_pin = digest(file(&files, "references/implementation.json").unwrap());
    let fixtures = [
        (
            "matching-zero",
            include_bytes!("../../examples/specification-profiles/matching-zero.json").as_slice(),
            include_bytes!("../../examples/specification-profiles/matching-zero.expected.json")
                .as_slice(),
        ),
        (
            "stream",
            include_bytes!("../../examples/specification-profiles/stream.json").as_slice(),
            include_bytes!("../../examples/specification-profiles/stream.expected.json").as_slice(),
        ),
        (
            "ioc",
            include_bytes!("../../examples/specification-profiles/ioc.json").as_slice(),
            include_bytes!("../../examples/specification-profiles/ioc.expected.json").as_slice(),
        ),
    ];
    let cases: Vec<_> = fixtures
        .into_iter()
        .map(|(id, input, expected)| {
            let mut input = value(input).unwrap();
            let mut expected = value(expected).unwrap();
            input["implementation_sha256"] = json!(implementation_pin);
            expected["implementation_sha256"] = json!(implementation_pin);
            expected["input_sha256"] = json!(pin(&input).unwrap());
            json!({"id":id,"target":"wasip3","source":"cases.md","line":1,
            "binding":"detectr.runtime","input":input,"expect":expected})
        })
        .collect();
    put(
        &mut files,
        "references/cases.json",
        &json!({"format":"detectr.runtime-cases/1","cases":cases}),
    );
    baseline(&mut files);
    files
}
fn report(files: &Files) -> Value {
    let inventory = inventory(files).unwrap();
    let rows: Vec<_> = inventory.cases.values().map(|case| {
        let mut row = json!({"status":"passed","expected":case["expect"],"observed":case["expect"],
            "component_profile":COMPONENT_PROFILE});
        for key in ["id","target","source","line","binding"] { row[key] = case[key].clone(); }
        for key in ["spec_digest","binding_digest","artifact_digest","files_sha256"] { row[key] = inventory.public[key].clone(); }
        row
    }).collect();
    json!({"format":1,"verifier_profile":"lo-spec-native/1","status":"passed","target":"wasip3",
        "component_profile_approval":COMPONENT_PROFILE,"spec_digest":inventory.public["spec_digest"],
        "worker_digest":digest(b"synthetic worker"),"bridge_digest":digest(b"synthetic bridge"),"results":rows})
}
fn qualify(files: &Files, report: &Value) -> Result<Value, BuildError> {
    let bytes = encode(report).unwrap();
    let accepted = inventory(files)?;
    qualify_files(
        files,
        accepted.public["specs_sha256"].as_str().unwrap(),
        &bytes,
        &digest(&bytes),
    )
}
#[test]
fn synthetic_mixed_report_groups_exact_packages_and_zero_matches() {
    let files = fixture();
    let receipt = qualify(&files, &report(&files)).unwrap();
    let groups = receipt["observations"].as_array().unwrap();
    assert_eq!(groups.len(), 3);
    assert!(groups.iter().any(|g| g["package_kind"] == "ioc"
        && g["observation_profile"] == "detectr.ioc-spec-observation/1"));
    assert_eq!(receipt["cases"].as_array().unwrap().len(), 3);
}
#[test]
fn accepted_inventory_and_report_pins_refuse_mutation() {
    let mut files = fixture();
    let report = encode(&report(&files)).unwrap();
    let accepted = inventory(&files).unwrap().public["specs_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    for name in [
        "cases.md",
        "references/runtime.wasm",
        "references/Cargo.lock",
        "references/implementation.json",
    ] {
        let original = files[name].clone();
        files.get_mut(name).unwrap().push(b' ');
        assert!(
            qualify_files(&files, &accepted, &report, &digest(&report)).is_err(),
            "{name}"
        );
        files.insert(name.into(), original);
    }
    assert!(qualify_files(&files, &accepted, &report, &digest(b"other report")).is_err());
}
#[test]
fn report_requires_exact_coverage_profiles_and_observations() {
    let files = fixture();
    let original = report(&files);
    for mutation in 0..9 {
        let mut report = original.clone();
        match mutation {
            0 => {
                report["results"].as_array_mut().unwrap().pop();
            }
            1 => {
                let row = report["results"][0].clone();
                report["results"].as_array_mut().unwrap().push(row);
            }
            2 => report["results"][0]["id"] = json!("unexpected"),
            3 => report["results"][0]["observed"]["input_sha256"] = json!(digest(b"wrong")),
            4 => report["results"][0]["component_profile"] = json!("default"),
            5 => report["component_profile_approval"] = json!("default"),
            6 => report["results"][0]["source"] = json!("elsewhere.md"),
            7 => report["results"][0]["artifact_digest"] = json!(digest(b"wrong")),
            _ => report["results"][0]["input"] = json!({}),
        }
        assert!(qualify(&files, &report).is_err(), "mutation {mutation}");
    }
}
#[test]
fn manifest_refuses_stale_coverage_and_misgrouped_packages() {
    for mutation in 0..5 {
        let mut files = fixture();
        let mut manifest = value(file(&files, "references/cases.json").unwrap()).unwrap();
        match mutation {
            0 => {
                manifest["cases"].as_array_mut().unwrap().pop();
            }
            1 => {
                manifest["cases"][2]["expect"]["steps"][0]["receipt"]["package_sha256"] =
                    json!(digest(b"arbitrary sigma"))
            }
            2 => {
                manifest["cases"][1]["expect"]["steps"][0]["checkpoint"]["package_sha256"] =
                    json!(digest(b"wrong checkpoint"))
            }
            3 => manifest["cases"][0]["expect"]["input_sha256"] = json!(digest(b"other input")),
            _ => {
                manifest["cases"][0]["input"]["implementation_sha256"] =
                    json!(digest(b"other implementation"))
            }
        }
        put(&mut files, "references/cases.json", &manifest);
        if mutation != 0 {
            baseline(&mut files);
        }
        assert!(inventory(&files).is_err(), "mutation {mutation}");
    }
}

#[test]
fn runtime_binding_is_explicit_pure_and_unique() {
    let original = fixture();
    for mutation in 0..5 {
        let mut files = original.clone();
        let mut declaration = value(file(&files, "bindings.json").unwrap()).unwrap();
        match mutation {
            0 => declaration["bindings"]["detectr.runtime"]["component_profile"] = json!("default"),
            1 => declaration["bindings"]["detectr.runtime"]["export"] = json!("other"),
            2 => declaration["bindings"]["detectr.runtime"]["component"] = json!("../outside.wasm"),
            3 => declaration["bindings"]["detectr.runtime"]["provider"] = json!("external"),
            _ => {
                declaration["bindings"]["other"] =
                    declaration["bindings"]["detectr.runtime"].clone()
            }
        }
        put(&mut files, "bindings.json", &declaration);
        baseline(&mut files);
        assert!(inventory(&files).is_err(), "mutation {mutation}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn filesystem_bounds_apply_larger_limit_only_to_declared_component()
-> Result<(), Box<dyn std::error::Error>> {
    let run = crate::test_support::OwnedDir::new()?;
    for (name, bytes) in fixture() {
        let path = run.0.join(name);
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path, bytes)?;
    }
    fs::write(
        run.0.join("references/runtime.wasm"),
        vec![0; COMPONENT_LIMIT],
    )?;
    assert!(snapshot(&run.0).is_ok());
    fs::write(run.0.join("references/extra.wasm"), vec![0; FILE_LIMIT + 1])?;
    assert!(snapshot(&run.0).is_err());
    fs::remove_file(run.0.join("references/extra.wasm"))?;
    fs::write(
        run.0.join("references/runtime.wasm"),
        vec![0; COMPONENT_LIMIT + 1],
    )?;
    assert!(snapshot(&run.0).is_err());
    fs::write(run.0.join("references/runtime.wasm"), b"component")?;
    std::os::unix::fs::symlink("runtime.wasm", run.0.join("references/alias.wasm"))?;
    assert!(snapshot(&run.0).is_err());
    fs::remove_file(run.0.join("references/alias.wasm"))?;
    for index in 0..8 {
        fs::write(
            run.0.join(format!("source-{index}.txt")),
            vec![0; FILE_LIMIT],
        )?;
    }
    assert!(snapshot(&run.0).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn existing_scratch_directory_is_not_deleted() -> Result<(), Box<dyn std::error::Error>> {
    let root =
        Path::new("/tmp/detectr").join(format!("runtime-custody-test-{}-0", std::process::id()));
    fs::create_dir(&root)?;
    fs::write(root.join("keep"), b"existing")?;
    let _ = filesystem_bounds_apply_larger_limit_only_to_declared_component();
    let preserved = root.join("keep").exists();
    if root.exists() {
        fs::remove_dir_all(&root)?;
    }
    assert!(preserved, "failed creation deleted an existing directory");
    Ok(())
}
