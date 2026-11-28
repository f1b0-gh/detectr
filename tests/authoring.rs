mod support;
use detectr::{AnalystGuide, DecisionPolicy, Package};
use enrichr::digest;
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
struct Run(support::OwnedDir);
impl Run {
    fn new() -> Result<Self> {
        let path = support::OwnedDir::new()?;
        fs::create_dir(path.join("src"))?;
        Ok(Self(path))
    }
    fn source(&self, name: &str, bytes: impl AsRef<[u8]>) -> Result {
        let path = self.0.join("src").join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, bytes)?;
        Ok(())
    }
    fn manifest(&self, value: &Value) -> Result {
        self.source("detection.yml", serde_json::to_vec_pretty(value)?)
    }
    fn build(&self, out: &str) -> Result<Output> {
        Ok(Command::new(env!("CARGO_BIN_EXE_detectr"))
            .args(["build"])
            .arg(self.0.join("src"))
            .arg(self.0.join(out))
            .output()?)
    }
}
fn minimal(run: &Run) -> Result<Value> {
    run.source("rules/lsass.yml", b"title: LSASS access\nid: lsass\nlogsource: {product: windows, category: process_access}\ndetection: {sel: {TargetImage|endswith: '\\lsass.exe'}, condition: sel}\n")?;
    Ok(
        json!({"apiVersion":"detectr.authoring/1", "id":"lsass", "revision":"1", "mode":"streaming", "rules":["rules/lsass.yml"]}),
    )
}
fn full(run: &Run) -> Result<Value> {
    let mut doc = minimal(run)?;
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/guidance/lsass");
    let package: Value = serde_json::from_slice(&fs::read(fixture.join("package.json"))?)?;
    let mut checks = package["checks"].clone();
    for check in checks.as_array_mut().ok_or("checks")? {
        check["max_age"] = json!("30s");
    }
    doc["checks"] = checks;
    run.source(
        "skills/triage/SKILL.md",
        fs::read(fixture.join("SKILL.md"))?,
    )?;
    run.source(
        "knowledge/rationale.md",
        fs::read(fixture.join("rationale.md"))?,
    )?;
    doc["guides"] = json!([{"id":"lsass", "rule_id":"lsass", "skill":"skills/triage/SKILL.md", "required_roles":["process_provenance","asset_criticality","hash_reputation","activity_authorization"], "references":[{"id":"rationale","title":"Evidence obligations","description":"Read for evidence context.","file":"knowledge/rationale.md"}]}]);
    let mut policy: Value = serde_json::from_slice(&fs::read(fixture.join("policy.json"))?)?;
    let object = policy.as_object_mut().ok_or("policy")?;
    object.remove("format");
    object.remove("package_sha256");
    doc["policies"] = json!([policy]);
    Ok(doc)
}
#[test]
fn builds_real_yaml_without_manual_digests() -> Result {
    let run = Run::new()?;
    minimal(&run)?;
    run.source("detection.yml", "apiVersion: detectr.authoring/1\nid: lsass\nrevision: '1'\nmode: streaming\nrules:\n  - rules/lsass.yml\nchecks:\n  - rule_id: lsass\n    role: asset_criticality\n    source: cmdb\n    subject_field: host.id\n    max_age: 5m\n")?;
    let result = run.build("out")?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let bytes = fs::read(run.0.join("out/package.json"))?;
    Package::admit(&bytes)?;
    let value: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(value["checks"][0]["max_age"], 300);
    assert_eq!(value["format"], "detectr.package/1");
    Ok(())
}
#[test]
fn guides_policies_and_lock_are_bound_and_deterministic() -> Result {
    let run = Run::new()?;
    run.manifest(&full(&run)?)?;
    for output in ["one", "two"] {
        let r = run.build(output)?;
        assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    }
    let out = run.0.join("one");
    let package = Package::admit(&fs::read(out.join("package.json"))?)?;
    let guide_bytes = fs::read(out.join("guides/lsass.json"))?;
    let guide = AnalystGuide::admit(&guide_bytes, &digest(&guide_bytes))?;
    let bound = guide.bind(&package, "lsass")?;
    let skill = fs::read_to_string(run.0.join("src/skills/triage/SKILL.md"))?;
    assert_eq!(bound.skill_markdown()?, skill);
    bound.reference(
        "rationale",
        &fs::read(out.join("references/lsass/rationale.md"))?,
    )?;
    let lock: Value = serde_json::from_slice(&fs::read(out.join("package.lock"))?)?;
    assert_eq!(lock["format"], "detectr.authoring-lock/1");
    for (path, hash) in lock["sources"].as_object().ok_or("sources")? {
        assert_eq!(
            hash,
            &json!(digest(&fs::read(run.0.join("src").join(path))?))
        );
    }
    for (path, hash) in lock["artifacts"].as_object().ok_or("artifacts")? {
        let bytes = fs::read(out.join(path))?;
        assert_eq!(hash, &json!(digest(&bytes)));
        assert_eq!(bytes, fs::read(run.0.join("two").join(path))?);
        if path.starts_with("policies/") {
            DecisionPolicy::admit(&package, &bytes, &digest(&bytes))?;
        }
    }
    assert_eq!(
        fs::read(out.join("package.lock"))?,
        fs::read(run.0.join("two/package.lock"))?
    );
    Ok(())
}
#[test]
fn invalid_authoring_never_creates_output() -> Result {
    let cases = [
        (
            "duration",
            json!([{"rule_id":"lsass","role":"asset_criticality","source":"asset","subject_field":"host.id","max_age":"1.5m"}]),
        ),
        (
            "duration",
            json!([{"rule_id":"lsass","role":"asset_criticality","source":"asset","subject_field":"host.id","max_age":"18446744073709551615d"}]),
        ),
        (
            "duration",
            json!([{"rule_id":"lsass","role":"asset_criticality","source":"asset","subject_field":"host.id","max_age":"0s"}]),
        ),
        ("path", json!(["../outside.yml"])),
        ("path", json!(["/etc/passwd"])),
        ("path", json!(["rules//lsass.yml"])),
        ("path", json!(["rules/missing.yml"])),
        ("unknown", json!(true)),
    ];
    for (kind, value) in cases {
        let run = Run::new()?;
        let mut doc = minimal(&run)?;
        doc[match kind {
            "duration" => "checks",
            "path" => "rules",
            _ => "surprise",
        }] = value;
        run.manifest(&doc)?;
        let result = run.build("out")?;
        assert!(!result.status.success(), "accepted {kind}");
        assert!(result.stdout.is_empty());
        assert!(!run.0.join("out").exists());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("detection.yml"),
            "missing context: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    Ok(())
}
#[test]
fn yaml_tricks_and_excess_size_are_refused() -> Result {
    for suffix in [
        "\nid: duplicate\n",
        "\nunknown: &a hello\n",
        "\nunknown: !thing value\n",
        "\n---\nid: second\n",
        "\n'<<': {}\n",
    ] {
        let run = Run::new()?;
        minimal(&run)?;
        run.source("detection.yml",format!("apiVersion: detectr.authoring/1\nid: lsass\nrevision: '1'\nmode: streaming\nrules: [rules/lsass.yml]\n{suffix}"))?;
        assert!(!run.build("out")?.status.success());
        assert!(!run.0.join("out").exists());
    }
    let run = Run::new()?;
    run.source("detection.yml", vec![b' '; 65537])?;
    assert!(!run.build("out")?.status.success());
    assert!(!run.0.join("out").exists());
    Ok(())
}
#[test]
fn refuses_existing_output_without_changing_it() -> Result {
    let run = Run::new()?;
    run.manifest(&minimal(&run)?)?;
    fs::create_dir(run.0.join("out"))?;
    fs::write(run.0.join("out/sentinel"), "keep")?;
    assert!(!run.build("out")?.status.success());
    assert_eq!(fs::read_to_string(run.0.join("out/sentinel"))?, "keep");
    assert_eq!(fs::read_dir(run.0.join("out"))?.count(), 1);
    Ok(())
}
#[cfg(unix)]
#[test]
fn refuses_symlink_sources_and_directories() -> Result {
    use std::os::unix::fs::symlink;
    for directory in [false, true] {
        let run = Run::new()?;
        let doc = minimal(&run)?;
        run.manifest(&doc)?;
        let relative = if directory {
            "rules"
        } else {
            "rules/lsass.yml"
        };
        let source = run.0.join("src").join(relative);
        let moved = run.0.join("moved");
        fs::rename(&source, &moved)?;
        symlink(&moved, &source)?;
        assert!(!run.build("out")?.status.success());
        assert!(!run.0.join("out").exists());
    }
    Ok(())
}
#[test]
fn missing_roles_invalid_policy_and_reference_are_refused() -> Result {
    for kind in ["roles", "policy", "reference", "metadata"] {
        let run = Run::new()?;
        let mut doc = full(&run)?;
        match kind {
            "roles" => doc["guides"][0]["required_roles"] = json!(["domain_context"]),
            "policy" => doc["policies"][0]["profile"] = json!("unknown"),
            "reference" => run.source("knowledge/rationale.md", [0xff, 0xfe])?,
            _ => run.source(
                "skills/triage/SKILL.md",
                "---\nname: Test\ndescription: test\ntype: triage\nversion: nope\n---\nBody\n",
            )?,
        }
        run.manifest(&doc)?;
        let result = run.build("out")?;
        assert!(!result.status.success(), "accepted {kind}");
        assert!(!run.0.join("out").exists());
    }
    Ok(())
}

#[test]
fn non_ascii_duration_is_a_diagnostic_not_a_panic() -> Result {
    let run = Run::new()?;
    let mut doc = minimal(&run)?;
    doc["checks"] = json!([{"rule_id":"lsass","role":"asset_criticality","source":"cmdb","subject_field":"host.id","max_age":"5秒"}]);
    run.manifest(&doc)?;
    let result = run.build("out")?;
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("max_age") && !stderr.contains("panicked"),
        "{stderr}"
    );
    Ok(())
}

#[test]
fn correlation_files_select_the_existing_stream_and_sql_profiles() -> Result {
    let fixture: Value = serde_json::from_slice(include_bytes!("../examples/stream-package.json"))?;
    for mode in ["streaming", "sql"] {
        let run = Run::new()?;
        let mut doc = minimal(&run)?;
        doc["mode"] = json!(mode);
        let parts: Vec<_> = fixture["rules"]
            .as_str()
            .ok_or("rules")?
            .split("\n---\n")
            .collect();
        let mut paths = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            let name = format!("rules/{i}.yml");
            run.source(&name, format!("# Sigma source\n---\n{part}"))?;
            paths.push(name);
        }
        doc["rules"] = json!(paths);
        run.manifest(&doc)?;
        let result = run.build("out")?;
        if mode == "sql" && !cfg!(feature = "sql-admission") {
            assert!(!result.status.success());
            assert!(!run.0.join("out/package.json").exists());
            continue;
        }

        assert!(
            result.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let bytes = fs::read(run.0.join("out/package.json"))?;
        Package::admit(&bytes)?;
        let value: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(value["format"], "detectr.package/2");
        assert_eq!(value["mode"], mode);
    }
    Ok(())
}
#[test]
fn source_count_and_combined_rule_size_are_bounded() -> Result {
    let run = Run::new()?;
    let mut doc = minimal(&run)?;
    let rule = fs::read_to_string(run.0.join("src/rules/lsass.yml"))?;
    for i in 0..2 {
        run.source(
            &format!("rules/large{i}.yml"),
            format!(
                "{}\n# {}\n",
                rule.replace("id: lsass", &format!("id: rule{i}")),
                "x".repeat(140_000)
            ),
        )?;
    }
    doc["rules"] = json!(["rules/large0.yml", "rules/large1.yml"]);
    run.manifest(&doc)?;
    assert!(!run.build("out")?.status.success());
    assert!(!run.0.join("out").exists());
    let run = Run::new()?;
    let mut doc = minimal(&run)?;
    let mut guides = Vec::new();
    for i in 0..4 {
        let name = format!("skill{i}.md");
        run.source(
            &name,
            "---\nname: Test\ndescription: Test guide\ntype: triage\nversion: '1.0.0'\n---\nBody\n",
        )?;
        let mut refs = Vec::new();
        for j in 0..16 {
            let path = format!("ref{i}-{j}.md");
            run.source(&path, "Evidence context.")?;
            refs.push(json!({"id":format!("ref{j}"),"file":path,"title":"Context","description":"Read for context."}));
        }
        guides.push(
            json!({"id":format!("guide{i}"),"rule_id":"lsass","skill":name,"references":refs}),
        );
    }
    doc["guides"] = json!(guides);
    run.manifest(&doc)?;
    let result = run.build("out")?;
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("64 source files"));
    assert!(!run.0.join("out").exists());
    Ok(())
}
#[test]
fn shipped_editable_example_runs_the_existing_diagnostic_guard() -> Result {
    use detectr::{Batch, DecisionDisposition, RetainedDecisionEvidence, decide, evaluate};
    let run = Run::new()?;
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/authoring/lsass");
    // This native regression checks the authored runtime package without requiring
    // provisioned external tools. check-specifications.py exercises declared specs.
    let mut manifest: Value = serde_yaml_bw::from_slice(&fs::read(fixture.join("detection.yml"))?)?;
    manifest.as_object_mut().ok_or("manifest")?.remove("specs");
    run.manifest(&manifest)?;
    for name in [
        "rules/lsass.yml",
        "skills/triage/SKILL.md",
        "knowledge/rationale.md",
        "knowledge/qualification.md",
        "knowledge/cases.json",
    ] {
        run.source(name, fs::read(fixture.join(name))?)?;
    }
    let source = run.0.join("src");
    let result = Command::new(env!("CARGO_BIN_EXE_detectr"))
        .arg("build")
        .arg(&source)
        .arg(run.0.join("out"))
        .output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let package = Package::admit(&fs::read(run.0.join("out/package.json"))?)?;
    let policy_bytes = fs::read(run.0.join("out/policies/0.json"))?;
    let policy = DecisionPolicy::admit(&package, &policy_bytes, &digest(&policy_bytes))?;
    let batch: Batch = enrichr::decode(include_bytes!("../examples/process-pivot-batch.json"))?;
    let matched = evaluate(&package, &batch)?;
    assert_eq!(matched.matches.len(), 1);
    let observation = matched.matches.first().ok_or("match")?;
    let snapshot_bytes = include_bytes!("../examples/decision-snapshots.json");
    let snapshots: Vec<enrichr::Snapshot> = enrichr::decode(snapshot_bytes)?;
    let evidence = snapshots
        .iter()
        .map(|snapshot| {
            let bytes = enrichr::encode(snapshot)?;
            RetainedDecisionEvidence::admit(&bytes, &digest(&bytes))
        })
        .collect::<std::result::Result<Vec<_>, detectr::Error>>()?;
    let result = decide(&package, &batch, observation, &policy, &evidence)?;
    assert_eq!(result.disposition(), DecisionDisposition::Dismiss);
    Ok(())
}

#[test]
fn known_yaml_fields_cannot_hide_aliases_or_custom_tags() -> Result {
    for id in ["&id lsass", "!custom lsass", "["] {
        let run = Run::new()?;
        minimal(&run)?;
        run.source("detection.yml",format!("apiVersion: detectr.authoring/1\nid: {id}\nrevision: '1'\nmode: streaming\nrules: [rules/lsass.yml]\n"))?;
        assert!(!run.build("out")?.status.success());
        assert!(!run.0.join("out").exists());
    }
    Ok(())
}
#[test]
fn sigma_diagnostic_names_the_source_file() -> Result {
    let run = Run::new()?;
    run.manifest(&minimal(&run)?)?;
    run.source(
        "rules/lsass.yml",
        "title: Broken\nid: lsass\nlogsource: {product: windows}\n",
    )?;
    let result = run.build("out")?;
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("rules/lsass.yml"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}

#[test]
fn adding_a_rule_preserves_block_scalar_matching_with_and_without_final_newline() -> Result {
    use detectr::{Batch, evaluate};
    for ending in ["", "\n", "\n\n"] {
        let run = Run::new()?;
        let mut doc = minimal(&run)?;
        let first = format!(
            "title: Literal\nid: literal\nlogsource: {{product: windows, category: process_access}}\ndetection:\n  condition: sel\n  sel:\n    TargetImage: |+\n      alpha{ending}"
        );
        run.source("rules/first.yml", &first)?;
        doc["rules"] = json!(["rules/first.yml"]);
        run.manifest(&doc)?;
        assert!(run.build("single")?.status.success());
        doc["rules"] = json!(["rules/first.yml", "rules/lsass.yml"]);
        run.manifest(&doc)?;
        let result = run.build("combined")?;
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let mut batch: Value =
            serde_json::from_slice(include_bytes!("../examples/process-pivot-batch.json"))?;
        batch["events"][0]["fields"]["TargetImage"] = json!(format!("alpha{ending}"));
        let batch: Batch = serde_json::from_value(batch)?;
        let direct = Package::admit(&enrichr::encode(
            &json!({"format":"detectr.package/1","id":"oracle","revision":"1","mode":"streaming","checks":[],"rules":first}),
        )?)?;
        assert_eq!(
            evaluate(&direct, &batch)?.matches.len(),
            1,
            "oracle {ending:?}"
        );
        for out in ["single", "combined"] {
            let package = Package::admit(&fs::read(run.0.join(out).join("package.json"))?)?;
            assert_eq!(
                evaluate(&package, &batch)?.matches.len(),
                1,
                "{out}, ending {ending:?}"
            );
        }
    }
    Ok(())
}
#[test]
fn collection_actions_can_reference_previous_files() -> Result {
    use detectr::{Batch, evaluate};
    let run = Run::new()?;
    let mut doc = minimal(&run)?;
    run.source("rules/repeat.yml", "action: repeat\nid: second\n")?;
    doc["rules"] = json!(["rules/lsass.yml", "rules/repeat.yml"]);
    run.manifest(&doc)?;
    let result = run.build("out")?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let package = Package::admit(&fs::read(run.0.join("out/package.json"))?)?;
    let batch: Batch = enrichr::decode(include_bytes!("../examples/process-pivot-batch.json"))?;
    assert_eq!(evaluate(&package, &batch)?.matches.len(), 2);
    Ok(())
}
#[test]
fn nonfinite_yaml_values_cannot_disappear_into_optional_fields() -> Result {
    for value in [".nan", ".inf", "-.inf"] {
        let run = Run::new()?;
        minimal(&run)?;
        run.source("detection.yml",format!("apiVersion: detectr.authoring/1\nid: lsass\nrevision: '1'\nmode: streaming\nrules: [rules/lsass.yml]\nstream: {value}\n"))?;
        let result = run.build("out")?;
        assert!(!result.status.success(), "accepted {value}");
        assert!(!run.0.join("out").exists());
    }
    Ok(())
}
#[test]
fn excess_combined_rule_bytes_are_refused_before_sigma_parsing() -> Result {
    let run = Run::new()?;
    let mut doc = minimal(&run)?;
    let first = fs::read_to_string(run.0.join("src/rules/lsass.yml"))?;
    run.source(
        "rules/lsass.yml",
        format!("{first}\n# {}\n", "a".repeat(150_000)),
    )?;
    run.source(
        "rules/too-big.yml",
        format!("[\n# {}\n", "b".repeat(150_000)),
    )?;
    doc["rules"] = json!(["rules/lsass.yml", "rules/too-big.yml"]);
    run.manifest(&doc)?;
    let result = run.build("out")?;
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("byte limit") || stderr.contains("256 KiB"),
        "{stderr}"
    );
    assert!(!run.0.join("out").exists());
    Ok(())
}

#[test]
fn declared_specs_require_an_explicit_checker_before_creating_output() -> Result {
    let run = Run::new()?;
    let mut doc = minimal(&run)?;
    doc["specs"] = json!("specs/");
    run.manifest(&doc)?;
    let result = run.build("out")?;
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("--lo-spec"));
    assert!(!run.0.join("out").exists());
    Ok(())
}

#[test]
fn specification_paths_and_byte_budgets_are_checked_before_output() -> Result {
    for path in ["/absolute", "../outside", "nested//specs", "specs//"] {
        let run = Run::new()?;
        let mut doc = minimal(&run)?;
        doc["specs"] = json!(path);
        run.manifest(&doc)?;
        assert!(!run.build("out")?.status.success());
        assert!(!run.0.join("out").exists());
    }
    let run = Run::new()?;
    let mut doc = minimal(&run)?;
    doc["specs"] = json!("specs/");
    run.manifest(&doc)?;
    run.source("specs/index.md", vec![b'x'; 2 * 1024 * 1024 + 1])?;
    let error = detectr::build_package_with_specs(
        &run.0.join("src"),
        &run.0.join("out"),
        Some(Path::new("checker-must-not-run")),
    )
    .err()
    .ok_or("oversized specs accepted")?;
    assert!(error.to_string().contains("byte limit"));
    assert!(!run.0.join("out").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn specification_directory_cannot_follow_symlinks() -> Result {
    let run = Run::new()?;
    let mut doc = minimal(&run)?;
    doc["specs"] = json!("nested/specs/");
    run.manifest(&doc)?;
    fs::create_dir(run.0.join("elsewhere"))?;
    std::os::unix::fs::symlink(run.0.join("elsewhere"), run.0.join("src/nested"))?;
    let error = detectr::build_package_with_specs(
        &run.0.join("src"),
        &run.0.join("out"),
        Some(Path::new("checker-must-not-run")),
    )
    .err()
    .ok_or("symlink accepted")?;
    assert!(error.to_string().contains("symlinks"));
    assert!(!run.0.join("out").exists());
    Ok(())
}

#[test]
fn check_uses_build_preparation_without_publishing_an_output_tree() -> Result {
    let run = Run::new()?;
    let doc = minimal(&run)?;
    run.manifest(&doc)?;
    let checked = Command::new(env!("CARGO_BIN_EXE_detectr"))
        .arg("check")
        .arg(run.0.join("src"))
        .output()?;
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    assert_eq!(fs::read_dir(&*run.0)?.count(), 1);
    let report: Value = serde_json::from_slice(&checked.stdout)?;
    assert_eq!(report["format"], "detectr.check-result/1");
    assert_eq!(report["execution_performed"], false);
    assert_eq!(report["specification_qualified"], false);
    let built = run.build("out")?;
    assert!(built.status.success());
    assert_eq!(
        report["package_lock_sha256"],
        digest(&fs::read(run.0.join("out/package.lock"))?)
    );
    assert_eq!(
        report["package_sha256"],
        digest(&fs::read(run.0.join("out/package.json"))?)
    );
    Ok(())
}

#[test]
fn check_and_build_require_the_same_declared_specification_checker() -> Result {
    let run = Run::new()?;
    let mut doc = minimal(&run)?;
    doc["specs"] = json!("specs/");
    run.manifest(&doc)?;
    let check = detectr::check_package(&run.0.join("src"), None)
        .err()
        .ok_or("missing checker accepted")?;
    let build = detectr::build_package(&run.0.join("src"), &run.0.join("out"))
        .err()
        .ok_or("missing checker accepted")?;
    assert_eq!(check.to_string(), build.to_string());
    assert!(!run.0.join("out").exists());
    Ok(())
}
