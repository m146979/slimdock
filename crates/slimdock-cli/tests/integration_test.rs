use assert_cmd::Command;
use serde_json::Value;

fn slimdock() -> Command {
    Command::cargo_bin("slimdock").unwrap()
}

/// Resolve path relative to workspace root (two levels up from crate dir).
fn fixture(name: &str) -> String {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let root = std::path::Path::new(&manifest)
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    root.join("tests/fixtures")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

#[test]
fn version_exits_zero() {
    slimdock().arg("--version").assert().success();
}

#[test]
fn help_exits_zero() {
    slimdock().arg("--help").assert().success();
}

#[test]
fn suggest_bad_dockerfile_finds_issues() {
    let output = slimdock()
        .args(["suggest", "--format", "json", &fixture("Dockerfile.bad")])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let v: Value = serde_json::from_slice(&output).expect("output should be valid JSON");

    let findings = v
        .get("findings")
        .or_else(|| v.get("results"))
        .or_else(|| v.get("issues"));
    assert!(findings.is_some(), "expected findings key in JSON output");
    let arr = findings
        .unwrap()
        .as_array()
        .expect("findings should be array");
    assert!(
        !arr.is_empty(),
        "expected at least one finding for bad Dockerfile"
    );
}

#[test]
fn suggest_good_dockerfile_clean() {
    let output = slimdock()
        .args(["suggest", "--format", "json", &fixture("Dockerfile.good")])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let v: Value = serde_json::from_slice(&output).expect("output should be valid JSON");

    let findings = v
        .get("findings")
        .or_else(|| v.get("results"))
        .or_else(|| v.get("issues"));
    match findings {
        Some(f) => {
            let arr = f.as_array().expect("findings should be array");
            assert!(
                arr.is_empty(),
                "expected no findings for good Dockerfile, got: {arr:?}"
            );
        }
        None => {
            // no findings key at all is also acceptable
        }
    }
}
