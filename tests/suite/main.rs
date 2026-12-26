//! In-process integration tests compiled into a single binary (`suite`) so the
//! crate and its dependencies are linked once instead of once per file.
//!
//! Because Cargo auto-discovers `tests/suite/main.rs` and `tests/otel_tracing_test.rs`
//! under default `autotests = true`, `Cargo.toml` needs no explicit `[[test]]`
//! declarations and Docker builds that `.dockerignore` `tests/` continue to parse
//! cleanly.

#![forbid(unsafe_code)]

#[path = "../common/mod.rs"]
mod common;

mod audit_regression_test;
mod cluster_test;
mod config_schema_test;
mod http3_test;
mod integration_test;
#[cfg(feature = "k8s")]
mod k8s_controller_test;
#[cfg(all(feature = "k8s", target_os = "linux"))]
mod k8s_memory_test;
#[cfg(all(feature = "k8s", target_os = "linux"))]
mod k8s_memory_traffic_test;
#[cfg(feature = "pangolin")]
mod pangolin_test;

/// Pin the integration-test layout so:
/// 1. Every top-level integration-test target (`tests/*.rs` and `tests/*/main.rs`)
///    is intentional (no accidental extra 80–260 MB test binary added silently).
/// 2. Every `tests/suite/*.rs` module file (except `main.rs`) is wired into
///    `tests/suite/main.rs` so no file is silently skipped.
#[test]
fn every_integration_test_file_is_built_once() {
    use std::collections::BTreeSet;
    use std::path::Path;

    let tests_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let suite_dir = tests_dir.join("suite");

    // 1. Check top-level Cargo auto-discovered integration-test targets.
    let expected_top_level: BTreeSet<String> = ["otel_tracing_test", "suite"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut actual_top_level = BTreeSet::new();
    for entry in std::fs::read_dir(&tests_dir).expect("read tests/") {
        let path = entry.expect("dir entry").path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .expect("utf8 stem");
            actual_top_level.insert(stem.to_string());
        } else if path.is_dir() && path.join("main.rs").is_file() {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .expect("utf8 dir name");
            actual_top_level.insert(name.to_string());
        }
    }
    assert_eq!(
        actual_top_level, expected_top_level,
        "unexpected top-level integration test targets in tests/ (add new tests under tests/suite/ \
         unless a dedicated process is required, then update expected_top_level)"
    );

    // 2. Check every tests/suite/*.rs file is declared in tests/suite/main.rs.
    let main_src = std::fs::read_to_string(suite_dir.join("main.rs")).expect("read suite/main.rs");
    let suite_mods: BTreeSet<String> = main_src
        .lines()
        .filter_map(|line| {
            let no_comment = line.split("//").next().unwrap_or("").trim();
            let rest = no_comment
                .strip_prefix("pub ")
                .unwrap_or(no_comment)
                .strip_prefix("mod ")?
                .strip_suffix(';')?
                .trim();
            if rest == "common" {
                None
            } else {
                Some(rest.to_string())
            }
        })
        .collect();

    let mut suite_files = BTreeSet::new();
    for entry in std::fs::read_dir(&suite_dir).expect("read tests/suite/") {
        let path = entry.expect("dir entry").path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .expect("utf8 stem");
            if stem != "main" {
                suite_files.insert(stem.to_string());
            }
        } else if path.is_dir() && path.join("mod.rs").is_file() {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .expect("utf8 dir name");
            suite_files.insert(name.to_string());
        }
    }

    assert_eq!(
        suite_files, suite_mods,
        "tests/suite/*.rs files must match the `mod` declarations in tests/suite/main.rs"
    );
}
