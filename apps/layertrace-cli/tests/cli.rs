//! CLI integration tests: the real binary is executed as a child process.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn layertrace() -> Command {
    Command::new(env!("CARGO_BIN_EXE_layertrace"))
}

fn run(command: &mut Command) -> Output {
    command.output().expect("failed to run layertrace")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn scan_case(input: &Path, cases: &Path, case_id: &str) -> Output {
    run(layertrace()
        .arg("scan")
        .arg(input)
        .arg("--cases-dir")
        .arg(cases)
        .arg("--case-id")
        .arg(case_id))
}

#[test]
fn version_command_works() {
    let output = run(layertrace().arg("version"));
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("LayerTrace"), "{text}");
    assert!(text.contains(env!("CARGO_PKG_VERSION")), "{text}");
    assert!(text.contains("layertrace.report.v1"), "{text}");
}

#[test]
fn scan_report_verify_roundtrip() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("sample.txt");
    fs::write(&input, b"cli roundtrip payload").unwrap();
    let cases = workspace.path().join("cases");

    let scan = scan_case(&input, &cases, "case-cli");
    assert!(scan.status.success(), "stderr: {}", stderr(&scan));
    assert!(stdout(&scan).contains("case-cli"));
    assert!(cases.join("case-cli/report.json").is_file());

    let verify = run(layertrace()
        .args(["verify", "case-cli", "--cases-dir"])
        .arg(&cases));
    assert!(verify.status.success(), "stdout: {}", stdout(&verify));
    assert!(stdout(&verify).contains("VALID"));

    let summary = run(layertrace()
        .args(["report", "case-cli", "--summary", "--cases-dir"])
        .arg(&cases));
    assert!(summary.status.success());
    assert!(stdout(&summary).contains("case: case-cli"));
    assert!(stdout(&summary).contains("integrity seal: valid"));

    let export_path = workspace.path().join("export.json");
    let export = run(layertrace()
        .args(["report", "case-cli", "--out"])
        .arg(&export_path)
        .arg("--cases-dir")
        .arg(&cases));
    assert!(export.status.success());
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(&export_path).unwrap()).unwrap();
    assert_eq!(value["case_id"], "case-cli");
    assert_eq!(value["schema_version"], "layertrace.report.v1");
    assert!(!value["integrity"]["value"].as_str().unwrap().is_empty());
}

#[test]
fn verify_unknown_case_exits_3() {
    let workspace = tempfile::tempdir().unwrap();
    let cases = workspace.path().join("cases");
    let output = run(layertrace()
        .args(["verify", "does-not-exist", "--cases-dir"])
        .arg(&cases));
    assert_eq!(output.status.code(), Some(3));
    assert!(stderr(&output).contains("was not found"));
}

#[test]
fn verify_tampered_case_exits_4() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("sample.txt");
    fs::write(&input, b"tamper me").unwrap();
    let cases = workspace.path().join("cases");
    assert!(scan_case(&input, &cases, "case-tamper").status.success());

    let report_path = cases.join("case-tamper/report.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    value["summary"]["files_analyzed"] = serde_json::json!(12345);
    fs::write(&report_path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();

    let verify = run(layertrace()
        .args(["verify", "case-tamper", "--cases-dir"])
        .arg(&cases));
    assert_eq!(verify.status.code(), Some(4));
    let text = stdout(&verify);
    assert!(text.contains("INVALID"), "{text}");
    assert!(text.contains("[FAIL] report-integrity"), "{text}");
}

#[test]
fn inspect_json_outputs_machine_readable_analysis() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("payload.txt");
    fs::write(&input, b"inspect this file").unwrap();

    let output = run(layertrace().arg("inspect").arg(&input).arg("--json"));
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["file"]["kind"], "UTF8_TEXT");
    assert!(!value["evidence"]["records"].as_array().unwrap().is_empty());
    assert!(!value["layers"].as_array().unwrap().is_empty());
}

#[test]
fn missing_input_exits_1() {
    let workspace = tempfile::tempdir().unwrap();
    let missing = workspace.path().join("does-not-exist.bin");
    let output = run(layertrace().arg("scan").arg(&missing));
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("not readable"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn invalid_case_id_is_rejected_without_creating_directories() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("sample.txt");
    fs::write(&input, b"x").unwrap();
    let cases = workspace.path().join("cases");
    let output = run(layertrace()
        .arg("scan")
        .arg(&input)
        .arg("--cases-dir")
        .arg(&cases)
        .arg("--case-id")
        .arg("../escape"));
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("invalid case id"));
    assert!(!workspace.path().join("escape").exists());
}

#[test]
fn usage_errors_exit_2() {
    let output = run(layertrace().arg("scan"));
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("Usage"));

    let output = run(layertrace().arg("no-such-command"));
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn scan_quiet_suppresses_the_summary() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("sample.txt");
    fs::write(&input, b"quiet").unwrap();
    let cases = workspace.path().join("cases");
    let output = run(layertrace()
        .arg("scan")
        .arg(&input)
        .arg("--cases-dir")
        .arg(&cases)
        .arg("--case-id")
        .arg("case-quiet")
        .arg("--quiet"));
    assert!(output.status.success());
    assert!(stdout(&output).trim().is_empty());
    assert!(cases.join("case-quiet/report.json").is_file());
}

#[test]
fn trust_store_import_list_revoke_and_verify() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("sample.txt");
    fs::write(&input, b"trust flow payload").unwrap();
    let cases = workspace.path().join("cases");
    let keys = workspace.path().join("keys");
    let trust = workspace.path().join("trust.json");

    let keygen = run(layertrace().args(["keygen", "--out"]).arg(&keys));
    assert!(keygen.status.success());
    let key_id = stdout(&keygen)
        .lines()
        .find_map(|line| line.trim().strip_prefix("key id:"))
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(key_id.len(), 64);

    // Import, list.
    let import = run(layertrace()
        .args(["trust", "import"])
        .arg(keys.join("signing.pub"))
        .arg("--trust-store")
        .arg(&trust));
    assert!(import.status.success(), "{}", stderr(&import));
    assert!(stdout(&import).contains(&key_id));
    let list = run(layertrace()
        .args(["trust", "list", "--trust-store"])
        .arg(&trust));
    assert!(list.status.success());
    assert!(stdout(&list).contains(&key_id));
    assert!(stdout(&list).contains("trusted"));

    // Signed case verifies against the trust store.
    assert!(scan_case(&input, &cases, "case-trust").status.success());
    assert!(
        run(layertrace()
            .args(["sign", "case-trust", "--key"])
            .arg(keys.join("signing.key"))
            .arg("--cases-dir")
            .arg(&cases))
        .status
        .success()
    );
    let verify = run(layertrace()
        .args(["verify", "case-trust", "--trust-store"])
        .arg(&trust)
        .arg("--cases-dir")
        .arg(&cases));
    assert_eq!(verify.status.code(), Some(0), "{}", stdout(&verify));
    assert!(stdout(&verify).contains("is trusted"));

    // Revocation makes verification fail with an explicit reason.
    let revoke = run(layertrace()
        .args(["trust", "revoke", &key_id, "--trust-store"])
        .arg(&trust));
    assert!(revoke.status.success(), "{}", stderr(&revoke));
    let verify = run(layertrace()
        .args(["verify", "case-trust", "--trust-store"])
        .arg(&trust)
        .arg("--cases-dir")
        .arg(&cases));
    assert_eq!(verify.status.code(), Some(4));
    assert!(stdout(&verify).contains("REVOKED"), "{}", stdout(&verify));

    // Revocation also wins over an explicit --trusted-key.
    let verify = run(layertrace()
        .args(["verify", "case-trust", "--trusted-key"])
        .arg(keys.join("signing.pub"))
        .arg("--trust-store")
        .arg(&trust)
        .arg("--cases-dir")
        .arg(&cases));
    assert_eq!(verify.status.code(), Some(4));

    // Re-importing never un-revokes.
    let import = run(layertrace()
        .args(["trust", "import"])
        .arg(keys.join("signing.pub"))
        .arg("--trust-store")
        .arg(&trust));
    assert!(import.status.success());
    assert!(stdout(&import).contains("REVOKED"));
}

#[test]
fn corrupted_private_key_storage_fails_without_leaking_material() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("sample.txt");
    fs::write(&input, b"key corruption target").unwrap();
    let cases = workspace.path().join("cases");
    let keys = workspace.path().join("keys");
    assert!(
        run(layertrace().args(["keygen", "--out"]).arg(&keys))
            .status
            .success()
    );
    assert!(
        scan_case(&input, &cases, "case-key-corrupt")
            .status
            .success()
    );

    // A second keygen must never overwrite the existing key.
    let second = run(layertrace().args(["keygen", "--out"]).arg(&keys));
    assert_eq!(second.status.code(), Some(1));
    assert!(stderr(&second).contains("already exists"));

    let key_path = keys.join("signing.key");
    let mut text = fs::read_to_string(&key_path).unwrap();
    let marker = "data: ";
    let index = text.find(marker).unwrap() + marker.len();
    let replacement = if text.as_bytes()[index] == b'A' {
        'B'
    } else {
        'A'
    };
    text.replace_range(index..index + 1, &replacement.to_string());
    fs::write(&key_path, &text).unwrap();
    let payload = text
        .lines()
        .find(|line| line.starts_with(marker))
        .unwrap()
        .trim_start_matches(marker)
        .to_string();

    let sign = run(layertrace()
        .args(["sign", "case-key-corrupt", "--key"])
        .arg(&key_path)
        .arg("--cases-dir")
        .arg(&cases));
    assert_eq!(sign.status.code(), Some(1));
    let error = stderr(&sign);
    assert!(error.contains("key storage"), "{error}");
    assert!(
        !error.contains(&payload),
        "key material must never be echoed: {error}"
    );
}

#[test]
fn timeout_produces_explicit_diagnostic_and_preserves_case() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("sample.txt");
    fs::write(&input, b"timeout sample").unwrap();
    let cases = workspace.path().join("cases");

    let output = run(layertrace()
        .arg("scan")
        .arg(&input)
        .arg("--cases-dir")
        .arg(&cases)
        .arg("--case-id")
        .arg("case-timeout")
        .arg("--timeout")
        .arg("1ms"));
    assert_eq!(output.status.code(), Some(5), "{}", stderr(&output));
    let timeout_path = cases.join("case-timeout/timeout.json");
    assert!(timeout_path.is_file());
    assert!(!cases.join("case-timeout/report.json").exists());
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(&timeout_path).unwrap()).unwrap();
    assert_eq!(record["code"], "ANALYSIS_TIMEOUT");
    assert!(record["worker_pid"].as_u64().unwrap() > 0);

    let verify = run(layertrace()
        .args(["verify", "case-timeout", "--cases-dir"])
        .arg(&cases));
    assert_eq!(verify.status.code(), Some(4));
    assert!(stdout(&verify).contains("analysis-timeout"));

    let report = run(layertrace()
        .args(["report", "case-timeout", "--cases-dir"])
        .arg(&cases));
    assert_eq!(report.status.code(), Some(5));
}

#[test]
fn signing_and_trust_workflow() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("sample.txt");
    fs::write(&input, b"signed case payload").unwrap();
    let cases = workspace.path().join("cases");
    let keys = workspace.path().join("keys");

    let keygen = run(layertrace().args(["keygen", "--out"]).arg(&keys));
    assert!(keygen.status.success(), "{}", stderr(&keygen));
    let private_key = keys.join("signing.key");
    let public_key = keys.join("signing.pub");
    assert!(private_key.is_file() && public_key.is_file());

    assert!(scan_case(&input, &cases, "case-signed").status.success());
    let sign = run(layertrace()
        .args(["sign", "case-signed", "--key"])
        .arg(&private_key)
        .arg("--cases-dir")
        .arg(&cases));
    assert!(sign.status.success(), "{}", stderr(&sign));
    let signature_path = cases.join("case-signed/report.sig.json");
    assert!(signature_path.is_file());

    // The private key must never enter the case directory.
    let seed = fs::read_to_string(&private_key).unwrap();
    let seed = seed.trim();
    for file in [
        cases.join("case-signed/report.json"),
        signature_path.clone(),
    ] {
        let content = fs::read_to_string(&file).unwrap();
        assert!(
            !content.contains(seed),
            "private key leaked into {}",
            file.display()
        );
    }
    let mut names: Vec<String> = fs::read_dir(cases.join("case-signed"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["artifacts", "report.json", "report.sig.json"]);

    // Signed but no trust anchor: authenticity fails explicitly.
    let verify = run(layertrace()
        .args(["verify", "case-signed", "--cases-dir"])
        .arg(&cases));
    assert_eq!(verify.status.code(), Some(4));
    assert!(
        stdout(&verify).contains("not trusted"),
        "{}",
        stdout(&verify)
    );

    // Trusted key: the case verifies.
    let verify = run(layertrace()
        .args(["verify", "case-signed", "--trusted-key"])
        .arg(&public_key)
        .arg("--cases-dir")
        .arg(&cases));
    assert_eq!(verify.status.code(), Some(0), "{}", stdout(&verify));
    assert!(stdout(&verify).contains("trusted"));

    // A different trusted key does not authenticate it.
    let other_keys = workspace.path().join("other-keys");
    assert!(
        run(layertrace().args(["keygen", "--out"]).arg(&other_keys))
            .status
            .success()
    );
    let verify = run(layertrace()
        .args(["verify", "case-signed", "--trusted-key"])
        .arg(other_keys.join("signing.pub"))
        .arg("--cases-dir")
        .arg(&cases));
    assert_eq!(verify.status.code(), Some(4));

    // Re-signing without --force is refused.
    let sign_again = run(layertrace()
        .args(["sign", "case-signed", "--key"])
        .arg(&private_key)
        .arg("--cases-dir")
        .arg(&cases));
    assert_eq!(sign_again.status.code(), Some(1));
    assert!(stderr(&sign_again).contains("already exists"));
}

#[test]
fn modified_signed_report_loses_authenticity_even_if_it_still_parses() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("sample.txt");
    fs::write(&input, b"signed tamper target").unwrap();
    let cases = workspace.path().join("cases");
    let keys = workspace.path().join("keys");
    assert!(
        run(layertrace().args(["keygen", "--out"]).arg(&keys))
            .status
            .success()
    );
    assert!(
        scan_case(&input, &cases, "case-signed-tamper")
            .status
            .success()
    );
    assert!(
        run(layertrace()
            .args(["sign", "case-signed-tamper", "--key"])
            .arg(keys.join("signing.key"))
            .arg("--cases-dir")
            .arg(&cases))
        .status
        .success()
    );

    let report_path = cases.join("case-signed-tamper/report.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    value["summary"]["files_analyzed"] = serde_json::json!(777);
    fs::write(&report_path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();

    let verify = run(layertrace()
        .args(["verify", "case-signed-tamper", "--trusted-key"])
        .arg(keys.join("signing.pub"))
        .arg("--cases-dir")
        .arg(&cases));
    assert_eq!(verify.status.code(), Some(4));
    let text = stdout(&verify);
    assert!(text.contains("[FAIL] report-integrity"), "{text}");
    assert!(text.contains("[FAIL] authenticity"), "{text}");
}
