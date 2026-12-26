use std::{fs, process::Command};

use ckb_idl_cli::hash::{hex_prefixed, sha256};
use serde_json::json;
use tempfile::tempdir;
use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

const FLAT_IDL: &[u8] = include_bytes!("./examples/flat-witness.json");

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ckb-idl"))
}

#[tokio::test]
async fn publish_without_idl_uploads_exact_executable_and_release_metadata() {
    let server = MockServer::start().await;
    let directory = tempdir().expect("temporary directory");
    let executable = directory.path().join("legacy-lock");
    let executable_bytes = b"legacy executable bytes".to_vec();
    fs::write(&executable, &executable_bytes).expect("executable write");
    let executable_digest = hex_prefixed(sha256(&executable_bytes));

    Mock::given(matchers::method("POST"))
        .and(matchers::path("/namespaces/demo_registry/artifacts"))
        .and(matchers::header("cookie", "registry_session=opaque-token"))
        .and(matchers::header("content-type", "application/octet-stream"))
        .and(matchers::header("x-artifact-kind", "executable"))
        .and(matchers::header(
            "x-artifact-sha256",
            executable_digest.as_str(),
        ))
        .and(matchers::body_bytes(executable_bytes.clone()))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha256": executable_digest,
            "byte_length": executable_bytes.len(),
            "media_type": "application/octet-stream",
            "kind": "executable"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(matchers::method("POST"))
        .and(matchers::path(
            "/namespaces/demo_registry/packages/demo_lock/releases",
        ))
        .and(matchers::header("cookie", "registry_session=opaque-token"))
        .and(matchers::body_json(json!({
            "version": "1.0.0",
            "summary": null,
            "release_notes": null,
            "metadata": {},
            "artifacts": [{
                "sha256": executable_digest,
                "role": "executable",
                "filename": "legacy-lock"
            }]
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "release-id",
            "version": "1.0.0"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let output = command()
        .args([
            "publish",
            "--registry-url",
            &server.uri(),
            "--session-cookie",
            "opaque-token",
            "--namespace",
            "demo_registry",
            "--package",
            "demo_lock",
            "--version",
            "1.0.0",
            "--executable",
        ])
        .arg(&executable)
        .output()
        .expect("publish command runs");

    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("status=published "));
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    server.verify().await;
}

#[tokio::test]
async fn publish_with_bound_bundle_uploads_executable_idl_and_manifest() {
    let server = MockServer::start().await;
    let directory = tempdir().expect("temporary directory");
    let clean_executable = directory.path().join("demo-lock");
    let source_idl = directory.path().join("source.idl.json");
    let bundle = directory.path().join("bundle");
    fs::write(&clean_executable, b"clean executable bytes").expect("executable write");
    fs::write(&source_idl, FLAT_IDL).expect("IDL write");

    let bind = command()
        .args(["bind", "--executable"])
        .arg(&clean_executable)
        .args(["--idl"])
        .arg(&source_idl)
        .args(["--out-dir"])
        .arg(&bundle)
        .output()
        .expect("bind command runs");
    assert!(bind.status.success(), "{bind:?}");

    let executable = bundle.join("demo-lock");
    let idl = bundle.join("demo-lock.idl.json");
    let manifest = bundle.join("demo-lock.binding.json");
    let executable_bytes = fs::read(&executable).expect("bound executable");
    let idl_bytes = fs::read(&idl).expect("frozen IDL");
    let manifest_bytes = fs::read(&manifest).expect("binding manifest");
    let executable_digest = hex_prefixed(sha256(&executable_bytes));
    let idl_digest = hex_prefixed(sha256(&idl_bytes));
    let manifest_digest = hex_prefixed(sha256(&manifest_bytes));

    for (kind, media_type, digest, bytes) in [
        (
            "executable",
            "application/octet-stream",
            executable_digest.as_str(),
            executable_bytes.clone(),
        ),
        (
            "idl",
            "application/vnd.ckb-idl+json",
            idl_digest.as_str(),
            idl_bytes.clone(),
        ),
        (
            "binding_manifest",
            "application/vnd.ckb-idl-binding-manifest+json",
            manifest_digest.as_str(),
            manifest_bytes.clone(),
        ),
    ] {
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/namespaces/demo_registry/artifacts"))
            .and(matchers::header("cookie", "registry_session=opaque-token"))
            .and(matchers::header("x-artifact-kind", kind))
            .and(matchers::header("content-type", media_type))
            .and(matchers::header("x-artifact-sha256", digest))
            .and(matchers::body_bytes(bytes))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha256": digest,
                "kind": kind
            })))
            .expect(1)
            .mount(&server)
            .await;
    }

    Mock::given(matchers::method("POST"))
        .and(matchers::path(
            "/namespaces/demo_registry/packages/demo_lock/releases",
        ))
        .and(matchers::header("cookie", "registry_session=opaque-token"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "release-id",
            "version": "1.0.0"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let output = command()
        .args([
            "publish",
            "--registry-url",
            &server.uri(),
            "--session-cookie",
            "opaque-token",
            "--namespace",
            "demo_registry",
            "--package",
            "demo_lock",
            "--version",
            "1.0.0",
            "--executable",
        ])
        .arg(&executable)
        .args(["--idl"])
        .arg(&idl)
        .args(["--manifest"])
        .arg(&manifest)
        .output()
        .expect("publish command runs");

    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("status=published "));
    server.verify().await;
}

#[tokio::test]
async fn registration_status_and_health_commands_use_the_expected_routes() {
    let server = MockServer::start().await;
    let digest = format!("0x{}", "11".repeat(32));
    let transaction = format!("0x{}", "22".repeat(32));
    let code_hash = format!("0x{}", "33".repeat(32));

    Mock::given(matchers::method("POST"))
        .and(matchers::path(
            "/namespaces/demo_registry/packages/demo_lock/releases/1.0.0/deployments",
        ))
        .and(matchers::header("cookie", "registry_session=opaque-token"))
        .and(matchers::body_json(json!({
            "executable_sha256": digest,
            "network": "ckb_testnet",
            "transaction_hash": transaction,
            "output_index": 0,
            "hash_type": "data",
            "code_hash": code_hash
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id":"deployment-id"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(matchers::method("GET"))
        .and(matchers::path(
            "/namespaces/demo_registry/packages/demo_lock/releases/1.0.0",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "version": "1.0.0",
            "deployment_registration": "registered"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status":"ok"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/health/ready"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status":"ready"})))
        .expect(1)
        .mount(&server)
        .await;

    let registration = command()
        .args([
            "register-deployment",
            "--registry-url",
            &server.uri(),
            "--session-cookie",
            "opaque-token",
            "--namespace",
            "demo_registry",
            "--package",
            "demo_lock",
            "--version",
            "1.0.0",
            "--executable-sha256",
            &digest,
            "--network",
            "ckb_testnet",
            "--transaction-hash",
            &transaction,
            "--output-index",
            "0",
            "--hash-type",
            "data",
            "--code-hash",
            &code_hash,
        ])
        .output()
        .expect("registration command runs");
    assert!(registration.status.success(), "{registration:?}");

    let status = command()
        .args([
            "status",
            "--registry-url",
            &server.uri(),
            "--namespace",
            "demo_registry",
            "--package",
            "demo_lock",
            "--version",
            "1.0.0",
        ])
        .output()
        .expect("status command runs");
    assert!(status.status.success(), "{status:?}");
    assert!(String::from_utf8_lossy(&status.stdout).contains("status=release"));

    for ready in [false, true] {
        let mut ping = command();
        ping.args(["ping", "--registry-url", &server.uri()]);
        if ready {
            ping.arg("--ready");
        }
        let output = ping.output().expect("ping command runs");
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("status=ping"));
    }

    server.verify().await;
}
