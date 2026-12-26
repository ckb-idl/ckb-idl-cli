use std::{fs, path::PathBuf};

use clap::{Args, Parser, Subcommand};

use crate::{
    binding::{bind_bundle, verify_binding},
    error::CliError,
    hash::{ckb_data_hash, hex_prefixed},
    idl::ValidatedIdl,
    manifest::BindingManifest,
    registry::{RegistryClient, ReleaseArtifact},
    trailer::{TRAILER_PAYLOAD_LEN, parse_bound_code},
};

/// Package and verify exact-byte IDL bindings for CKB executables.
#[derive(Debug, Parser)]
#[command(name = "ckb-idl", version, about)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate an exact RFC 8785 canonical IDL artifact.
    Validate(ValidateArgs),
    /// Bind a clean executable to an authoritative canonical IDL artifact.
    Bind(BindArgs),
    /// Verify a bound executable against frozen IDL and an optional manifest.
    Verify(VerifyArgs),
    /// Display Binding Trailer 1 metadata from a bound executable.
    Inspect(InspectArgs),
    /// Upload an executable and optional IDL/manifest, then publish a release.
    Publish(PublishArgs),
    /// Register an already-deployed executable outpoint with a release.
    RegisterDeployment(RegisterDeploymentArgs),
    /// Read a public release and its current verification projection.
    Status(StatusArgs),
    /// Check whether the Registry is alive (or ready with --ready).
    Ping(PingArgs),
}

#[derive(Debug, Args)]
pub struct ValidateArgs {
    /// Canonical IDL 0.1.0 JSON artifact.
    #[arg(long)]
    idl: PathBuf,
}

#[derive(Debug, Args)]
pub struct BindArgs {
    /// Clean executable with no Binding Trailer 1.
    #[arg(long)]
    executable: PathBuf,
    /// Canonical IDL 0.1.0 JSON artifact.
    #[arg(long)]
    idl: PathBuf,
    /// New destination directory for the completed bundle.
    #[arg(long)]
    out_dir: PathBuf,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Bound executable containing Binding Trailer 1.
    #[arg(long)]
    executable: PathBuf,
    /// Frozen canonical IDL 0.1.0 JSON artifact.
    #[arg(long)]
    idl: PathBuf,
    /// Optional binding manifest to validate against the supplied artifacts.
    #[arg(long)]
    manifest: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Bound executable containing Binding Trailer 1.
    #[arg(long)]
    executable: PathBuf,
}

#[derive(Debug, Args)]
pub struct PublishArgs {
    #[arg(long, default_value = "http://localhost:3000")]
    pub registry_url: String,
    #[arg(long, env = "CKB_REGISTRY_SESSION", hide_env_values = true)]
    pub session_cookie: Option<String>,
    #[arg(long)]
    pub namespace: String,
    #[arg(long)]
    pub package: String,
    #[arg(long)]
    pub version: String,
    #[arg(long)]
    pub executable: PathBuf,
    #[arg(long)]
    pub idl: Option<PathBuf>,
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    #[arg(long)]
    pub summary: Option<String>,
    #[arg(long)]
    pub release_notes: Option<String>,
}

#[derive(Debug, Args)]
pub struct RegisterDeploymentArgs {
    #[arg(long, default_value = "http://localhost:3000")]
    pub registry_url: String,
    #[arg(long, env = "CKB_REGISTRY_SESSION", hide_env_values = true)]
    pub session_cookie: Option<String>,
    #[arg(long)]
    pub namespace: String,
    #[arg(long)]
    pub package: String,
    #[arg(long)]
    pub version: String,
    #[arg(long)]
    pub executable_sha256: String,
    #[arg(long)]
    pub network: String,
    #[arg(long)]
    pub transaction_hash: String,
    #[arg(long)]
    pub output_index: u32,
    #[arg(long)]
    pub hash_type: String,
    #[arg(long)]
    pub code_hash: String,
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    #[arg(long, default_value = "http://localhost:3000")]
    pub registry_url: String,
    #[arg(long)]
    pub namespace: String,
    #[arg(long)]
    pub package: String,
    #[arg(long)]
    pub version: String,
}

#[derive(Debug, Args)]
pub struct PingArgs {
    #[arg(long, default_value = "http://localhost:3000")]
    pub registry_url: String,
    /// Check database, Redis, and storage readiness instead of liveness.
    #[arg(long)]
    pub ready: bool,
}

pub async fn run(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Command::Validate(args) => {
            let idl = ValidatedIdl::from_path(args.idl)?;
            println!(
                "status=valid idl_sha256={} bytes={}",
                hex_prefixed(idl.sha256()),
                idl.bytes().len()
            );
            Ok(())
        }
        Command::Bind(args) => {
            let report = bind_bundle(args.executable, args.idl, args.out_dir)?;
            println!(
                "status=bound executable_file={} idl_file={} manifest_file={} idl_sha256={} bound_code_data_ckb_hash={}",
                report
                    .bundle
                    .executable
                    .file_name()
                    .and_then(|name| name.to_str())
                    .expect("bundle executable name is UTF-8"),
                report
                    .bundle
                    .idl
                    .file_name()
                    .and_then(|name| name.to_str())
                    .expect("bundle IDL name is UTF-8"),
                report
                    .bundle
                    .manifest
                    .file_name()
                    .and_then(|name| name.to_str())
                    .expect("bundle manifest name is UTF-8"),
                hex_prefixed(report.idl_sha256),
                hex_prefixed(report.bound_code_data_ckb_hash),
            );
            Ok(())
        }
        Command::Verify(args) => {
            let report = verify_binding(args.executable, args.idl, args.manifest.as_deref())?;
            println!(
                "status=verified idl_sha256={} clean_executable_bytes={} bound_code_data_bytes={} bound_code_data_ckb_hash={}",
                hex_prefixed(report.idl_sha256),
                report.clean_executable_bytes,
                report.bound_code_data_bytes,
                hex_prefixed(report.bound_code_data_ckb_hash),
            );
            Ok(())
        }
        Command::Inspect(args) => {
            let bound_code_data = fs::read(&args.executable)
                .map_err(|error| CliError::io(&args.executable, error))?;
            let parsed =
                parse_bound_code(&bound_code_data).map_err(|error| CliError::InvalidTrailer {
                    message: error.to_string(),
                })?;
            println!(
                "trailer_version={} flags={} payload_length={} idl_sha256={} clean_executable_bytes={} bound_code_data_ckb_hash={}",
                parsed.trailer.version,
                parsed.trailer.flags,
                TRAILER_PAYLOAD_LEN,
                hex_prefixed(parsed.trailer.idl_sha256),
                parsed.clean_executable.len(),
                hex_prefixed(ckb_data_hash(&bound_code_data)),
            );
            Ok(())
        }
        Command::Publish(args) => publish(args).await,
        Command::RegisterDeployment(args) => register_deployment(args).await,
        Command::Status(args) => status(args).await,
        Command::Ping(args) => ping(args).await,
    }
}

async fn publish(args: PublishArgs) -> Result<(), CliError> {
    validate_identifier("namespace", &args.namespace)?;
    validate_identifier("package", &args.package)?;
    validate_path_segment("version", &args.version)?;
    let client = RegistryClient::new(&args.registry_url, args.session_cookie.as_deref())?;
    client.require_session("publish")?;

    let executable_bytes =
        fs::read(&args.executable).map_err(|error| CliError::io(&args.executable, error))?;
    let executable_file = file_name(&args.executable)?;
    let executable_digest = hex_prefixed(crate::hash::sha256(&executable_bytes));

    // Validate every local input before the first remote write. A malformed
    // manifest must not leave a partially uploaded release behind.
    let idl_artifact = if let Some(idl_path) = &args.idl {
        let idl = ValidatedIdl::from_path(idl_path)?;
        Some((
            hex_prefixed(idl.sha256()),
            file_name(idl_path)?.to_string(),
            idl.bytes().to_vec(),
        ))
    } else {
        None
    };
    let manifest_artifact = if let Some(manifest_path) = &args.manifest {
        let Some(idl_path) = args.idl.as_deref() else {
            return Err(CliError::ManifestMismatch {
                path: "/idl".into(),
                message: "--manifest requires --idl".into(),
            });
        };
        let manifest_bytes =
            fs::read(manifest_path).map_err(|error| CliError::io(manifest_path, error))?;
        BindingManifest::from_canonical_bytes(&manifest_bytes)?;
        let idl_bytes = idl_artifact
            .as_ref()
            .expect("--idl was checked above")
            .2
            .as_slice();
        crate::binding::verify_binding_bytes(
            &args.executable,
            &executable_bytes,
            idl_path,
            idl_bytes,
            Some(manifest_path),
            Some(&manifest_bytes),
        )?;
        Some((
            hex_prefixed(crate::hash::sha256(&manifest_bytes)),
            file_name(manifest_path)?.to_string(),
            manifest_bytes,
        ))
    } else {
        None
    };

    client
        .upload_artifact(
            &args.namespace,
            "executable",
            "application/octet-stream",
            &executable_digest,
            executable_bytes,
        )
        .await?;
    let mut artifacts = vec![ReleaseArtifact {
        sha256: &executable_digest,
        role: "executable",
        filename: executable_file,
    }];
    if let Some((idl_digest, idl_file, idl_bytes)) = idl_artifact.as_ref() {
        client
            .upload_artifact(
                &args.namespace,
                "idl",
                "application/vnd.ckb-idl+json",
                idl_digest,
                idl_bytes.clone(),
            )
            .await?;
        artifacts.push(ReleaseArtifact {
            sha256: idl_digest,
            role: "idl",
            filename: idl_file,
        });
    }
    if let Some((manifest_digest, manifest_file, manifest_bytes)) = manifest_artifact.as_ref() {
        client
            .upload_artifact(
                &args.namespace,
                "binding_manifest",
                "application/vnd.ckb-idl-binding-manifest+json",
                manifest_digest,
                manifest_bytes.clone(),
            )
            .await?;
        artifacts.push(ReleaseArtifact {
            sha256: manifest_digest,
            role: "binding_manifest",
            filename: manifest_file,
        });
    }

    let response = client
        .publish_release(
            &args.namespace,
            &args.package,
            &args.version,
            args.summary.as_deref(),
            args.release_notes.as_deref(),
            &artifacts,
        )
        .await?;
    println!(
        "status=published namespace={} package={} version={} response={}",
        args.namespace,
        args.package,
        args.version,
        compact_json(&response)?
    );
    Ok(())
}

async fn register_deployment(args: RegisterDeploymentArgs) -> Result<(), CliError> {
    validate_identifier("namespace", &args.namespace)?;
    validate_identifier("package", &args.package)?;
    validate_path_segment("version", &args.version)?;
    for (field, value) in [
        ("executable_sha256", &args.executable_sha256),
        ("transaction_hash", &args.transaction_hash),
        ("code_hash", &args.code_hash),
    ] {
        validate_digest(field, value)?;
    }
    validate_path_segment("network", &args.network)?;
    let client = RegistryClient::new(&args.registry_url, args.session_cookie.as_deref())?;
    client.require_session("register_deployment")?;
    let response = client
        .register_deployment(
            &args.namespace,
            &args.package,
            &args.version,
            serde_json::json!({
                "executable_sha256": args.executable_sha256,
                "network": args.network,
                "transaction_hash": args.transaction_hash,
                "output_index": args.output_index,
                "hash_type": args.hash_type,
                "code_hash": args.code_hash,
            }),
        )
        .await?;
    println!(
        "status=deployment_registered response={}",
        compact_json(&response)?
    );
    Ok(())
}

async fn status(args: StatusArgs) -> Result<(), CliError> {
    validate_identifier("namespace", &args.namespace)?;
    validate_identifier("package", &args.package)?;
    validate_path_segment("version", &args.version)?;
    let client = RegistryClient::new(&args.registry_url, None)?;
    let response = client
        .get_release(&args.namespace, &args.package, &args.version)
        .await?;
    println!("status=release response={}", compact_json(&response)?);
    Ok(())
}

async fn ping(args: PingArgs) -> Result<(), CliError> {
    let client = RegistryClient::new(&args.registry_url, None)?;
    let response = client.ping(args.ready).await?;
    let expected = if args.ready { "ready" } else { "ok" };
    let actual = response
        .get("status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    println!(
        "status=ping endpoint={} registry_status={} expected={} response={}",
        if args.ready {
            "/health/ready"
        } else {
            "/health"
        },
        actual,
        expected,
        compact_json(&response)?
    );
    Ok(())
}

fn file_name(path: &std::path::Path) -> Result<&str, CliError> {
    path.file_name()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| CliError::FilesystemSafety {
            path: path.to_path_buf(),
            message: "path must have a non-empty UTF-8 file name".into(),
        })
}

fn validate_identifier(field: &str, value: &str) -> Result<(), CliError> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && value.as_bytes()[0].is_ascii_lowercase()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if valid {
        Ok(())
    } else {
        Err(CliError::Registry {
            operation: "validate_arguments".into(),
            status: None,
            message: format!("{field} must match ^[a-z][a-z0-9_]{{0,63}}$"),
        })
    }
}

fn validate_path_segment(field: &str, value: &str) -> Result<(), CliError> {
    if value.is_empty() || value.contains(['/', '\\', '?', '#', '\r', '\n']) {
        return Err(CliError::Registry {
            operation: "validate_arguments".into(),
            status: None,
            message: format!("{field} must be a single URL path segment"),
        });
    }
    Ok(())
}

fn validate_digest(field: &str, value: &str) -> Result<(), CliError> {
    let valid = value.strip_prefix("0x").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    });
    if valid {
        Ok(())
    } else {
        Err(CliError::Registry {
            operation: "validate_arguments".into(),
            status: None,
            message: format!("{field} must be a lowercase 0x-prefixed 32-byte digest"),
        })
    }
}

fn compact_json(value: &serde_json::Value) -> Result<String, CliError> {
    serde_json::to_string(value).map_err(|error| CliError::Registry {
        operation: "format_response".into(),
        status: None,
        message: error.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::Cli;

    #[test]
    fn parses_each_initial_command() {
        for arguments in [
            ["ckb-idl", "validate", "--idl", "artifact.json"].as_slice(),
            [
                "ckb-idl",
                "bind",
                "--executable",
                "clean",
                "--idl",
                "artifact.json",
                "--out-dir",
                "dist",
            ]
            .as_slice(),
            [
                "ckb-idl",
                "verify",
                "--executable",
                "bound",
                "--idl",
                "artifact.json",
                "--manifest",
                "binding.json",
            ]
            .as_slice(),
            ["ckb-idl", "inspect", "--executable", "bound"].as_slice(),
            [
                "ckb-idl",
                "publish",
                "--namespace",
                "demo_registry",
                "--package",
                "demo_lock",
                "--version",
                "1.0.0",
                "--executable",
                "build/demo_lock",
            ]
            .as_slice(),
            [
                "ckb-idl",
                "register-deployment",
                "--namespace",
                "demo_registry",
                "--package",
                "demo_lock",
                "--version",
                "1.0.0",
                "--executable-sha256",
                &format!("0x{}", "11".repeat(32)),
                "--network",
                "ckb_testnet",
                "--transaction-hash",
                &format!("0x{}", "22".repeat(32)),
                "--output-index",
                "0",
                "--hash-type",
                "data",
                "--code-hash",
                &format!("0x{}", "33".repeat(32)),
            ]
            .as_slice(),
            [
                "ckb-idl",
                "status",
                "--namespace",
                "demo_registry",
                "--package",
                "demo_lock",
                "--version",
                "1.0.0",
            ]
            .as_slice(),
            ["ckb-idl", "ping"].as_slice(),
            ["ckb-idl", "ping", "--ready"].as_slice(),
        ] {
            Cli::try_parse_from(arguments).expect("initial command must parse");
        }
    }

    #[test]
    fn rejects_unknown_command() {
        assert!(Cli::try_parse_from(["ckb-idl", "package"]).is_err());
    }
}
