//! Source-level guards for the Gate 2E boundaries (`G2E-DEC-01`, `G2E-DEC-08`).
//!
//! In Gate 2E the adapter can change the runtime, but no agent, API or application code may ask
//! it to. A search in the source text is enough for that, because it also finds a name in a
//! comment or a string. A search that finds no files fails, so moving a directory cannot turn a
//! guard off.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

type TestResult = Result<(), Box<dyn Error>>;

/// Adapter methods that change the runtime. The names are those of the implementation plan.
const MUTATING_METHODS: [&str; 9] = [
    // WP7 (the first versions exist since the image work).
    "pull_image",
    "remove_image",
    // WP4.
    "run_pod_sandbox",
    "stop_pod_sandbox",
    "remove_pod_sandbox",
    // WP5.
    "create_container",
    "start_container",
    "stop_container",
    "remove_container",
];

/// All other adapter methods, including the ones that WP6 will add.
const READ_ONLY_METHODS: [&str; 17] = [
    "adapter_name",
    "version",
    "runtime_status",
    "probe",
    "capabilities",
    "list_images",
    "inspect_image",
    "image_fs_info",
    "pod_sandbox_status",
    "list_pod_sandboxes",
    "container_status",
    "list_containers",
    "sandbox_details",
    "container_details",
    "list_sandboxes_where",
    "list_containers_where",
    // Ends the adapter's own calls. Containers keep running.
    "shutdown",
];

/// Code that must not change the runtime in Gate 2E.
const CALLERS: [&str; 3] = ["crates/rustora-node-agent", "crates/rustora-api", "apps"];

/// Names that exist only in the generated CRI code or are needed to generate it.
const CRI_PROTO_NAMES: [&str; 10] = [
    "runtime.v1",
    "runtime_v1",
    "cri/v1",
    "runtime_service_client",
    "image_service_client",
    "runtime_service_server",
    "image_service_server",
    "RuntimeServiceClient",
    "ImageServiceClient",
    "PodSandboxConfig",
];

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// All Rust files below `root`, without build output. Finding none is an error.
fn rust_files(root: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = fs::read_dir(&dir).map_err(|err| format!("{}: {err}", dir.display()))?;
        for entry in entries {
            let entry = entry?;
            let (path, kind) = (entry.path(), entry.file_type()?);
            if kind.is_symlink() {
                return Err(format!("{} is a symlink and was not searched", path.display()).into());
            }
            if kind.is_dir() {
                if entry.file_name() != "target" {
                    pending.push(path);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files.push(path);
            }
        }
    }
    if files.is_empty() {
        return Err(format!("no Rust files below {}", root.display()).into());
    }
    files.sort();
    Ok(files)
}

const fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// True when `name` occurs in `text` and is not only a part of a longer name.
fn mentions(text: &str, name: &str) -> bool {
    let bytes = text.as_bytes();
    text.match_indices(name).any(|(start, _)| {
        let before = start.checked_sub(1).and_then(|index| bytes.get(index));
        let after = bytes.get(start + name.len());
        !before.is_some_and(|byte| is_name_byte(*byte))
            && !after.is_some_and(|byte| is_name_byte(*byte))
    })
}

/// Every `file: finding` below `root`.
fn search(root: &Path, find: impl Fn(&str) -> Vec<String>) -> Result<Vec<String>, Box<dyn Error>> {
    let mut findings = Vec::new();
    for file in rust_files(root)? {
        let text = fs::read_to_string(&file)?;
        for finding in find(&text) {
            findings.push(format!("{}: {finding}", file.display()));
        }
    }
    Ok(findings)
}

fn mutating_methods_in(text: &str) -> Vec<String> {
    MUTATING_METHODS
        .iter()
        .filter(|method| mentions(text, method))
        .map(|method| (*method).to_owned())
        .collect()
}

fn cri_proto_names_in(text: &str) -> Vec<String> {
    let mut found: Vec<String> = CRI_PROTO_NAMES
        .iter()
        .filter(|name| mentions(text, name))
        .map(|name| (*name).to_owned())
        .collect();
    // `cri::proto`, also as `cri::{config, proto}` and over several lines.
    let compact: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    let imports_proto = compact
        .split("cri::")
        .skip(1)
        .filter_map(|rest| rest.split(';').next())
        .any(|path| {
            path.starts_with("proto") || (path.starts_with('{') && mentions(path, "proto"))
        });
    if imports_proto {
        found.push("the proto module of the adapter".to_owned());
    }
    found
}

/// Names of the methods in `trait ContainerRuntimeAdapter`.
fn adapter_methods() -> Result<Vec<String>, Box<dyn Error>> {
    let path = repository().join("crates/rustora-adapters/src/runtime.rs");
    let source = fs::read_to_string(path)?;
    let body = source
        .split_once("pub trait ContainerRuntimeAdapter")
        .and_then(|(_, rest)| rest.split_once("\n}"))
        .map(|(body, _)| body)
        .ok_or("the adapter trait was not found")?;
    let methods: Vec<String> = body
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("fn "))
        .filter_map(|line| line.split(['(', '<']).next())
        .map(str::to_owned)
        .collect();
    if methods.is_empty() {
        return Err("the adapter trait has no methods".into());
    }
    Ok(methods)
}

#[test]
fn agent_api_and_apps_never_call_mutating_runtime_methods() -> TestResult {
    for caller in CALLERS {
        let findings = search(&repository().join(caller), mutating_methods_in)?;
        assert_eq!(findings, Vec::<String>::new(), "{caller}");
    }
    Ok(())
}

/// Without this, a new method with an unexpected name would escape the guard above.
#[test]
fn every_adapter_method_is_known_as_mutating_or_read_only() -> TestResult {
    let methods = adapter_methods()?;
    for method in &methods {
        let lists = [&MUTATING_METHODS[..], &READ_ONLY_METHODS[..]];
        let count = lists
            .iter()
            .filter(|list| list.contains(&method.as_str()))
            .count();
        assert_eq!(count, 1, "add {method} to exactly one of the two lists");
    }
    for existing in ["pull_image", "remove_image", "probe"] {
        assert!(methods.iter().any(|method| method == existing));
    }
    Ok(())
}

#[test]
fn only_the_adapter_crate_mentions_the_cri_proto_module() -> TestResult {
    let root = repository();
    let adapter = root.join("crates/rustora-adapters");
    let this_file = Path::new(file!()).file_name().ok_or("no file name")?;
    let mut searched = 0;
    for area in ["crates", "apps", "tests"] {
        for file in rust_files(&root.join(area))? {
            if file.starts_with(&adapter) || file.file_name() == Some(this_file) {
                continue;
            }
            searched += 1;
            let found = cri_proto_names_in(&fs::read_to_string(&file)?);
            assert_eq!(found, Vec::<String>::new(), "{}", file.display());
        }
    }
    // Every other crate and application has at least one file.
    assert!(searched >= 12, "only {searched} files were searched");

    // The adapter itself must not hand the module out.
    let module = fs::read_to_string(adapter.join("src/cri/mod.rs"))?;
    assert!(module.contains("\npub(crate) mod proto {"));
    for file in rust_files(&adapter.join("src"))? {
        let text = fs::read_to_string(&file)?;
        let exported = text
            .split("pub use ")
            .skip(1)
            .filter_map(|rest| rest.split(';').next())
            .any(|path| mentions(path, "proto"));
        assert!(!exported, "{} exports the proto module", file.display());
    }
    Ok(())
}

/// Options that would weaken the isolation must not exist in the types for callers
/// (`G2E-DEC-12`, `G2E-DEC-13`).
#[test]
fn unsafe_options_have_no_name_in_the_spec_types() -> TestResult {
    const FORBIDDEN: [&str; 17] = [
        "mount",
        "volume",
        "device",
        "cdi",
        "privileged",
        "pid",
        "ipc",
        "userns",
        "sysctl",
        "port",
        "annotation",
        "label",
        "cgroup",
        "seccomp",
        "apparmor",
        "selinux",
        "unconfined",
    ];
    let path = repository().join("crates/rustora-adapters/src/spec.rs");
    let source = fs::read_to_string(path)?;
    let (types, _) = source
        .split_once("\n#[cfg(test)]")
        .ok_or("spec.rs has no tests")?;
    let words = declared_words(types);
    for expected in ["hostname", "namespace", "capabilities", "command", "env"] {
        assert!(words.iter().any(|word| word == expected), "{expected}");
    }
    for word in &words {
        let singular = word.strip_suffix('s').unwrap_or(word);
        assert!(!FORBIDDEN.contains(&singular), "{word}");
    }
    Ok(())
}

/// The words of all names in the code, without comments and strings: `added_capabilities` and
/// `AddedCapabilities` both give `added` and `capabilities`.
fn declared_words(source: &str) -> Vec<String> {
    let mut words = Vec::new();
    for line in source.lines() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        // Text between double quotes has an odd index.
        for code in line.split('"').step_by(2) {
            let names = code.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'));
            // These check a DNS label. They are functions and not options.
            for name in names.filter(|name| !["validate_dns_label", "dns_label"].contains(name)) {
                let mut word = String::new();
                for ch in name.chars() {
                    if (ch == '_' || ch.is_ascii_uppercase()) && !word.is_empty() {
                        words.push(std::mem::take(&mut word));
                    }
                    if ch != '_' {
                        word.push(ch.to_ascii_lowercase());
                    }
                }
                if !word.is_empty() {
                    words.push(word);
                }
            }
        }
    }
    words
}

#[test]
fn a_search_without_files_fails() -> TestResult {
    let dir = tempfile::tempdir()?;
    assert!(rust_files(&dir.path().join("missing")).is_err());
    assert!(rust_files(dir.path()).is_err());
    fs::write(dir.path().join("notes.txt"), "pull_image")?;
    fs::create_dir(dir.path().join("target"))?;
    fs::write(dir.path().join("target/generated.rs"), "pull_image")?;
    assert!(rust_files(dir.path()).is_err());
    Ok(())
}

#[test]
fn the_search_finds_violations_in_nested_files() -> TestResult {
    let dir = tempfile::tempdir()?;
    let nested = dir.path().join("src/deep");
    fs::create_dir_all(&nested)?;
    fs::write(dir.path().join("src/lib.rs"), "mod deep;")?;
    fs::write(
        nested.join("mod.rs"),
        "adapter\n    .create_container(&id, &sandbox, &spec)\n    .await",
    )?;
    let findings = search(dir.path(), mutating_methods_in)?;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings
            .iter()
            .all(|line| line.ends_with(": create_container"))
    );

    for method in MUTATING_METHODS {
        assert_eq!(mutating_methods_in(&format!("a.{method}(b)")), [method]);
        assert_eq!(
            mutating_methods_in(&format!("a.{method}s(b); my_{method}()")),
            Vec::<String>::new()
        );
    }
    for text in [
        "use rustora_adapters::cri::proto::AuthConfig;",
        "use rustora_adapters::cri::{\n    config::RuntimeConfig,\n    proto,\n};",
        "tonic::include_proto!(\"runtime.v1\");",
        "let file = root.join(\"cri/v1/api.proto\");",
        "RuntimeServiceClient::new(channel)",
    ] {
        assert_ne!(cri_proto_names_in(text), Vec::<String>::new(), "{text}");
    }
    for text in [
        "use rustora_adapters::cri::RuntimeConfig; use rustora_api::proto::v1alpha1::X;",
        "use rustora_adapters::cri::{RuntimeConfig, RuntimeOperation};",
    ] {
        assert_eq!(cri_proto_names_in(text), Vec::<String>::new(), "{text}");
    }
    Ok(())
}
