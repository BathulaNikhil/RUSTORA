//! What a caller can ask the runtime to create (`G2E-DEC-12` to `G2E-DEC-14`, `G2E-DEC-19`).
//!
//! The defaults are the safe ones. An option that could weaken the isolation from the host has
//! no field, so nobody can ask for it by mistake.
//!
//! Every `validate` returns [`RuntimeError::InvalidSpec`]. The error names the field and says
//! what is allowed, but does not repeat the rejected value, which may be secret or very long.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use rustora_core::{validate_dns_label, validate_dns_subdomain};

use crate::error::{RuntimeError, RuntimeResult};
use crate::secret::SecretString;

const MAX_DNS_SERVERS: usize = 3;
const MAX_DNS_SEARCHES: usize = 32;
const MAX_DNS_OPTIONS: usize = 16;
/// The longest option that resolvers know has about 25 characters.
const MAX_DNS_OPTION_BYTES: usize = 64;
/// The length limit of a DNS subdomain.
const MAX_RUNTIME_HANDLER_BYTES: usize = 253;

/// The limits for command and arguments are those of the public `ContainerSpec`.
const MAX_COMMAND_PARTS: usize = 64;
const MAX_ARGS: usize = 256;
/// The public limits together: 128 plain variables and 128 from `ConfigMap` references.
const MAX_ENV_VARIABLES: usize = 256;
const MAX_ENV_NAME_BYTES: usize = 256;
/// Linux refuses to start a program with a longer argument or `NAME=value` string
/// (`MAX_ARG_STRLEN`, 128 KiB with the final zero byte).
const MAX_PROCESS_STRING_BYTES: usize = 128 * 1024 - 1;
/// Limit for command, arguments and environment together, each with a final zero byte.
///
/// Linux allows a quarter of the stack limit, usually 2 MiB. 192 KiB of that are left for the
/// variables of the image. The limit accepts everything that the public `ContainerSpec` does,
/// and leaves half of the largest CRI request (4 MiB) for the rest, which needs less than
/// 32 KiB.
const MAX_PROCESS_BYTES: usize = (2048 - 192) * 1024;
/// The limit of the public `ContainerSpec`.
const MAX_WORKING_DIR_BYTES: usize = 1024;

/// Larger IDs do not fit in a signed 32-bit integer. **Upstream**: containerd before 1.7.27 and
/// 2.0.4 can then run the process as root (CVE-2024-40635).
const MAX_USER_ID: u32 = i32::MAX as u32;

/// The smallest CPU quota of the kernel is 1 ms for each period of 100 ms.
const MIN_CPU_MILLICORES: u64 = 10;
const MAX_CPU_MILLICORES: u64 = 1_024_000;
const MIN_MEMORY_BYTES: u64 = 4 * 1024 * 1024;
/// CRI sends the limit as a signed 64-bit integer.
const MAX_MEMORY_BYTES: u64 = i64::MAX as u64;

macro_rules! object_id {
    ($(#[$doc:meta])* $name:ident, $field:literal, $prefix:literal, $form:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// # Errors
            ///
            /// Returns [`RuntimeError::InvalidSpec`] when the text is not a complete ID.
            pub fn new(id: impl Into<String>) -> RuntimeResult<Self> {
                let id = id.into();
                if id.strip_prefix($prefix).is_some_and(is_sha256_hex) {
                    Ok(Self(id))
                } else {
                    Err(invalid(concat!($field, " must be ", $form)))
                }
            }

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

object_id!(
    /// Complete ID of a pod sandbox. A shortened ID could match another object.
    SandboxId,
    "sandbox_id",
    "",
    "64 lowercase hexadecimal characters"
);
object_id!(
    /// Complete ID of a container. A shortened ID could match another object.
    ContainerId,
    "container_id",
    "",
    "64 lowercase hexadecimal characters"
);
object_id!(
    /// Content ID of an image. Unlike a tag, it always means the same image.
    ImageId,
    "image_id",
    "sha256:",
    "sha256: and 64 lowercase hexadecimal characters"
);

/// Identifies one pod sandbox. Two sandboxes never share all four values.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SandboxIdentity {
    /// A DNS label.
    pub namespace: String,
    /// Name of the workload, a DNS subdomain.
    pub name: String,
    /// UUID of the workload in its canonical form: lowercase with hyphens.
    pub uid: String,
    /// Counts the sandboxes of the same workload, starting at 0.
    pub attempt: u32,
}

impl SandboxIdentity {
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidSpec`] that names the first invalid field.
    pub fn validate(&self) -> RuntimeResult<()> {
        let Self {
            namespace,
            name,
            uid,
            attempt: _,
        } = self;
        dns_label("identity.namespace", namespace)?;
        dns_subdomain("identity.name", name)?;
        check(
            is_canonical_uuid(uid),
            "identity.uid must be a lowercase UUID with hyphens",
        )
    }
}

/// Which network a pod sandbox uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxNetwork {
    /// A network namespace of its own. Needs a network plugin on the node.
    PodNetwork {
        /// A DNS label.
        hostname: String,
    },
    /// The network of the node, including services that listen only on its loopback address.
    /// The pod also uses the node's host name.
    HostNetwork,
}

/// Name resolution inside a pod sandbox.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsConfig {
    /// At most 3.
    pub servers: Vec<IpAddr>,
    /// At most 32 DNS subdomains.
    pub searches: Vec<String>,
    /// At most 16 options of `resolv.conf`, such as `ndots:5`.
    pub options: Vec<String>,
}

impl DnsConfig {
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidSpec`] that names the first invalid field.
    pub fn validate(&self) -> RuntimeResult<()> {
        let Self {
            servers,
            searches,
            options,
        } = self;
        check(
            !(servers.is_empty() && searches.is_empty() && options.is_empty()),
            "dns must not be empty; leave it out to use the settings of the node",
        )?;
        at_most("dns.servers", servers.len(), MAX_DNS_SERVERS)?;
        at_most("dns.searches", searches.len(), MAX_DNS_SEARCHES)?;
        for (index, search) in searches.iter().enumerate() {
            dns_subdomain(&format!("dns.searches[{index}]"), search)?;
        }
        at_most("dns.options", options.len(), MAX_DNS_OPTIONS)?;
        for (index, option) in options.iter().enumerate() {
            if !is_dns_option(option) {
                return Err(invalid(format!(
                    "dns.options[{index}] must be a resolv.conf option such as ndots:5, \
                     with at most {MAX_DNS_OPTION_BYTES} bytes"
                )));
            }
        }
        Ok(())
    }
}

/// A pod sandbox to create. Start from [`PodSandboxSpec::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodSandboxSpec {
    pub identity: SandboxIdentity,
    /// Generation of the workload that this sandbox belongs to, at least 1.
    pub generation: u64,
    pub network: SandboxNetwork,
    /// `None` uses the settings of the node.
    pub dns: Option<DnsConfig>,
    /// `None` is the runtime's default. Any other handler must be one that the runtime reports.
    pub runtime_handler: Option<String>,
}

impl PodSandboxSpec {
    /// A sandbox with a network of its own.
    #[must_use]
    pub fn new(identity: SandboxIdentity, generation: u64, hostname: impl Into<String>) -> Self {
        Self {
            identity,
            generation,
            network: SandboxNetwork::PodNetwork {
                hostname: hostname.into(),
            },
            dns: None,
            runtime_handler: None,
        }
    }

    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidSpec`] that names the first invalid field.
    pub fn validate(&self) -> RuntimeResult<()> {
        let Self {
            identity,
            generation,
            network,
            dns,
            runtime_handler,
        } = self;
        identity.validate()?;
        check(*generation >= 1, "generation must be at least 1")?;
        match network {
            SandboxNetwork::PodNetwork { hostname } => dns_label("network.hostname", hostname)?,
            SandboxNetwork::HostNetwork => {}
        }
        if let Some(dns) = dns {
            dns.validate()?;
        }
        if let Some(handler) = runtime_handler
            && !is_runtime_handler(handler)
        {
            return Err(invalid(format!(
                "runtime_handler must have 1 to {MAX_RUNTIME_HANDLER_BYTES} ASCII letters, \
                 digits, '.', '_' or '-'"
            )));
        }
        Ok(())
    }
}

/// Whether a container can write to its root filesystem.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RootFilesystem {
    #[default]
    ReadOnly,
    Writable,
}

/// A capability that a container can get back. All others are always dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AddedCapability {
    /// Listen on ports below 1024.
    NetBindService,
}

/// Runs the process as this user instead of the one that the image names. Never root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunAsUser {
    pub uid: u32,
    pub gid: u32,
}

impl RunAsUser {
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidSpec`] when an ID is 0 or above 2,147,483,647.
    pub fn validate(&self) -> RuntimeResult<()> {
        let Self { uid, gid } = *self;
        for (field, id) in [("user.uid", uid), ("user.gid", gid)] {
            in_range(field, id.into(), 1, MAX_USER_ID.into())?;
        }
        Ok(())
    }
}

/// Upper limits for one container. `None` means no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceLimits {
    /// From 10 to 1,024,000. 1000 is one CPU.
    pub cpu_millicores: Option<u64>,
    /// At least 4 MiB.
    pub memory_bytes: Option<u64>,
}

impl ResourceLimits {
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidSpec`] for a limit that the kernel or CRI cannot express.
    pub fn validate(&self) -> RuntimeResult<()> {
        let Self {
            cpu_millicores,
            memory_bytes,
        } = *self;
        if let Some(cpu) = cpu_millicores {
            in_range(
                "resources.cpu_millicores",
                cpu,
                MIN_CPU_MILLICORES,
                MAX_CPU_MILLICORES,
            )?;
        }
        if let Some(memory) = memory_bytes {
            in_range(
                "resources.memory_bytes",
                memory,
                MIN_MEMORY_BYTES,
                MAX_MEMORY_BYTES,
            )?;
        }
        Ok(())
    }
}

/// A container to create in a sandbox. Start from [`ContainerSpec::new`].
///
/// This is not the public `rustora_core::ContainerSpec`. `Debug` shows the names of the
/// environment variables, and only the number of command parts and arguments.
///
/// It cannot be serialized, because it contains secrets:
///
/// ```compile_fail,E0277
/// fn serialize<T: serde::Serialize>() {}
/// serialize::<rustora_adapters::ContainerSpec>();
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ContainerSpec {
    /// A DNS label.
    pub name: String,
    /// Counts the containers with this name in the same sandbox, starting at 0.
    pub attempt: u32,
    pub image: ImageId,
    /// Replaces the entry point of the image. Empty keeps it.
    pub command: Vec<String>,
    /// Replaces the default arguments of the image. Empty keeps them.
    pub args: Vec<String>,
    pub env: BTreeMap<String, SecretString>,
    /// An absolute path. `None` uses the one of the image.
    pub working_dir: Option<String>,
    pub root_filesystem: RootFilesystem,
    pub added_capabilities: BTreeSet<AddedCapability>,
    /// `None` uses the user of the image, which is often root.
    pub user: Option<RunAsUser>,
    pub resources: ResourceLimits,
}

impl ContainerSpec {
    /// Runs the image as it is, with a read-only root filesystem and without capabilities.
    #[must_use]
    pub fn new(name: impl Into<String>, attempt: u32, image: ImageId) -> Self {
        Self {
            name: name.into(),
            attempt,
            image,
            command: Vec::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
            working_dir: None,
            root_filesystem: RootFilesystem::default(),
            added_capabilities: BTreeSet::new(),
            user: None,
            resources: ResourceLimits::default(),
        }
    }

    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidSpec`] that names the first invalid field.
    pub fn validate(&self) -> RuntimeResult<()> {
        let Self {
            name,
            attempt: _,
            image: _,
            command,
            args,
            env,
            working_dir,
            root_filesystem: _,
            added_capabilities: _,
            user,
            resources,
        } = self;
        dns_label("name", name)?;
        at_most("command", command.len(), MAX_COMMAND_PARTS)?;
        at_most("args", args.len(), MAX_ARGS)?;
        at_most("env", env.len(), MAX_ENV_VARIABLES)?;
        check(
            command.first().is_none_or(|program| !program.is_empty()),
            "command[0] must not be empty",
        )?;
        let total = process_strings("command", command)?
            + process_strings("args", args)?
            + environment(env)?;
        if total > MAX_PROCESS_BYTES {
            return Err(invalid(format!(
                "command, args and env must have at most {MAX_PROCESS_BYTES} bytes together"
            )));
        }
        if let Some(path) = working_dir
            && !is_clean_absolute_path(path)
        {
            return Err(invalid(format!(
                "working_dir must be an absolute path of at most {MAX_WORKING_DIR_BYTES} bytes, \
                 without control characters and without . or .. parts"
            )));
        }
        if let Some(user) = user {
            user.validate()?;
        }
        resources.validate()
    }
}

impl fmt::Debug for ContainerSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            name,
            attempt,
            image,
            command,
            args,
            env,
            working_dir,
            root_filesystem,
            added_capabilities,
            user,
            resources,
        } = self;
        f.debug_struct("ContainerSpec")
            .field("name", name)
            .field("attempt", attempt)
            .field("image", image)
            .field("command_parts", &command.len())
            .field("args", &args.len())
            .field("env_names", &env.keys().collect::<Vec<_>>())
            .field("working_dir", working_dir)
            .field("root_filesystem", root_filesystem)
            .field("added_capabilities", added_capabilities)
            .field("user", user)
            .field("resources", resources)
            .finish()
    }
}

fn invalid(detail: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidSpec {
        detail: detail.into(),
    }
}

fn check(holds: bool, rule: &str) -> RuntimeResult<()> {
    if holds { Ok(()) } else { Err(invalid(rule)) }
}

fn at_most(field: &str, count: usize, max: usize) -> RuntimeResult<()> {
    if count <= max {
        Ok(())
    } else {
        Err(invalid(format!("{field} must have at most {max} entries")))
    }
}

fn in_range(field: &str, value: u64, min: u64, max: u64) -> RuntimeResult<()> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(invalid(format!("{field} must be between {min} and {max}")))
    }
}

fn dns_label(field: &str, value: &str) -> RuntimeResult<()> {
    validate_dns_label(value, field).map_err(|_| {
        invalid(format!(
            "{field} must be a DNS label: 1 to 63 lowercase letters, digits or inner hyphens"
        ))
    })
}

fn dns_subdomain(field: &str, value: &str) -> RuntimeResult<()> {
    validate_dns_subdomain(value, field).map_err(|_| {
        invalid(format!(
            "{field} must be a DNS subdomain: DNS labels joined by dots, at most 253 characters"
        ))
    })
}

const fn is_lowercase_hex(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(is_lowercase_hex)
}

fn is_canonical_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => is_lowercase_hex(byte),
        })
}

/// `name` or `name:number`.
fn is_dns_option(option: &str) -> bool {
    let (name, number) = option
        .split_once(':')
        .map_or((option, None), |(name, number)| (name, Some(number)));
    option.len() <= MAX_DNS_OPTION_BYTES
        && !name.is_empty()
        && name
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        && number.is_none_or(|number| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn is_runtime_handler(handler: &str) -> bool {
    (1..=MAX_RUNTIME_HANDLER_BYTES).contains(&handler.len())
        && handler
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn is_clean_absolute_path(path: &str) -> bool {
    path.len() <= MAX_WORKING_DIR_BYTES
        && path.starts_with('/')
        && !path.chars().any(char::is_control)
        && !path.split('/').any(|part| matches!(part, "." | ".."))
}

/// Checks command parts or arguments and returns the bytes that the kernel needs for them.
///
/// Line breaks and other control characters are allowed, because a shell script is a normal
/// argument. Only a zero byte is not, because it would end the text early.
fn process_strings(field: &str, values: &[String]) -> RuntimeResult<usize> {
    let mut total = 0;
    for (index, value) in values.iter().enumerate() {
        if value.contains('\0') || value.len() > MAX_PROCESS_STRING_BYTES {
            return Err(invalid(format!(
                "{field}[{index}] must have at most {MAX_PROCESS_STRING_BYTES} bytes and no \
                 zero byte"
            )));
        }
        total += value.len() + 1;
    }
    Ok(total)
}

/// Like [`process_strings`], for `NAME=value`.
fn environment(env: &BTreeMap<String, SecretString>) -> RuntimeResult<usize> {
    let mut total = 0;
    for (name, value) in env {
        // With a '=' in the name, the process would see another variable.
        if name.trim().is_empty()
            || name.len() > MAX_ENV_NAME_BYTES
            || name.chars().any(|ch| ch == '=' || ch.is_control())
        {
            return Err(invalid(format!(
                "env names must have 1 to {MAX_ENV_NAME_BYTES} bytes, without '=' and control \
                 characters"
            )));
        }
        let value = value.expose_secret();
        let length = name.len() + 1 + value.len();
        if value.contains('\0') || length > MAX_PROCESS_STRING_BYTES {
            return Err(invalid(format!(
                "env {name:?} must have at most {MAX_PROCESS_STRING_BYTES} bytes with its name, \
                 and no zero byte"
            )));
        }
        total += length + 1;
    }
    Ok(total)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const UID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
    /// Part of rejected values. Must never show up in an error.
    const MARK: &str = "hunter2XYZ";

    fn image() -> RuntimeResult<ImageId> {
        ImageId::new(format!("sha256:{}", "a".repeat(64)))
    }

    fn sandbox() -> PodSandboxSpec {
        let identity = SandboxIdentity {
            namespace: "default".to_owned(),
            name: "web.example".to_owned(),
            uid: UID.to_owned(),
            attempt: 0,
        };
        PodSandboxSpec::new(identity, 1, "web")
    }

    fn longest_subdomain() -> String {
        let label = "a".repeat(63);
        [label.as_str(), &label, &label, &label[..61]].join(".")
    }

    /// The largest sandbox that is still valid.
    pub(crate) fn largest_sandbox() -> PodSandboxSpec {
        let identity = SandboxIdentity {
            namespace: "n".repeat(63),
            name: longest_subdomain(),
            uid: UID.to_owned(),
            attempt: u32::MAX,
        };
        let mut spec = PodSandboxSpec::new(identity, u64::MAX, "h".repeat(63));
        spec.dns = Some(DnsConfig {
            servers: vec![IpAddr::from([0xffff_u16; 8]); MAX_DNS_SERVERS],
            searches: vec![longest_subdomain(); MAX_DNS_SEARCHES],
            options: vec!["o".repeat(MAX_DNS_OPTION_BYTES); MAX_DNS_OPTIONS],
        });
        spec.runtime_handler = Some("h".repeat(MAX_RUNTIME_HANDLER_BYTES));
        spec
    }

    /// The largest container that is still valid.
    pub(crate) fn largest_container() -> RuntimeResult<ContainerSpec> {
        let mut spec = ContainerSpec::new("a".repeat(63), u32::MAX, image()?);
        spec.command = vec!["c".to_owned(); MAX_COMMAND_PARTS];
        spec.args = vec!["a".to_owned(); MAX_ARGS];
        spec.env = (0..MAX_ENV_VARIABLES)
            .map(|index| (format!("V{index:03}"), SecretString::default()))
            .collect();
        spec.working_dir = Some(format!("/{}", "w".repeat(MAX_WORKING_DIR_BYTES - 1)));
        let used = 2 * (MAX_COMMAND_PARTS + MAX_ARGS) + 6 * MAX_ENV_VARIABLES;
        let mut left = MAX_PROCESS_BYTES - used;
        for arg in &mut spec.args {
            let more = left.min(MAX_PROCESS_STRING_BYTES - arg.len());
            arg.push_str(&"a".repeat(more));
            left -= more;
        }
        Ok(spec)
    }

    #[track_caller]
    fn assert_rejected(result: &RuntimeResult<()>, field: &str) {
        let detail = match result {
            Err(RuntimeError::InvalidSpec { detail }) => detail.as_str(),
            _ => "",
        };
        assert!(detail.starts_with(field), "{field}: {result:?}");
        assert!(!detail.contains(MARK), "{field}: {detail}");
        assert!(detail.len() < 512, "{field}: {} bytes", detail.len());
    }

    /// A text field with values that must be accepted and values that must be rejected.
    type TextCase<T> = (&'static str, fn(&mut T, String), Vec<String>, Vec<String>);

    fn texts(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn check_texts<T: Clone + fmt::Debug>(
        base: &T,
        cases: Vec<TextCase<T>>,
        validate: fn(&T) -> RuntimeResult<()>,
    ) {
        for (field, set, good, bad) in cases {
            assert!(!good.is_empty() && !bad.is_empty(), "{field}");
            for value in good {
                let mut spec = base.clone();
                set(&mut spec, value.clone());
                assert_eq!(validate(&spec), Ok(()), "{field} {value:.80?}");
            }
            for value in bad {
                let mut spec = base.clone();
                set(&mut spec, value);
                assert_rejected(&validate(&spec), field);
            }
        }
    }

    #[test]
    fn ids_reject_short_and_uppercase() {
        let hex = "0123456789abcdef".repeat(4);
        assert_eq!(
            SandboxId::new(hex.as_str()).map(|id| id.to_string()),
            Ok(hex.clone())
        );
        assert_eq!(
            ContainerId::new(hex.as_str()).map(|id| id.as_str().to_owned()),
            Ok(hex.clone())
        );
        let image = format!("sha256:{hex}");
        assert_eq!(
            ImageId::new(image.as_str()).map(|id| id.to_string()),
            Ok(image.clone())
        );

        let short = hex.get(..63).unwrap_or_default();
        for bad in [
            "",
            MARK,
            short,
            hex.get(..12).unwrap_or_default(),
            &format!("{hex}0"),
            &format!("{short}g"),
            &format!("{short}\n"),
            &format!("{short}\u{e9}"),
            &hex.to_uppercase(),
        ] {
            assert_rejected(&SandboxId::new(bad).map(drop), "sandbox_id");
            assert_rejected(&ContainerId::new(bad).map(drop), "container_id");
            assert_rejected(&ImageId::new(format!("sha256:{bad}")).map(drop), "image_id");
        }
        assert_rejected(&SandboxId::new(image.as_str()).map(drop), "sandbox_id");
        for bad in [
            hex.clone(),
            format!("SHA256:{hex}"),
            format!("sha512:{hex}"),
            format!("busybox@{image}"),
        ] {
            assert_rejected(&ImageId::new(bad).map(drop), "image_id");
        }
    }

    #[test]
    fn sandbox_spec_validation_table() {
        let label = "a".repeat(63);
        let subdomain = longest_subdomain();
        assert_eq!(subdomain.len(), 253);
        let long_label = format!("{label}a");
        let long_subdomain = format!("{subdomain}a");
        let marked = format!("Bad_{MARK}");
        let bad_label = texts(&["", ".", "..", "a/b", "../a", "a.b", "-a", "a-", "a\0", "A"]);
        let bad_subdomain = texts(&["", ".", "..", "a..b", "a/b", "../a", "a.", "a\nb", "A.b"]);
        let with = |mut values: Vec<String>, more: [&String; 2]| {
            values.extend(more.map(Clone::clone));
            values
        };
        let cases: Vec<TextCase<PodSandboxSpec>> = vec![
            (
                "identity.namespace",
                |spec, value| spec.identity.namespace = value,
                texts(&["a", "team-1", &label]),
                with(bad_label.clone(), [&long_label, &marked]),
            ),
            (
                "identity.name",
                |spec, value| spec.identity.name = value,
                texts(&["a", "web.v1-2.example", &subdomain]),
                with(bad_subdomain.clone(), [&long_subdomain, &marked]),
            ),
            (
                "identity.uid",
                |spec, value| spec.identity.uid = value,
                texts(&[UID]),
                with(
                    texts(&[
                        "",
                        "../../../../../../../../../../../etc",
                        "0f8fad5bd9cb469fa16570867728950e",
                        "0f8fad5b-d9cb-469f-a165-70867728950",
                        "0f8fad5b-d9cb-469f-a165-70867728950e0",
                        "0f8fad5b-d9cb-469f-a165-70867728950g",
                        "0f8fad5bd-9cb-469f-a165-70867728950e",
                        "{0f8fad5b-d9cb-469f-a165-70867728950e}",
                    ]),
                    [&UID.to_uppercase(), &marked],
                ),
            ),
            (
                "network.hostname",
                |spec, value| spec.network = SandboxNetwork::PodNetwork { hostname: value },
                texts(&["a", "web-1", &label]),
                with(bad_label, [&long_label, &marked]),
            ),
            (
                "dns.searches[0]",
                |spec, value| spec.dns.get_or_insert_default().searches.push(value),
                texts(&["local", "svc.cluster.local", &subdomain]),
                with(bad_subdomain, [&long_subdomain, &marked]),
            ),
            (
                "dns.options[0]",
                |spec, value| spec.dns.get_or_insert_default().options.push(value),
                texts(&["ndots:5", "edns0", "single-request", &"o".repeat(64)]),
                with(
                    texts(&[
                        "",
                        ":",
                        ":5",
                        "ndots:",
                        "ndots:x",
                        "ndots:5:5",
                        "a b",
                        "a\nb",
                    ]),
                    [&"o".repeat(65), &marked],
                ),
            ),
            (
                "runtime_handler",
                |spec, value| spec.runtime_handler = Some(value),
                texts(&["runc", "kata_qemu-1.0", &"h".repeat(253)]),
                with(
                    texts(&["", "a/b", "a b", "a\0", "\u{e9}"]),
                    [&"h".repeat(254), &format!("{MARK}!")],
                ),
            ),
        ];
        check_texts(&sandbox(), cases, PodSandboxSpec::validate);
    }

    #[test]
    fn sandbox_counts_and_defaults() {
        let spec = sandbox();
        assert_eq!(spec.validate(), Ok(()));
        assert!(matches!(spec.network, SandboxNetwork::PodNetwork { .. }));
        assert_eq!((&spec.dns, &spec.runtime_handler), (&None, &None));

        let mut host_network = sandbox();
        host_network.network = SandboxNetwork::HostNetwork;
        host_network.identity.attempt = u32::MAX;
        host_network.generation = u64::MAX;
        assert_eq!(host_network.validate(), Ok(()));
        host_network.generation = 0;
        assert_rejected(&host_network.validate(), "generation");

        let with_dns = |servers: usize, searches: usize, options: usize| {
            let mut spec = sandbox();
            spec.dns = Some(DnsConfig {
                servers: vec![IpAddr::from([10, 0, 0, 1]); servers],
                searches: vec!["a".to_owned(); searches],
                options: vec!["edns0".to_owned(); options],
            });
            spec.validate()
        };
        assert_eq!(with_dns(3, 32, 16), Ok(()));
        assert_eq!(with_dns(1, 0, 0), Ok(()));
        assert_rejected(&with_dns(0, 0, 0), "dns must not be empty");
        assert_rejected(&with_dns(4, 0, 0), "dns.servers");
        assert_rejected(&with_dns(0, 33, 0), "dns.searches");
        assert_rejected(&with_dns(0, 0, 17), "dns.options");
    }

    #[test]
    fn container_spec_validation_table() -> RuntimeResult<()> {
        let base = ContainerSpec::new("web", 0, image()?);
        assert_eq!(base.validate(), Ok(()));
        let longest = "x".repeat(MAX_PROCESS_STRING_BYTES);
        let too_long = format!("{MARK}{}", "x".repeat(MAX_PROCESS_STRING_BYTES));
        let zero_byte = format!("{MARK}\0");
        let longest_path = format!("/{}", "w".repeat(MAX_WORKING_DIR_BYTES - 1));
        let cases: Vec<TextCase<ContainerSpec>> = vec![
            (
                "name",
                |spec, value| spec.name = value,
                texts(&["a", "side-car", &"a".repeat(63)]),
                texts(&[
                    "",
                    "..",
                    "a/b",
                    "a_b",
                    "a.b",
                    "A",
                    "a\n",
                    MARK,
                    &"a".repeat(64),
                ]),
            ),
            (
                "command[0]",
                |spec, value| spec.command = vec![value],
                texts(&["/bin/sh", "a b", &longest]),
                texts(&["", &zero_byte, &too_long]),
            ),
            (
                "command[1]",
                |spec, value| spec.command = vec!["sh".to_owned(), value],
                texts(&["", "echo a\n\techo b", &longest]),
                texts(&[&zero_byte, &too_long]),
            ),
            (
                "args[0]",
                |spec, value| spec.args = vec![value],
                texts(&["", "line 1\nline 2", &longest]),
                texts(&[&zero_byte, &too_long]),
            ),
            (
                "env names",
                |spec, value| {
                    spec.env.insert(value, SecretString::default());
                },
                texts(&["PATH", "a.b-c", "_", &"N".repeat(256)]),
                texts(&["", " ", "A=B", "=", "A\0", "A\n", &"N".repeat(257)]),
            ),
            (
                "env \"NAME\"",
                |spec, value| {
                    let value = SecretString::new(value);
                    spec.env.insert("NAME".to_owned(), value);
                },
                texts(&["", "a=b", "line 1\nline 2", &longest[5..]]),
                texts(&[&zero_byte, &too_long, &format!("{MARK}{}", &longest[14..])]),
            ),
            (
                "working_dir",
                |spec, value| spec.working_dir = Some(value),
                texts(&["/", "/app", "/app/", "/a b/..c/d..", &longest_path]),
                texts(&[
                    "",
                    "app",
                    "./app",
                    "..",
                    "/..",
                    "/app/../etc",
                    "/app/..",
                    "/./app",
                    "/a\0",
                    "/a\nb",
                    "C:\\app",
                    MARK,
                    &format!("{longest_path}w"),
                ]),
            ),
        ];
        check_texts(&base, cases, ContainerSpec::validate);
        Ok(())
    }

    #[test]
    fn container_counts_and_total_size() -> RuntimeResult<()> {
        let base = ContainerSpec::new("web", 0, image()?);
        let with = |command: usize, args: usize, env: usize| {
            let mut spec = base.clone();
            spec.command = vec!["c".to_owned(); command];
            spec.args = vec!["a".to_owned(); args];
            spec.env = (0..env)
                .map(|index| (format!("V{index}"), SecretString::default()))
                .collect();
            spec.validate()
        };
        assert_eq!(with(64, 256, 256), Ok(()));
        assert_rejected(&with(65, 0, 0), "command");
        assert_rejected(&with(0, 257, 0), "args");
        assert_rejected(&with(0, 0, 257), "env");

        // The largest process that the public `ContainerSpec` accepts.
        let mut public = base.clone();
        public.command = vec!["c".repeat(4096); 64];
        public.args = vec!["a".repeat(4096); 256];
        public.env = (0..128)
            .map(|index| (format!("{index:0256}"), SecretString::new("v".repeat(4096))))
            .collect();
        assert_eq!(public.validate(), Ok(()));

        let largest = largest_container()?;
        assert_eq!(largest.validate(), Ok(()));
        // One more byte in any of the three parts.
        let mut command = largest.clone();
        command.command[0].push('c');
        let mut args = largest.clone();
        args.args[MAX_ARGS - 1].push('a');
        let mut env = largest;
        env.env.insert("V000".to_owned(), SecretString::new("x"));
        for spec in [command, args, env] {
            assert_rejected(&spec.validate(), "command, args and env");
        }
        Ok(())
    }

    #[test]
    fn user_and_resource_limit_table() -> RuntimeResult<()> {
        let base = ContainerSpec::new("web", 0, image()?);
        let user = |uid, gid| {
            let mut spec = base.clone();
            spec.user = Some(RunAsUser { uid, gid });
            spec.validate()
        };
        assert_eq!(user(1, 1), Ok(()));
        assert_eq!(user(2_147_483_647, 2_147_483_647), Ok(()));
        for bad in [0, 2_147_483_648, u32::MAX] {
            assert_rejected(&user(bad, 1), "user.uid");
            assert_rejected(&user(1, bad), "user.gid");
        }

        let limits = |cpu_millicores, memory_bytes| {
            let mut spec = base.clone();
            spec.resources = ResourceLimits {
                cpu_millicores,
                memory_bytes,
            };
            spec.validate()
        };
        for good in [10, 1_024_000] {
            assert_eq!(limits(Some(good), None), Ok(()));
        }
        for bad in [0, 9, 1_024_001, u64::MAX] {
            assert_rejected(&limits(Some(bad), None), "resources.cpu_millicores");
        }
        for good in [4_194_304, 9_223_372_036_854_775_807] {
            assert_eq!(limits(None, Some(good)), Ok(()));
        }
        for bad in [0, 4_194_303, 9_223_372_036_854_775_808] {
            assert_rejected(&limits(None, Some(bad)), "resources.memory_bytes");
        }
        Ok(())
    }

    #[test]
    fn container_defaults_are_the_safe_ones() -> RuntimeResult<()> {
        let spec = ContainerSpec::new("web", 0, image()?);
        assert_eq!(spec.root_filesystem, RootFilesystem::ReadOnly);
        assert_eq!(spec.added_capabilities, BTreeSet::new());
        assert_eq!(spec.user, None);
        assert_eq!(spec.resources, ResourceLimits::default());
        Ok(())
    }

    #[test]
    fn container_spec_debug_shows_env_names_only() -> RuntimeResult<()> {
        let mut spec = ContainerSpec::new("web", 0, image()?);
        spec.command = vec![format!("--command={MARK}")];
        spec.args = vec![format!("--password={MARK}")];
        spec.env
            .insert("DB_PASSWORD".to_owned(), SecretString::new(MARK));
        for text in [format!("{spec:?}"), format!("{spec:#?}")] {
            assert!(text.contains("DB_PASSWORD"), "{text}");
            assert!(!text.contains(MARK), "{text}");
            assert!(!text.contains("--"), "{text}");
        }
        Ok(())
    }
}
