//! The security settings of every sandbox and container (`G2E-DEC-12`, `G2E-DEC-13`).
//!
//! This is the only module that may name a field of a CRI security context, or a field that
//! gives a container access to the host. A test below searches the other modules for them.
//!
//! The messages are written out without `..Default::default()`. So a field that a new CRI
//! version adds does not compile until somebody has decided on its value.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use tokio::sync::OnceCell;

use super::proto;
use super::proto::security_profile::ProfileType;
use crate::error::RuntimeResult;
use crate::spec::{AddedCapability, ContainerSpec, PodSandboxSpec, RootFilesystem, SandboxNetwork};

/// Says whether the kernel uses `AppArmor`: `Y` or `N`.
const APPARMOR_ENABLED: &str = "/sys/module/apparmor/parameters/enabled";

/// Files that show or change the state of the node. A container sees them as empty.
const MASKED_PATHS: [&str; 11] = [
    "/proc/acpi",
    "/proc/asound",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/sys/firmware",
    "/sys/devices/virtual/powercap",
];

/// Kernel settings that a container may read but not change.
const READ_ONLY_PATHS: [&str; 5] = [
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
];

/// The network namespace of a sandbox and of all its containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NetworkMode {
    Pod,
    Host,
}

impl NetworkMode {
    /// The mode that the runtime reports for a sandbox. `None` when it reports none, or one
    /// that RUSTORA never asks for.
    pub(super) fn reported(status: &proto::PodSandboxStatus) -> Option<Self> {
        let options = status
            .linux
            .as_ref()?
            .namespaces
            .as_ref()?
            .options
            .as_ref()?;
        match proto::NamespaceMode::try_from(options.network).ok()? {
            proto::NamespaceMode::Pod => Some(Self::Pod),
            proto::NamespaceMode::Node => Some(Self::Host),
            proto::NamespaceMode::Container | proto::NamespaceMode::Target => None,
        }
    }

    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Pod => "pod",
            Self::Host => "host",
        }
    }
}

impl From<&SandboxNetwork> for NetworkMode {
    fn from(network: &SandboxNetwork) -> Self {
        match network {
            SandboxNetwork::PodNetwork { .. } => Self::Pod,
            SandboxNetwork::HostNetwork => Self::Host,
        }
    }
}

/// Protections that not every node and runtime has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SecuritySupport {
    /// From [`AppArmor::is_enabled`].
    pub(super) apparmor: bool,
    /// From `RuntimeStatusInfo::supplemental_groups_policy`.
    pub(super) strict_groups: bool,
}

impl SecuritySupport {
    pub(super) const fn new(apparmor: bool, strict_groups: bool) -> Self {
        Self {
            apparmor,
            strict_groups,
        }
    }
}

/// Whether this node uses `AppArmor`.
#[derive(Debug)]
pub(super) struct AppArmor {
    parameter: PathBuf,
    enabled: OnceCell<bool>,
}

impl AppArmor {
    pub(super) fn of_this_node() -> Self {
        Self::from_parameter(Path::new(APPARMOR_ENABLED))
    }

    /// Tests use a file of their own.
    fn from_parameter(path: &Path) -> Self {
        Self {
            parameter: path.to_path_buf(),
            enabled: OnceCell::new(),
        }
    }

    /// Reads the kernel parameter once. It cannot change while the node runs.
    ///
    /// A missing file means no. If the file cannot be read, the answer is also no, because a
    /// protection that is not proven must not be reported as applied. That answer is not
    /// kept, so the next call tries again.
    pub(super) async fn is_enabled(&self) -> bool {
        let read = || async {
            let path = self.parameter.clone();
            // Reading a file blocks.
            tokio::task::spawn_blocking(move || read_parameter(&path))
                .await
                .map_err(io::Error::other)?
        };
        match self.enabled.get_or_try_init(read).await {
            Ok(enabled) => *enabled,
            Err(error) => {
                tracing::warn!(
                    kind = %error.kind(),
                    "cannot find out whether AppArmor is enabled"
                );
                false
            }
        }
    }
}

fn read_parameter(path: &Path) -> io::Result<bool> {
    match std::fs::read(path) {
        Ok(value) => Ok(value.trim_ascii_end() == b"Y"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// A container configuration with every protection that the node has.
#[derive(Debug)]
#[must_use]
pub(super) struct HardenedContainer {
    name: String,
    config: proto::ContainerConfig,
    not_applied: Vec<&'static str>,
}

impl HardenedContainer {
    /// Returns the configuration. Logs the protections that this container does not get, so
    /// they cannot go unnoticed.
    pub(super) fn into_config(self) -> proto::ContainerConfig {
        if !self.not_applied.is_empty() {
            tracing::warn!(
                container = %self.name,
                not_applied = %self.not_applied.join(","),
                "the container runs without protections that this node or runtime lacks"
            );
        }
        self.config
    }
}

/// The start of every container configuration. The caller adds what the container runs, its
/// labels and its log path, and leaves the rest as it is.
///
/// `network` is the mode that the runtime reports for the sandbox.
///
/// # Errors
///
/// Returns `RuntimeError::InvalidSpec` when the spec is invalid.
pub(super) fn container_config_base(
    spec: &ContainerSpec,
    network: NetworkMode,
    support: SecuritySupport,
    resources: Option<proto::LinuxContainerResources>,
) -> RuntimeResult<HardenedContainer> {
    spec.validate()?;
    let not_applied = [
        (support.apparmor, "apparmor"),
        // The groups that the image gives its user in `/etc/group` are added.
        (support.strict_groups, "strict_supplemental_groups"),
    ]
    .into_iter()
    .filter_map(|(applied, name)| (!applied).then_some(name))
    .collect();
    let config = proto::ContainerConfig {
        // For the caller.
        metadata: None,
        image: None,
        command: Vec::new(),
        args: Vec::new(),
        working_dir: String::new(),
        envs: Vec::new(),
        labels: HashMap::new(),
        log_path: String::new(),
        // Final.
        mounts: Vec::new(),
        devices: Vec::new(),
        cdi_devices: Vec::new(),
        annotations: HashMap::new(),
        stdin: false,
        stdin_once: false,
        tty: false,
        linux: Some(proto::LinuxContainerConfig {
            resources,
            security_context: Some(container_security_context(spec, network, support)),
        }),
        windows: None,
    };
    Ok(HardenedContainer {
        name: spec.name.clone(),
        config,
        not_applied,
    })
}

/// The start of every sandbox configuration. The caller adds the metadata, labels, DNS
/// settings and log directory, and leaves the rest as it is.
///
/// # Errors
///
/// Returns `RuntimeError::InvalidSpec` when the spec is invalid.
pub(super) fn sandbox_config_base(
    spec: &PodSandboxSpec,
    support: SecuritySupport,
) -> RuntimeResult<proto::PodSandboxConfig> {
    spec.validate()?;
    let hostname = match &spec.network {
        SandboxNetwork::PodNetwork { hostname } => hostname.clone(),
        // CRI allows no name of its own in the network of the node.
        SandboxNetwork::HostNetwork => String::new(),
    };
    Ok(proto::PodSandboxConfig {
        // For the caller.
        metadata: None,
        log_directory: String::new(),
        dns_config: None,
        labels: HashMap::new(),
        // Final.
        hostname,
        port_mappings: Vec::new(),
        annotations: HashMap::new(),
        linux: Some(proto::LinuxPodSandboxConfig {
            cgroup_parent: String::new(),
            security_context: Some(sandbox_security_context((&spec.network).into(), support)),
            sysctls: HashMap::new(),
            overhead: None,
            resources: None,
        }),
        windows: None,
    })
}

#[expect(deprecated, reason = "the old profile field must stay empty")]
fn container_security_context(
    spec: &ContainerSpec,
    network: NetworkMode,
    support: SecuritySupport,
) -> proto::LinuxContainerSecurityContext {
    let id = |value: u32| proto::Int64Value {
        value: value.into(),
    };
    proto::LinuxContainerSecurityContext {
        privileged: false,
        capabilities: Some(proto::Capability {
            drop_capabilities: vec!["ALL".to_owned()],
            add_capabilities: spec
                .added_capabilities
                .iter()
                .map(|capability| match capability {
                    AddedCapability::NetBindService => "NET_BIND_SERVICE".to_owned(),
                })
                .collect(),
            add_ambient_capabilities: Vec::new(),
        }),
        no_new_privs: true,
        seccomp: Some(runtime_default()),
        apparmor: support.apparmor.then(runtime_default),
        // An image user is used when these are not set.
        run_as_user: spec.user.map(|user| id(user.uid)),
        run_as_group: spec.user.map(|user| id(user.gid)),
        run_as_username: String::new(),
        readonly_rootfs: match spec.root_filesystem {
            RootFilesystem::ReadOnly => true,
            RootFilesystem::Writable => false,
        },
        namespace_options: Some(namespaces(network)),
        masked_paths: MASKED_PATHS.map(str::to_owned).to_vec(),
        readonly_paths: READ_ONLY_PATHS.map(str::to_owned).to_vec(),
        supplemental_groups: Vec::new(),
        supplemental_groups_policy: groups_policy(support),
        // The runtime chooses the label.
        selinux_options: None,
        apparmor_profile: String::new(),
        seccomp_profile_path: String::new(),
    }
}

/// For the runtime's own process that holds the namespaces of the sandbox.
#[expect(deprecated, reason = "the old profile field must stay empty")]
fn sandbox_security_context(
    network: NetworkMode,
    support: SecuritySupport,
) -> proto::LinuxSandboxSecurityContext {
    proto::LinuxSandboxSecurityContext {
        privileged: false,
        seccomp: Some(runtime_default()),
        // containerd 1.7.24 and 2.0.15 ignore this field for sandboxes.
        apparmor: support.apparmor.then(runtime_default),
        run_as_user: None,
        run_as_group: None,
        readonly_rootfs: true,
        namespace_options: Some(namespaces(network)),
        supplemental_groups: Vec::new(),
        supplemental_groups_policy: groups_policy(support),
        selinux_options: None,
        seccomp_profile_path: String::new(),
    }
}

fn runtime_default() -> proto::SecurityProfile {
    proto::SecurityProfile {
        profile_type: ProfileType::RuntimeDefault.into(),
        localhost_ref: String::new(),
    }
}

/// Containers of one pod share the network and IPC, but do not see each other's processes.
fn namespaces(network: NetworkMode) -> proto::NamespaceOption {
    let network = match network {
        NetworkMode::Pod => proto::NamespaceMode::Pod,
        NetworkMode::Host => proto::NamespaceMode::Node,
    };
    proto::NamespaceOption {
        network: network.into(),
        pid: proto::NamespaceMode::Container.into(),
        ipc: proto::NamespaceMode::Pod.into(),
        target_id: String::new(),
        userns_options: None,
    }
}

fn groups_policy(support: SecuritySupport) -> i32 {
    if support.strict_groups {
        proto::SupplementalGroupsPolicy::Strict.into()
    } else {
        // The only policy that such a runtime knows.
        proto::SupplementalGroupsPolicy::Merge.into()
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs;

    use prost::Message;

    use super::*;
    use crate::cri::testing::LogCapture;
    use crate::error::RuntimeError;
    use crate::spec::tests::{largest_container, largest_sandbox};
    use crate::spec::{ImageId, ResourceLimits, RunAsUser, SandboxIdentity};

    type TestResult = Result<(), Box<dyn Error>>;

    // The values of the protocol, not of the generated code.
    const POD: i32 = 0;
    const CONTAINER: i32 = 1;
    const NODE: i32 = 2;
    const RUNTIME_DEFAULT: i32 = 0;
    const MERGE: i32 = 0;
    const STRICT: i32 = 1;

    const FULL: SecuritySupport = SecuritySupport {
        apparmor: true,
        strict_groups: true,
    };

    fn container() -> RuntimeResult<ContainerSpec> {
        let image = ImageId::new(format!("sha256:{}", "a".repeat(64)))?;
        Ok(ContainerSpec::new("web", 0, image))
    }

    fn sandbox(network: SandboxNetwork) -> PodSandboxSpec {
        let identity = SandboxIdentity {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            uid: "0f8fad5b-d9cb-469f-a165-70867728950e".to_owned(),
            attempt: 0,
        };
        PodSandboxSpec {
            network,
            ..PodSandboxSpec::new(identity, 1, "web-0")
        }
    }

    fn default_profile() -> proto::SecurityProfile {
        proto::SecurityProfile {
            profile_type: RUNTIME_DEFAULT,
            localhost_ref: String::new(),
        }
    }

    fn namespaces_with(network: i32) -> proto::NamespaceOption {
        proto::NamespaceOption {
            network,
            pid: CONTAINER,
            ipc: POD,
            target_id: String::new(),
            userns_options: None,
        }
    }

    /// The table of `G2E-DEC-13` for a container that asks for nothing special.
    #[expect(deprecated, reason = "every field is compared")]
    fn expected_container_context() -> proto::LinuxContainerSecurityContext {
        let texts = |values: &[&str]| values.iter().map(|value| (*value).to_owned()).collect();
        proto::LinuxContainerSecurityContext {
            capabilities: Some(proto::Capability {
                add_capabilities: vec![],
                drop_capabilities: texts(&["ALL"]),
                add_ambient_capabilities: vec![],
            }),
            privileged: false,
            namespace_options: Some(namespaces_with(POD)),
            selinux_options: None,
            run_as_user: None,
            run_as_group: None,
            run_as_username: String::new(),
            readonly_rootfs: true,
            supplemental_groups: vec![],
            supplemental_groups_policy: STRICT,
            no_new_privs: true,
            masked_paths: texts(&[
                "/proc/acpi",
                "/proc/asound",
                "/proc/kcore",
                "/proc/keys",
                "/proc/latency_stats",
                "/proc/timer_list",
                "/proc/timer_stats",
                "/proc/sched_debug",
                "/proc/scsi",
                "/sys/firmware",
                "/sys/devices/virtual/powercap",
            ]),
            readonly_paths: texts(&[
                "/proc/bus",
                "/proc/fs",
                "/proc/irq",
                "/proc/sys",
                "/proc/sysrq-trigger",
            ]),
            seccomp: Some(default_profile()),
            apparmor: Some(default_profile()),
            apparmor_profile: String::new(),
            seccomp_profile_path: String::new(),
        }
    }

    #[expect(deprecated, reason = "every field is compared")]
    fn expected_sandbox_context() -> proto::LinuxSandboxSecurityContext {
        proto::LinuxSandboxSecurityContext {
            namespace_options: Some(namespaces_with(POD)),
            selinux_options: None,
            run_as_user: None,
            run_as_group: None,
            readonly_rootfs: true,
            supplemental_groups: vec![],
            supplemental_groups_policy: STRICT,
            privileged: false,
            seccomp: Some(default_profile()),
            apparmor: Some(default_profile()),
            seccomp_profile_path: String::new(),
        }
    }

    fn container_context(
        spec: &ContainerSpec,
        network: NetworkMode,
        support: SecuritySupport,
    ) -> Result<proto::LinuxContainerSecurityContext, Box<dyn Error>> {
        let config = container_config_base(spec, network, support, None)?.into_config();
        Ok(config
            .linux
            .and_then(|linux| linux.security_context)
            .ok_or("no security context")?)
    }

    fn sandbox_context(
        network: SandboxNetwork,
        support: SecuritySupport,
    ) -> Result<proto::LinuxSandboxSecurityContext, Box<dyn Error>> {
        Ok(sandbox_config_base(&sandbox(network), support)?
            .linux
            .and_then(|linux| linux.security_context)
            .ok_or("no security context")?)
    }

    #[test]
    fn container_security_context_sets_every_field() -> TestResult {
        let resources = proto::LinuxContainerResources {
            cpu_quota: 1000,
            ..proto::LinuxContainerResources::default()
        };
        let config = container_config_base(
            &container()?,
            NetworkMode::Pod,
            FULL,
            Some(resources.clone()),
        )?
        .into_config();
        // Without `..`, so that a new field does not compile here.
        let proto::ContainerConfig {
            metadata,
            image,
            command,
            args,
            working_dir,
            envs,
            mounts,
            devices,
            labels,
            annotations,
            log_path,
            stdin,
            stdin_once,
            tty,
            linux,
            windows,
            cdi_devices,
        } = config;
        assert_eq!((stdin, stdin_once, tty), (false, false, false));
        assert_eq!((mounts, devices, cdi_devices), (vec![], vec![], vec![]));
        assert_eq!((annotations, windows), (HashMap::new(), None));
        let proto::LinuxContainerConfig {
            resources: limits,
            security_context,
        } = linux.ok_or("no Linux settings")?;
        assert_eq!(limits, Some(resources));
        assert_eq!(security_context, Some(expected_container_context()));

        // The caller sets these.
        assert_eq!((metadata, image, labels), (None, None, HashMap::new()));
        assert_eq!((command, args, envs), (vec![], vec![], vec![]));
        assert_eq!((working_dir, log_path), (String::new(), String::new()));
        Ok(())
    }

    #[test]
    fn sandbox_security_context_sets_every_field() -> TestResult {
        for (network, name, mode) in [
            (
                SandboxNetwork::PodNetwork {
                    hostname: "web-0".to_owned(),
                },
                "web-0",
                POD,
            ),
            (SandboxNetwork::HostNetwork, "", NODE),
        ] {
            let proto::PodSandboxConfig {
                metadata,
                hostname,
                log_directory,
                dns_config,
                port_mappings,
                labels,
                annotations,
                linux,
                windows,
            } = sandbox_config_base(&sandbox(network), FULL)?;
            assert_eq!(hostname, name);
            assert_eq!((port_mappings, windows), (vec![], None));
            assert_eq!(annotations, HashMap::new());
            let proto::LinuxPodSandboxConfig {
                cgroup_parent,
                security_context,
                sysctls,
                overhead,
                resources,
            } = linux.ok_or("no Linux settings")?;
            assert_eq!((cgroup_parent, sysctls), (String::new(), HashMap::new()));
            assert_eq!((overhead, resources), (None, None));
            assert_eq!(
                security_context,
                Some(proto::LinuxSandboxSecurityContext {
                    namespace_options: Some(namespaces_with(mode)),
                    ..expected_sandbox_context()
                })
            );

            // The caller sets these.
            assert_eq!((metadata, dns_config), (None, None));
            assert_eq!((log_directory, labels), (String::new(), HashMap::new()));
        }
        Ok(())
    }

    /// Each option changes its own fields and nothing else.
    #[test]
    fn each_container_option_changes_only_its_own_field() -> TestResult {
        let expected = expected_container_context;
        let base = container()?;

        let mut writable = base.clone();
        writable.root_filesystem = RootFilesystem::Writable;
        assert_eq!(
            container_context(&writable, NetworkMode::Pod, FULL)?,
            proto::LinuxContainerSecurityContext {
                readonly_rootfs: false,
                ..expected()
            }
        );

        let mut user = base.clone();
        user.user = Some(RunAsUser {
            uid: 1000,
            gid: i32::MAX as u32,
        });
        assert_eq!(
            container_context(&user, NetworkMode::Pod, FULL)?,
            proto::LinuxContainerSecurityContext {
                run_as_user: Some(proto::Int64Value { value: 1000 }),
                run_as_group: Some(proto::Int64Value {
                    value: 2_147_483_647
                }),
                ..expected()
            }
        );

        assert_eq!(
            container_context(&base, NetworkMode::Host, FULL)?,
            proto::LinuxContainerSecurityContext {
                namespace_options: Some(namespaces_with(NODE)),
                ..expected()
            }
        );

        // What the container runs has no influence on its protections.
        let mut other = largest_container()?;
        other.resources = ResourceLimits {
            cpu_millicores: Some(10),
            memory_bytes: None,
        };
        assert_eq!(
            container_context(&other, NetworkMode::Pod, FULL)?,
            expected()
        );
        Ok(())
    }

    #[test]
    fn only_net_bind_service_can_be_added() -> TestResult {
        let mut spec = container()?;
        // Fails to compile when the allow-list grows.
        let AddedCapability::NetBindService = AddedCapability::NetBindService;
        spec.added_capabilities
            .insert(AddedCapability::NetBindService);
        assert_eq!(
            container_context(&spec, NetworkMode::Pod, FULL)?,
            proto::LinuxContainerSecurityContext {
                capabilities: Some(proto::Capability {
                    add_capabilities: vec!["NET_BIND_SERVICE".to_owned()],
                    drop_capabilities: vec!["ALL".to_owned()],
                    add_ambient_capabilities: vec![],
                }),
                ..expected_container_context()
            }
        );
        Ok(())
    }

    #[test]
    fn apparmor_is_sent_only_when_enabled() -> TestResult {
        let support = SecuritySupport {
            apparmor: false,
            ..FULL
        };
        assert_eq!(
            container_context(&container()?, NetworkMode::Pod, support)?,
            proto::LinuxContainerSecurityContext {
                apparmor: None,
                ..expected_container_context()
            }
        );
        assert_eq!(
            sandbox_context(SandboxNetwork::HostNetwork, support)?,
            proto::LinuxSandboxSecurityContext {
                apparmor: None,
                namespace_options: Some(namespaces_with(NODE)),
                ..expected_sandbox_context()
            }
        );
        Ok(())
    }

    #[test]
    fn strict_groups_only_when_supported() -> TestResult {
        let support = SecuritySupport {
            strict_groups: false,
            ..FULL
        };
        assert_eq!(
            container_context(&container()?, NetworkMode::Pod, support)?,
            proto::LinuxContainerSecurityContext {
                supplemental_groups_policy: MERGE,
                ..expected_container_context()
            }
        );
        assert_eq!(
            sandbox_context(SandboxNetwork::HostNetwork, support)?,
            proto::LinuxSandboxSecurityContext {
                supplemental_groups_policy: MERGE,
                namespace_options: Some(namespaces_with(NODE)),
                ..expected_sandbox_context()
            }
        );
        Ok(())
    }

    #[test]
    fn protections_that_are_not_applied_are_logged() -> TestResult {
        let logs = LogCapture::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        for (apparmor, strict_groups, not_applied) in [
            (true, true, None),
            (false, true, Some("apparmor")),
            (true, false, Some("strict_supplemental_groups")),
            (false, false, Some("apparmor,strict_supplemental_groups")),
        ] {
            let support = SecuritySupport {
                apparmor,
                strict_groups,
            };
            let mut spec = container()?;
            spec.args = vec!["hunter2XYZ".to_owned()];
            let hardened = container_config_base(&spec, NetworkMode::Pod, support, None)?;
            assert_eq!(logs.take().len(), 0, "the builder itself is pure");
            let _config = hardened.into_config();
            let events = logs.take();
            let logged: Vec<_> = events
                .iter()
                .map(|event| {
                    assert_eq!(event.level, tracing::Level::WARN);
                    assert_eq!(event.field("container"), Some("web"));
                    event.field("not_applied")
                })
                .collect();
            assert_eq!(logged, Vec::from_iter(not_applied.map(Some)));
            assert!(!format!("{events:?}").contains("hunter2XYZ"));
        }
        Ok(())
    }

    #[test]
    fn invalid_specs_get_no_configuration() -> TestResult {
        let mut root = container()?;
        root.user = Some(RunAsUser { uid: 0, gid: 1 });
        let result = container_config_base(&root, NetworkMode::Pod, FULL, None);
        assert!(matches!(result, Err(RuntimeError::InvalidSpec { .. })));

        let mut other = sandbox(SandboxNetwork::HostNetwork);
        other.identity.uid = "../..".to_owned();
        let result = sandbox_config_base(&other, FULL);
        assert!(matches!(result, Err(RuntimeError::InvalidSpec { .. })));
        Ok(())
    }

    /// The bounds in `spec.rs` and the size test of the contract tests rely on this.
    #[test]
    fn security_settings_are_small() -> TestResult {
        let mut spec = largest_container()?;
        spec.added_capabilities
            .insert(AddedCapability::NetBindService);
        spec.user = Some(RunAsUser {
            uid: i32::MAX as u32,
            gid: i32::MAX as u32,
        });
        let container = container_config_base(&spec, NetworkMode::Host, FULL, None)?.into_config();
        let sandbox = sandbox_config_base(&largest_sandbox(), FULL)?;
        let size = container.encoded_len() + sandbox.encoded_len();
        assert!(size < 2048, "{size}");
        Ok(())
    }

    #[test]
    fn reported_network_mode_table() {
        let status = |network| proto::PodSandboxStatus {
            linux: Some(proto::LinuxPodSandboxStatus {
                namespaces: Some(proto::Namespace {
                    options: Some(proto::NamespaceOption {
                        network,
                        ..proto::NamespaceOption::default()
                    }),
                }),
            }),
            ..proto::PodSandboxStatus::default()
        };
        for (network, mode) in [
            (POD, Some(NetworkMode::Pod)),
            (NODE, Some(NetworkMode::Host)),
            (CONTAINER, None),
            (3, None),
            (99, None),
        ] {
            assert_eq!(NetworkMode::reported(&status(network)), mode, "{network}");
        }
        // The number of an absent field would mean "pod".
        assert_eq!(
            NetworkMode::reported(&proto::PodSandboxStatus::default()),
            None
        );
    }

    #[tokio::test]
    async fn apparmor_parameter_table() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("enabled");
        assert!(!AppArmor::from_parameter(&path).is_enabled().await);
        for (content, enabled) in [
            ("Y\n", true),
            ("Y", true),
            ("N\n", false),
            ("", false),
            ("y\n", false),
            ("1\n", false),
            ("YES\n", false),
            (" Y\n", false),
        ] {
            fs::write(&path, content)?;
            let apparmor = AppArmor::from_parameter(&path);
            assert_eq!(apparmor.is_enabled().await, enabled, "{content:?}");
        }
        assert_eq!(
            AppArmor::of_this_node().parameter,
            Path::new("/sys/module/apparmor/parameters/enabled")
        );
        Ok(())
    }

    #[tokio::test]
    async fn apparmor_is_read_once_and_errors_are_not_kept() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("enabled");
        fs::write(&path, "Y\n")?;
        let apparmor = AppArmor::from_parameter(&path);
        assert!(apparmor.is_enabled().await);
        fs::write(&path, "N\n")?;
        assert!(apparmor.is_enabled().await);

        // A directory cannot be read as a file.
        let logs = LogCapture::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        let unreadable = dir.path().join("unreadable");
        fs::create_dir(&unreadable)?;
        let apparmor = AppArmor::from_parameter(&unreadable);
        assert!(!apparmor.is_enabled().await);
        let warnings = logs.take();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        fs::remove_dir(&unreadable)?;
        fs::write(&unreadable, "Y\n")?;
        assert!(apparmor.is_enabled().await);
        Ok(())
    }

    /// Names that only this module may use. Whoever needs one elsewhere is about to build a
    /// security context in a second place.
    const RESERVED: [&str; 41] = [
        "LinuxContainerConfig",
        "LinuxPodSandboxConfig",
        "LinuxContainerSecurityContext",
        "LinuxSandboxSecurityContext",
        "WindowsContainerConfig",
        "WindowsPodSandboxConfig",
        "security_context",
        "linux",
        "windows",
        "NamespaceMode",
        "NamespaceOption",
        "UserNamespace",
        "namespace_options",
        "userns_options",
        "SecurityProfile",
        "SeLinuxOption",
        "selinux_options",
        "seccomp",
        "seccomp_profile_path",
        "apparmor",
        "apparmor_profile",
        "Capability",
        "add_capabilities",
        "drop_capabilities",
        "add_ambient_capabilities",
        "privileged",
        "no_new_privs",
        "readonly_rootfs",
        "masked_paths",
        "readonly_paths",
        "run_as_user",
        "run_as_group",
        "run_as_username",
        "Mount",
        "mounts",
        "Device",
        "devices",
        "sysctls",
        "cgroup_parent",
        "PortMapping",
        "port_mappings",
    ];
    /// These would start from settings that the runtime reads as "no protection".
    const EMPTY_CONFIGS: [&str; 4] = [
        "ContainerConfig {",
        "PodSandboxConfig {",
        "ContainerConfig::default",
        "PodSandboxConfig::default",
    ];

    fn violations(source: &str) -> Vec<&'static str> {
        let code: Vec<&str> = source
            .split("mod tests {")
            .next()
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect();
        let code = code.join("\n");
        let words: Vec<&str> = code
            .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
            .collect();
        RESERVED
            .into_iter()
            .filter(|name| words.contains(name))
            .chain(EMPTY_CONFIGS.into_iter().filter(|text| code.contains(text)))
            .collect()
    }

    #[test]
    fn no_other_module_builds_a_security_context() -> TestResult {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        // `redacted.rs` only prints the messages. The others are compiled only for tests.
        let exceptions = ["security.rs", "redacted.rs", "testing.rs", "contract_tests"]
            .map(|name| root.join("cri").join(name));
        let mut searched = 0;
        let mut pending = vec![root];
        while let Some(path) = pending.pop() {
            if exceptions.contains(&path) {
                continue;
            }
            if path.is_dir() {
                for entry in fs::read_dir(&path)? {
                    pending.push(entry?.path());
                }
                continue;
            }
            searched += 1;
            let found = violations(&fs::read_to_string(&path)?);
            assert_eq!(found, Vec::<&str>::new(), "{}", path.display());
        }
        assert!(searched >= 20, "only {searched} files were searched");

        // The search itself must work.
        let this = violations(include_str!("security.rs"));
        for name in ["privileged", "security_context", "mounts", "linux"] {
            assert!(this.contains(&name), "{name}");
        }
        assert_eq!(violations("config.linux = None;"), ["linux"]);
        assert_eq!(
            violations("let c = proto::ContainerConfig { image, ..x };"),
            ["ContainerConfig {"]
        );
        assert_eq!(
            violations("// privileged\nlet config = container_config_base(a, b, c, d)?;"),
            Vec::<&str>::new()
        );
        Ok(())
    }
}
