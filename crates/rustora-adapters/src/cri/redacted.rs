//! `Debug` for the generated messages that hold plain copies of secrets. `build.rs` turns the
//! generated `Debug` off for them. Every message that contains one of them uses these.

use std::fmt;

use super::proto::{AuthConfig, ContainerConfig, KeyValue};
use super::sanitize::sanitize_runtime_detail;

/// Shows only whether a secret is set.
fn secret(value: &str) -> &'static str {
    if value.is_empty() { "" } else { "<redacted>" }
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            username,
            password,
            auth,
            server_address,
            identity_token,
            registry_token,
        } = self;
        f.debug_struct("AuthConfig")
            .field("username", username)
            .field("password", &secret(password))
            .field("auth", &secret(auth))
            .field("server_address", &sanitize_runtime_detail(server_address))
            .field("identity_token", &secret(identity_token))
            .field("registry_token", &secret(registry_token))
            .finish()
    }
}

/// CRI uses this message only for environment variables.
impl fmt::Debug for KeyValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { key, value } = self;
        f.debug_struct("KeyValue")
            .field("key", key)
            .field("value", &secret(value))
            .finish()
    }
}

/// Command and arguments often contain secrets, so only their number is shown.
impl fmt::Debug for ContainerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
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
        } = self;
        f.debug_struct("ContainerConfig")
            .field("metadata", metadata)
            .field("image", image)
            .field("command_parts", &command.len())
            .field("args", &args.len())
            .field("working_dir", working_dir)
            .field("envs", envs)
            .field("mounts", mounts)
            .field("devices", devices)
            .field("labels", labels)
            .field("annotations", annotations)
            .field("log_path", log_path)
            .field("stdin", stdin)
            .field("stdin_once", stdin_once)
            .field("tty", tty)
            .field("linux", linux)
            .field("windows", windows)
            .field("cdi_devices", cdi_devices)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::super::proto::CreateContainerRequest;
    use super::*;

    #[test]
    fn create_request_debug_hides_command_and_environment_values() {
        let request = CreateContainerRequest {
            config: Some(ContainerConfig {
                command: vec!["--command=hunter2".to_owned()],
                args: vec!["--password=hunter2".to_owned()],
                envs: vec![KeyValue {
                    key: "DB_PASSWORD".to_owned(),
                    value: "hunter2".to_owned(),
                }],
                working_dir: "/app".to_owned(),
                ..ContainerConfig::default()
            }),
            ..CreateContainerRequest::default()
        };
        for text in [format!("{request:?}"), format!("{request:#?}")] {
            assert!(!text.contains("hunter2"), "{text}");
            assert!(text.contains("DB_PASSWORD"), "{text}");
            assert!(text.contains("/app"), "{text}");
        }
    }

    #[test]
    fn auth_debug_hides_credentials_in_the_address() {
        let auth = AuthConfig {
            server_address: "bob:hunter2@registry.example".to_owned(),
            ..AuthConfig::default()
        };
        assert_eq!(
            format!("{auth:?}"),
            "AuthConfig { username: \"\", password: \"\", auth: \"\", \
             server_address: \"<redacted>@registry.example\", identity_token: \"\", \
             registry_token: \"\" }"
        );
    }
}
