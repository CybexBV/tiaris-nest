use std::{ffi::OsString, process::Command as StdCommand};

use tokio::process::Command as TokioCommand;

const REQUIRED_EXPERIMENTAL_FEATURES_CONFIG: &str =
    "extra-experimental-features = nix-command flakes";

fn config_with_required_features(existing: Option<OsString>) -> OsString {
    let mut config = existing.unwrap_or_default();
    if !config.is_empty() {
        config.push("\n");
    }
    config.push(REQUIRED_EXPERIMENTAL_FEATURES_CONFIG);
    config
}

fn inherited_config_with_required_features() -> OsString {
    config_with_required_features(std::env::var_os("NIX_CONFIG"))
}

/// Adjust the calling child's OOM killer score inside `pre_exec`.
///
/// `tiaris-nest.service` runs with `OOMScoreAdjust = -500` so the kernel keeps
/// the daemon alive under memory pressure; Linux inherits that adjustment
/// across `fork`, so heavy children (`nix`, `vulnix`) must raise their score
/// back up before `exec`. Raising `oom_score_adj` requires no capabilities.
#[cfg(target_os = "linux")]
pub(crate) fn set_child_oom_score_adj(value: &'static [u8]) {
    // SAFETY: async-signal-safe raw syscalls on static data only.
    unsafe {
        let fd = libc::open(
            c"/proc/self/oom_score_adj".as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC,
        );
        if fd >= 0 {
            let _ = libc::write(fd, value.as_ptr().cast::<libc::c_void>(), value.len());
            libc::close(fd);
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn set_child_oom_score_adj(_value: &'static [u8]) {}

pub(crate) fn tokio_command(program: &str) -> TokioCommand {
    let mut command = TokioCommand::new(program);
    command.env("NIX_CONFIG", inherited_config_with_required_features());
    #[cfg(target_os = "linux")]
    // SAFETY: `set_child_oom_score_adj` calls only async-signal-safe syscalls.
    unsafe {
        command.pre_exec(|| {
            set_child_oom_score_adj(b"0");
            Ok(())
        });
    }
    command
}

pub(crate) fn std_command(program: impl AsRef<std::ffi::OsStr>) -> StdCommand {
    let mut command = StdCommand::new(program);
    command.env("NIX_CONFIG", inherited_config_with_required_features());
    #[cfg(target_os = "linux")]
    // SAFETY: `set_child_oom_score_adj` calls only async-signal-safe syscalls.
    unsafe {
        use std::os::unix::process::CommandExt;
        command.pre_exec(|| {
            set_child_oom_score_adj(b"0");
            Ok(())
        });
    }
    command
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    #[test]
    fn required_features_preserve_existing_nix_settings() {
        assert_eq!(
            config_with_required_features(None),
            OsString::from(REQUIRED_EXPERIMENTAL_FEATURES_CONFIG)
        );
        assert_eq!(
            config_with_required_features(Some(OsString::from(
                "sandbox = true\nsubstituters = https://cache.nixos.org/",
            ))),
            OsString::from(format!(
                "sandbox = true\nsubstituters = https://cache.nixos.org/\n{REQUIRED_EXPERIMENTAL_FEATURES_CONFIG}"
            ))
        );
    }

    #[test]
    fn synchronous_nix_commands_receive_required_features() {
        let command = std_command("nix");
        let nix_config = command
            .get_envs()
            .find_map(|(key, value)| (key == OsStr::new("NIX_CONFIG")).then_some(value))
            .flatten()
            .expect("NIX_CONFIG override");
        assert!(
            nix_config
                .to_string_lossy()
                .contains(REQUIRED_EXPERIMENTAL_FEATURES_CONFIG)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn spawned_nix_children_do_not_inherit_negative_oom_protection() {
        let output = std_command("cat")
            .arg("/proc/self/oom_score_adj")
            .output()
            .expect("cat /proc/self/oom_score_adj");
        assert!(output.status.success());
        let score: i32 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .expect("integer oom_score_adj");
        assert!(
            score >= 0,
            "expected non-negative oom_score_adj, got {score}"
        );
    }
}
