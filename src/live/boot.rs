//! What a PC of a held sitting gets from `/boot/<mac>`: the Live image, or
//! back to Windows. Back to Windows is always the firmware's own next boot
//! entry (`tiaris-local-handoff`, see `autoexec.ipxe`), never `sanboot`: a
//! chained Windows boot would change what BitLocker measures.
use std::fmt::Write as _;

use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};

use super::{
    image::{AdmittedImage, EFI, SQUASHFS},
    wire::BootContext,
};

const CONTEXT_PATH: &str = "etc/tiaris-live/context.json";
const MAX_CONTEXT_BYTES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WindowsReason {
    /// The sitting is not prepared yet.
    NotYet,
    /// Released, cancelled or archived.
    Finished,
    /// The sitting runs but this Nest cannot start the image; staff see why.
    NotReady(String),
}

/// Back to Windows through the firmware's next boot entry.
pub(crate) fn windows_script(reason: WindowsReason) -> String {
    let mut script = String::from("#!ipxe\n");
    match reason {
        WindowsReason::NotYet | WindowsReason::Finished => {
            script.push_str("echo Tiaris Live: starting Windows\n");
        }
        WindowsReason::NotReady(why) => {
            let _ = writeln!(
                script,
                "echo Tiaris Live cannot start the exam here: {}",
                text(&why)
            );
            script.push_str("echo Ask the exam staff. Windows starts in 30 seconds.\n");
            script.push_str("prompt --timeout 30000 Press any key to start Windows now ||\n");
        }
    }
    script.push_str("set tiaris-local-handoff 1\nexit 1\n");
    script
}

/// Kernel, initrd and the seat's one-use context from this Nest.
pub(crate) fn live_script(base: &str, image: &AdmittedImage, session: &str, label: &str) -> String {
    let base = base.trim_end_matches('/');
    let files = format!("{base}/live/v1/image/{}", image.id);
    let live_url = format!(
        "{base}/live/v1/image/{}/{SQUASHFS}",
        image.squashfs_sha256()
    );
    let mut script = String::from("#!ipxe\n");
    let _ = writeln!(
        script,
        "echo Tiaris Live: starting the exam for {}",
        text(label)
    );
    let _ = writeln!(
        script,
        "kernel {files}/bzImage {} tiaris.live_url={live_url} || goto live_failed",
        image.kernel_params
    );
    let _ = writeln!(script, "initrd {files}/initrd || goto live_failed");
    let _ = writeln!(
        script,
        "initrd --name context.cpio {base}/live/v1/boot/{session}/context.cpio || goto live_failed"
    );
    script.push_str("boot || goto live_failed\n");
    script.push_str(FAILED);
    script
}

/// The signed EFI file: it carries kernel, command line and the Nest's
/// HTTPS origin, and asks for its context over TLS.
pub(crate) fn efi_script(base: &str, image: &AdmittedImage, label: &str) -> String {
    let base = base.trim_end_matches('/');
    let mut script = String::from("#!ipxe\n");
    let _ = writeln!(
        script,
        "echo Tiaris Live: starting the exam for {}",
        text(label)
    );
    let _ = writeln!(
        script,
        "chain --autofree {base}/live/v1/image/{}/{EFI} || goto live_failed",
        image.id
    );
    script.push_str(FAILED);
    script
}

/// A failed download is retried by `autoexec.ipxe` (no hand-off flag); a
/// second failure leaves the PC to the firmware.
const FAILED: &str =
    ":live_failed\necho Tiaris Live could not load the exam image\nsleep 10\nexit 1\n";

/// Only plain characters reach `echo`: no `${…}` expansion, no commands.
fn text(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || " .,:()-_/".contains(c) {
                c
            } else {
                ' '
            }
        })
        .take(160)
        .collect()
}

/// `context.cpio`: newc, `etc/tiaris-live/context.json` mode 0600, uid 0.
pub(crate) fn context_archive(context: &BootContext, now: DateTime<Utc>) -> Result<Vec<u8>> {
    let body = serde_json::to_vec(context)?;
    ensure!(
        body.len() <= MAX_CONTEXT_BYTES,
        "the boot context is too large"
    );
    let mtime = u32::try_from(now.timestamp().max(0)).unwrap_or(u32::MAX);
    let mut archive = Vec::with_capacity(body.len() + 1024);
    entry(&mut archive, 1, "etc", 0o040755, mtime, &[]);
    entry(&mut archive, 2, "etc/tiaris-live", 0o040700, mtime, &[]);
    entry(&mut archive, 3, CONTEXT_PATH, 0o100600, mtime, &body);
    entry(&mut archive, 0, "TRAILER!!!", 0, 0, &[]);
    while archive.len() % 512 != 0 {
        archive.push(0);
    }
    Ok(archive)
}

fn entry(archive: &mut Vec<u8>, ino: u32, name: &str, mode: u32, mtime: u32, body: &[u8]) {
    let nlink = if mode & 0o040000 != 0 { 2 } else { 1 };
    let _ = write!(
        WriteBytes(archive),
        "070701{ino:08x}{mode:08x}{:08x}{:08x}{nlink:08x}{mtime:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        0,
        0,
        body.len(),
        0,
        0,
        0,
        0,
        name.len() + 1,
        0,
    );
    archive.extend_from_slice(name.as_bytes());
    archive.push(0);
    pad4(archive);
    archive.extend_from_slice(body);
    pad4(archive);
}

fn pad4(archive: &mut Vec<u8>) {
    while archive.len() % 4 != 0 {
        archive.push(0);
    }
}

struct WriteBytes<'a>(&'a mut Vec<u8>);

impl std::fmt::Write for WriteBytes<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::image::tests::{owner, stage};

    fn admitted(efi: bool) -> (std::path::PathBuf, AdmittedImage) {
        let root = std::env::temp_dir().join(format!("live-boot-{}", uuid::Uuid::new_v4()));
        let staged = stage(&root, &["e".repeat(64)], efi);
        let image =
            crate::live::image::admit(&root, &staged.id, owner(), &[staged.public_key.clone()])
                .unwrap();
        (root, image)
    }

    #[test]
    fn seats_load_the_signed_image_and_their_own_context() {
        let (root, image) = admitted(false);
        let script = live_script("http://10.0.0.5/", &image, "sess", "A1 ${x}");
        let kernel = script
            .lines()
            .find(|line| line.starts_with("kernel "))
            .unwrap();
        let expected_url = format!(
            "tiaris.live_url=http://10.0.0.5/live/v1/image/{}/live.squashfs",
            image.squashfs_sha256()
        );
        assert!(kernel.starts_with(&format!(
            "kernel http://10.0.0.5/live/v1/image/{}/bzImage ",
            image.id
        )));
        assert!(kernel.contains(&format!("{} {expected_url} ||", image.kernel_params)));
        assert!(
            script.contains(
                "initrd --name context.cpio http://10.0.0.5/live/v1/boot/sess/context.cpio"
            )
        );
        assert!(!script.contains("${x}"), "labels never expand");
        assert!(
            !script.contains("tiaris-local-handoff"),
            "a failed load is retried, not Windows"
        );

        let (efi_root, efi_image) = admitted(true);
        let chained = efi_script("http://10.0.0.5", &efi_image, "A1");
        assert!(chained.contains(&format!(
            "chain --autofree http://10.0.0.5/live/v1/image/{}/live.efi",
            efi_image.id
        )));
        for dir in [root, efi_root] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn windows_comes_from_the_firmware_never_from_a_chained_disk() {
        for reason in [
            WindowsReason::NotYet,
            WindowsReason::Finished,
            WindowsReason::NotReady("no image; ${evil}".into()),
        ] {
            let script = windows_script(reason);
            assert!(script.ends_with("set tiaris-local-handoff 1\nexit 1\n"));
            assert!(!script.contains("sanboot") && !script.contains("${evil}"));
        }
    }

    #[test]
    fn the_context_archive_is_newc_with_one_private_file() {
        let context = BootContext {
            url: "https://10.0.0.5:8443".into(),
            token: "t".repeat(43),
            mac: "02:00:00:00:00:01".into(),
            ca_pem: "-----BEGIN CERTIFICATE-----\n".into(),
        };
        let archive = context_archive(&context, Utc::now()).unwrap();
        assert_eq!(archive.len() % 512, 0);
        let mut offset = 0;
        let mut seen = Vec::new();
        loop {
            let header = std::str::from_utf8(&archive[offset..offset + 110]).unwrap();
            assert_eq!(&header[..6], "070701");
            let field = |i: usize| {
                u32::from_str_radix(&header[6 + i * 8..14 + i * 8], 16).unwrap() as usize
            };
            let (mode, uid, size, name_len) = (field(1), field(2), field(6), field(11));
            let name_start = offset + 110;
            let name = std::str::from_utf8(&archive[name_start..name_start + name_len - 1])
                .unwrap()
                .to_string();
            let body_start = (name_start + name_len).div_ceil(4) * 4;
            let body = &archive[body_start..body_start + size];
            if name == "TRAILER!!!" {
                break;
            }
            if name == CONTEXT_PATH {
                assert_eq!((mode, uid), (0o100600, 0));
                let parsed: serde_json::Value = serde_json::from_slice(body).unwrap();
                assert_eq!(parsed["mac"], "02:00:00:00:00:01");
            }
            seen.push(name);
            offset = (body_start + size).div_ceil(4) * 4;
        }
        assert_eq!(seen, ["etc", "etc/tiaris-live", CONTEXT_PATH]);
    }
}
