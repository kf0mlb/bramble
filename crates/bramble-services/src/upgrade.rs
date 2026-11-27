//! In-place A/B OS image upgrades (`update system image <url|file>`) and boot-ok rollback.

use std::fs;
use std::io::Read;
use std::path::Path;

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::Archive;

use crate::ServiceError;

/// Active or target A/B boot slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    pub fn dir_name(self) -> &'static str {
        match self {
            Self::A => "slot_a",
            Self::B => "slot_b",
        }
    }

    pub fn cmdline_value(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::A => "Slot A",
            Self::B => "Slot B",
        }
    }

    pub fn grub_index(self) -> u8 {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }
}

/// Optional `manifest.json` inside an upgrade `.tar.gz` bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeManifest {
    pub version: String,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub vmlinuz_sha256: Option<String>,
    #[serde(default)]
    pub initramfs_sha256: Option<String>,
}

/// Extracted and verified kernel + initramfs payloads from an upgrade bundle.
#[derive(Debug, Clone)]
pub struct ExtractedBundle {
    pub vmlinuz: Vec<u8>,
    pub initramfs: Vec<u8>,
    pub manifest: Option<UpgradeManifest>,
}

/// Persisted state on `BRAMBLE_CFG` (`/config/upgrade_pending.json`) while awaiting `boot-ok`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUpgrade {
    pub target_slot: Slot,
    pub previous_slot: Slot,
    #[serde(default)]
    pub version: Option<String>,
}

/// Summary returned after flashing the inactive slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeOutcome {
    pub active_slot: Slot,
    pub target_slot: Slot,
    pub version: Option<String>,
    pub vmlinuz_bytes: usize,
    pub initramfs_bytes: usize,
}

/// Determine the currently booted slot from `/proc/cmdline` (`bramble_slot=a|b`), defaulting to `Slot::A`.
pub fn current_slot() -> Slot {
    let Ok(cmdline) = fs::read_to_string("/proc/cmdline") else {
        return Slot::A;
    };
    parse_slot_from_cmdline(&cmdline).unwrap_or(Slot::A)
}

pub fn parse_slot_from_cmdline(cmdline: &str) -> Option<Slot> {
    for tok in cmdline.split_whitespace() {
        if let Some(val) = tok.strip_prefix("bramble_slot=") {
            return match val {
                "a" | "A" => Some(Slot::A),
                "b" | "B" => Some(Slot::B),
                _ => None,
            };
        }
    }
    None
}

/// Render `/EFI/BOOT/grub.cfg` with `default` pointing to `active` and `fallback` to `active.other()`.
pub fn render_grub_cfg(active: Slot) -> String {
    let fallback = active.other();
    format!(
        "set timeout=2\n\
         set default={}\n\
         set fallback={}\n\n\
         menuentry \"Bramble OS (Slot A)\" {{\n    \
             search --no-floppy --set=root --label BRAMBLE_EFI\n    \
             linux /boot/slot_a/vmlinuz console=ttyS0,115200 console=tty0 bramble_slot=a panic=10\n    \
             initrd /boot/slot_a/initramfs.cpio.gz\n\
         }}\n\n\
         menuentry \"Bramble OS (Slot B)\" {{\n    \
             search --no-floppy --set=root --label BRAMBLE_EFI\n    \
             linux /boot/slot_b/vmlinuz console=ttyS0,115200 console=tty0 bramble_slot=b panic=10\n    \
             initrd /boot/slot_b/initramfs.cpio.gz\n\
         }}\n",
        active.grub_index(),
        fallback.grub_index()
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Unpack and verify a `.tar.gz` OS upgrade bundle containing `vmlinuz` and `initramfs.cpio.gz`.
pub fn extract_and_verify_bundle(tgz_bytes: &[u8]) -> Result<ExtractedBundle, ServiceError> {
    let gz = GzDecoder::new(tgz_bytes);
    let mut archive = Archive::new(gz);

    let mut vmlinuz: Option<Vec<u8>> = None;
    let mut initramfs: Option<Vec<u8>> = None;
    let mut manifest: Option<UpgradeManifest> = None;

    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?;
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned();
        match name.as_str() {
            "vmlinuz" => {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf)?;
                vmlinuz = Some(buf);
            }
            "initramfs.cpio.gz" => {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf)?;
                initramfs = Some(buf);
            }
            "manifest.json" => {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf)?;
                let parsed: UpgradeManifest = serde_json::from_slice(&buf)
                    .map_err(|e| ServiceError::Config(format!("invalid manifest.json: {e}")))?;
                manifest = Some(parsed);
            }
            _ => {}
        }
    }

    let vmlinuz = vmlinuz.ok_or_else(|| {
        ServiceError::Config("upgrade bundle is missing `vmlinuz`".into())
    })?;
    let initramfs = initramfs.ok_or_else(|| {
        ServiceError::Config("upgrade bundle is missing `initramfs.cpio.gz`".into())
    })?;

    if let Some(m) = &manifest {
        if let Some(arch) = &m.arch
            && arch != std::env::consts::ARCH
        {
            return Err(ServiceError::Config(format!(
                "upgrade bundle architecture `{arch}` does not match `{}`",
                std::env::consts::ARCH
            )));
        }
        if let Some(expected) = &m.vmlinuz_sha256 {
            let actual = sha256_hex(&vmlinuz);
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(ServiceError::Config(format!(
                    "vmlinuz sha256 mismatch (expected {expected}, got {actual})"
                )));
            }
        }
        if let Some(expected) = &m.initramfs_sha256 {
            let actual = sha256_hex(&initramfs);
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(ServiceError::Config(format!(
                    "initramfs sha256 mismatch (expected {expected}, got {actual})"
                )));
            }
        }
    }

    Ok(ExtractedBundle {
        vmlinuz,
        initramfs,
        manifest,
    })
}

/// Load a `.tar.gz` upgrade bundle from a local file path, `file://` URI, or `http(s)://` URL.
pub fn fetch_bundle_bytes(source: &str) -> Result<Vec<u8>, ServiceError> {
    if source.starts_with("http://") || source.starts_with("https://") {
        let resp = ureq::get(source)
            .call()
            .map_err(|e| ServiceError::Config(format!("failed to download `{source}`: {e}")))?;
        let mut bytes = Vec::new();
        resp.into_reader()
            .take(256 * 1024 * 1024)
            .read_to_end(&mut bytes)?;
        return Ok(bytes);
    }
    let path = source.strip_prefix("file://").unwrap_or(source);
    Ok(fs::read(path)?)
}

/// Flash an upgrade bundle to the inactive A/B slot on `BRAMBLE_EFI` and arm `upgrade_pending.json`.
pub fn apply_upgrade_from_source(
    source: &str,
    config_dir: &Path,
) -> Result<UpgradeOutcome, ServiceError> {
    let raw = fetch_bundle_bytes(source)?;
    let bundle = extract_and_verify_bundle(&raw)?;
    let active = current_slot();
    let target = active.other();
    let version = bundle.manifest.as_ref().map(|m| m.version.clone());

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config_dir, target, version, &bundle);
        return Err(ServiceError::Config(
            "A/B disk flashing is only supported on Linux hardware".into(),
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let efi_mount = Path::new("/boot/efi");
        let mounted_here = ensure_efi_mounted(efi_mount)?;
        let res = write_slot_and_grub(efi_mount, target, &bundle);
        if mounted_here {
            let _ = std::process::Command::new("umount").arg(efi_mount).status();
        }
        res?;

        let pending = PendingUpgrade {
            target_slot: target,
            previous_slot: active,
            version: version.clone(),
        };
        let pending_path = config_dir.join("upgrade_pending.json");
        let _ = fs::remove_file(config_dir.join(".upgrade_boot_tried"));
        fs::write(&pending_path, serde_json::to_vec_pretty(&pending).unwrap_or_default())?;
        unsafe {
            libc::sync();
        }

        Ok(UpgradeOutcome {
            active_slot: active,
            target_slot: target,
            version,
            vmlinuz_bytes: bundle.vmlinuz.len(),
            initramfs_bytes: bundle.initramfs.len(),
        })
    }
}

#[cfg(target_os = "linux")]
fn ensure_efi_mounted(mount_point: &Path) -> Result<bool, ServiceError> {
    if mount_point.join("EFI/BOOT/grub.cfg").exists() {
        return Ok(false);
    }
    fs::create_dir_all(mount_point)?;
    let blkid = std::process::Command::new("blkid")
        .args(["-L", "BRAMBLE_EFI"])
        .output()?;
    if !blkid.status.success() {
        return Err(ServiceError::Config(
            "BRAMBLE_EFI partition not found".into(),
        ));
    }
    let dev = String::from_utf8_lossy(&blkid.stdout).trim().to_owned();
    if dev.is_empty() {
        return Err(ServiceError::Config(
            "BRAMBLE_EFI partition device path is empty".into(),
        ));
    }
    let st = std::process::Command::new("mount")
        .args(["-t", "vfat", &dev])
        .arg(mount_point)
        .status()?;
    if !st.success() {
        return Err(ServiceError::Config(format!(
            "failed to mount `{dev}` on `{}`",
            mount_point.display()
        )));
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
fn write_slot_and_grub(
    efi_mount: &Path,
    target: Slot,
    bundle: &ExtractedBundle,
) -> Result<(), ServiceError> {
    let slot_dir = efi_mount.join("boot").join(target.dir_name());
    fs::create_dir_all(&slot_dir)?;
    fs::write(slot_dir.join("vmlinuz"), &bundle.vmlinuz)?;
    fs::write(slot_dir.join("initramfs.cpio.gz"), &bundle.initramfs)?;

    let grub_path = efi_mount.join("EFI/BOOT/grub.cfg");
    fs::write(grub_path, render_grub_cfg(target))?;
    Ok(())
}

/// Read pending upgrade metadata (if any) from `config_dir`.
pub fn read_pending_upgrade(config_dir: &Path) -> Option<PendingUpgrade> {
    let bytes = fs::read(config_dir.join("upgrade_pending.json")).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Confirm a pending A/B upgrade after `brambled` starts cleanly (`boot-ok`),
/// or clean up if GRUB fell back to the previous slot.
pub fn confirm_boot_ok(config_dir: &Path) -> Option<String> {
    let pending_path = config_dir.join("upgrade_pending.json");
    let tried_path = config_dir.join(".upgrade_boot_tried");
    let pending = read_pending_upgrade(config_dir)?;
    let cur = current_slot();

    let _ = fs::remove_file(&tried_path);
    let _ = fs::remove_file(&pending_path);

    if cur == pending.target_slot {
        Some(format!(
            "A/B upgrade confirmed (boot-ok) on {} (version {})",
            cur.label(),
            pending.version.as_deref().unwrap_or("unknown")
        ))
    } else {
        #[cfg(target_os = "linux")]
        if let Ok(mounted) = ensure_efi_mounted(Path::new("/boot/efi")) {
            let _ = fs::write("/boot/efi/EFI/BOOT/grub.cfg", render_grub_cfg(cur));
            if mounted {
                let _ = std::process::Command::new("umount")
                    .arg("/boot/efi")
                    .status();
            }
        }
        Some(format!(
            "A/B boot fell back to {}; restored boot slot to {}",
            cur.label(),
            cur.label()
        ))
    }
}
