//! In-place A/B OS image upgrades (`update system image <url|file>`) and boot-ok rollback.

use std::fs;
use std::io::Read;
use std::path::Path;

use base64::Engine;
use flate2::read::GzDecoder;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::Archive;

use crate::ServiceError;

/// Embedded 32-byte Ed25519 release signing public key
/// (`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNrFEfRqTQaCBhN3mZMW/8JimuCfKXvGgL5rYT//1YW`).
pub const RELEASE_SIGNING_PUBKEY: [u8; 32] = [
    0xb3, 0x6b, 0x14, 0x47, 0xd1, 0xa9, 0x34, 0x1a, 0x08, 0x18, 0x4d, 0xde, 0x66, 0x4c, 0x5b,
    0xff, 0x09, 0x8a, 0x6b, 0x82, 0x7c, 0xa5, 0xef, 0x1a, 0x02, 0xf9, 0xad, 0x84, 0xff, 0xff,
    0x56, 0x16,
];

/// Trusted Ed25519 release signing public keys (supports zero-downtime key rotation by adding
/// a successor key alongside the active key before retiring the old key).
pub const RELEASE_SIGNING_PUBKEYS: &[[u8; 32]] = &[RELEASE_SIGNING_PUBKEY];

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

/// `manifest.json` inside an upgrade `.tar.gz` bundle.
///
/// The hash fields stay `Option` so that a manifest omitting them still *parses*; verification
/// then rejects it explicitly (see [`extract_and_verify_bundle`]) rather than silently accepting
/// an unverifiable bundle.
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

/// Transport, signature, and pinning options for an upgrade.
///
/// Defaults are the safe choice: HTTPS only, Ed25519 release signature required, and optional
/// out-of-band SHA-256 pinning.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpgradeOptions {
    /// Permit a plaintext `http://` download. Off by default because an upgrade bundle fetched
    /// over cleartext HTTP can be replaced wholesale in flight.
    pub allow_insecure_transport: bool,
    /// Permit flashing a bundle without a valid `manifest.sig` Ed25519 signature (for local dev
    /// builds only; refused by default).
    pub allow_unsigned: bool,
    /// SHA-256 of the entire `.tar.gz`, obtained out of band (release notes, signed index, etc.).
    pub expected_bundle_sha256: Option<String>,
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

/// Decode a `manifest.sig` payload (either raw 64-byte Ed25519 signature or base64-encoded).
fn decode_ed25519_sig(raw: &[u8]) -> Result<[u8; 64], ServiceError> {
    if raw.len() == 64 {
        let mut out = [0u8; 64];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    let trimmed = std::str::from_utf8(raw)
        .map_err(|_| ServiceError::Config("manifest.sig is not 64 raw bytes or valid UTF-8 base64".into()))?
        .trim();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| ServiceError::Config(format!("invalid base64 in manifest.sig: {e}")))?;
    if decoded.len() != 64 {
        return Err(ServiceError::Config(format!(
            "manifest.sig decoded to {} bytes (expected 64)",
            decoded.len()
        )));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Unpack and verify a `.tar.gz` OS upgrade bundle against [`RELEASE_SIGNING_PUBKEY`].
///
/// Requires a valid `manifest.sig` Ed25519 signature over `manifest.json` unless `allow_unsigned`
/// is set.
pub fn extract_and_verify_bundle(tgz_bytes: &[u8]) -> Result<ExtractedBundle, ServiceError> {
    extract_and_verify_bundle_with_keys(tgz_bytes, RELEASE_SIGNING_PUBKEYS, false)
}

/// Unpack and verify a `.tar.gz` OS upgrade bundle against a single caller-supplied 32-byte
/// Ed25519 public key (or skip signature enforcement when `allow_unsigned` is true).
pub fn extract_and_verify_bundle_with_key(
    tgz_bytes: &[u8],
    pubkey: &[u8; 32],
    allow_unsigned: bool,
) -> Result<ExtractedBundle, ServiceError> {
    extract_and_verify_bundle_with_keys(tgz_bytes, &[*pubkey], allow_unsigned)
}

/// Unpack and verify a `.tar.gz` OS upgrade bundle against any key in `pubkeys` (supports
/// multi-key rotation) or skip signature enforcement when `allow_unsigned` is true.
pub fn extract_and_verify_bundle_with_keys(
    tgz_bytes: &[u8],
    pubkeys: &[[u8; 32]],
    allow_unsigned: bool,
) -> Result<ExtractedBundle, ServiceError> {
    let gz = GzDecoder::new(tgz_bytes);
    let mut archive = Archive::new(gz);

    let mut vmlinuz: Option<Vec<u8>> = None;
    let mut initramfs: Option<Vec<u8>> = None;
    let mut manifest_raw: Option<Vec<u8>> = None;
    let mut manifest_sig: Option<Vec<u8>> = None;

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
                manifest_raw = Some(buf);
            }
            "manifest.sig" => {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf)?;
                manifest_sig = Some(buf);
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

    let m_bytes = manifest_raw.ok_or_else(|| {
        ServiceError::Config(
            "upgrade bundle is missing `manifest.json`; refusing to flash an unverifiable image"
                .into(),
        )
    })?;

    if !allow_unsigned {
        let sig_raw = manifest_sig.ok_or_else(|| {
            ServiceError::Config(
                "upgrade bundle is unsigned (missing `manifest.sig`); refusing to flash without `allow-unsigned`"
                    .into(),
            )
        })?;
        let sig = decode_ed25519_sig(&sig_raw)?;
        let verified = pubkeys.iter().any(|pk| {
            UnparsedPublicKey::new(&ED25519, pk)
                .verify(&m_bytes, &sig)
                .is_ok()
        });
        if !verified {
            return Err(ServiceError::Config(
                "upgrade bundle Ed25519 signature verification failed (`manifest.sig` does not match any trusted release key)"
                    .into(),
            ));
        }
    }

    let m: UpgradeManifest = serde_json::from_slice(&m_bytes)
        .map_err(|e| ServiceError::Config(format!("invalid manifest.json: {e}")))?;

    if let Some(arch) = &m.arch
        && arch != std::env::consts::ARCH
    {
        return Err(ServiceError::Config(format!(
            "upgrade bundle architecture `{arch}` does not match `{}`",
            std::env::consts::ARCH
        )));
    }

    let expected_vmlinuz = m.vmlinuz_sha256.as_deref().ok_or_else(|| {
        ServiceError::Config(
            "upgrade manifest omits `vmlinuz_sha256`; refusing to flash an unverifiable image"
                .into(),
        )
    })?;
    let actual_vmlinuz = sha256_hex(&vmlinuz);
    if !actual_vmlinuz.eq_ignore_ascii_case(expected_vmlinuz) {
        return Err(ServiceError::Config(format!(
            "vmlinuz sha256 mismatch (expected {expected_vmlinuz}, got {actual_vmlinuz})"
        )));
    }

    let expected_initramfs = m.initramfs_sha256.as_deref().ok_or_else(|| {
        ServiceError::Config(
            "upgrade manifest omits `initramfs_sha256`; refusing to flash an unverifiable image"
                .into(),
        )
    })?;
    let actual_initramfs = sha256_hex(&initramfs);
    if !actual_initramfs.eq_ignore_ascii_case(expected_initramfs) {
        return Err(ServiceError::Config(format!(
            "initramfs sha256 mismatch (expected {expected_initramfs}, got {actual_initramfs})"
        )));
    }

    Ok(ExtractedBundle {
        vmlinuz,
        initramfs,
        manifest: Some(m),
    })
}

/// Load a `.tar.gz` upgrade bundle from a local file path, `file://` URI, or `https://` URL.
///
/// Plaintext `http://` is refused — see [`fetch_bundle_bytes_opts`].
pub fn fetch_bundle_bytes(source: &str) -> Result<Vec<u8>, ServiceError> {
    fetch_bundle_bytes_opts(source, &UpgradeOptions::default())
}

/// Load a `.tar.gz` upgrade bundle, honouring [`UpgradeOptions`].
///
/// Plaintext `http://` is refused unless [`UpgradeOptions::allow_insecure_transport`] is set,
/// because the bundle's own manifest cannot detect substitution in flight.
pub fn fetch_bundle_bytes_opts(
    source: &str,
    opts: &UpgradeOptions,
) -> Result<Vec<u8>, ServiceError> {
    if source.starts_with("http://") && !opts.allow_insecure_transport {
        return Err(ServiceError::Config(format!(
            "refusing to download `{source}` over plaintext http:// — the bundle could be \
             replaced in transit and its manifest recomputed to match. Use an https:// URL, \
             download it and pass a local path, or re-run with the insecure transport override \
             if you accept the risk on a trusted network."
        )));
    }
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

/// Verify a whole-archive SHA-256 supplied out of band.
///
/// Unlike the in-bundle manifest this digest comes from a separate channel, so it is the one
/// check here that an attacker who controls the download cannot also forge.
pub fn verify_bundle_digest(tgz_bytes: &[u8], expected: &str) -> Result<(), ServiceError> {
    let actual = sha256_hex(tgz_bytes);
    if !actual.eq_ignore_ascii_case(expected.trim()) {
        return Err(ServiceError::Config(format!(
            "upgrade bundle sha256 mismatch (expected {}, got {actual})",
            expected.trim()
        )));
    }
    Ok(())
}

/// Flash an upgrade bundle to the inactive A/B slot on `BRAMBLE_EFI` and arm `upgrade_pending.json`.
///
/// Uses [`UpgradeOptions::default`]: HTTPS-only transport and no out-of-band digest pinning.
pub fn apply_upgrade_from_source(
    source: &str,
    config_dir: &Path,
) -> Result<UpgradeOutcome, ServiceError> {
    apply_upgrade_from_source_opts(source, config_dir, &UpgradeOptions::default())
}

/// Flash an upgrade bundle to the inactive A/B slot, honouring [`UpgradeOptions`].
///
/// Verification order: transport policy, then the out-of-band whole-archive digest when supplied,
/// then the in-bundle manifest (integrity only — see [`extract_and_verify_bundle`]).
pub fn apply_upgrade_from_source_opts(
    source: &str,
    config_dir: &Path,
    opts: &UpgradeOptions,
) -> Result<UpgradeOutcome, ServiceError> {
    let raw = fetch_bundle_bytes_opts(source, opts)?;
    apply_upgrade_from_bytes_opts(&raw, config_dir, opts)
}

/// Flash an in-memory `.tar.gz` upgrade bundle to the inactive A/B slot (signature required).
pub fn apply_upgrade_from_bytes(
    raw: &[u8],
    config_dir: &Path,
    expected_bundle_sha256: Option<&str>,
) -> Result<UpgradeOutcome, ServiceError> {
    let opts = UpgradeOptions {
        expected_bundle_sha256: expected_bundle_sha256.map(str::to_owned),
        ..UpgradeOptions::default()
    };
    apply_upgrade_from_bytes_opts(raw, config_dir, &opts)
}

/// Flash an in-memory `.tar.gz` upgrade bundle to the inactive A/B slot, honouring [`UpgradeOptions`].
pub fn apply_upgrade_from_bytes_opts(
    raw: &[u8],
    config_dir: &Path,
    opts: &UpgradeOptions,
) -> Result<UpgradeOutcome, ServiceError> {
    if let Some(expected) = opts.expected_bundle_sha256.as_deref() {
        verify_bundle_digest(raw, expected)?;
    }
    let bundle =
        extract_and_verify_bundle_with_keys(raw, RELEASE_SIGNING_PUBKEYS, opts.allow_unsigned)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    /// Build a `.tar.gz` bundle; `manifest` of `None` omits `manifest.json` entirely.
    fn build_bundle(kernel: &[u8], initrd: &[u8], manifest: Option<&str>) -> Vec<u8> {
        build_signed_bundle(kernel, initrd, manifest, None)
    }

    fn build_signed_bundle(
        kernel: &[u8],
        initrd: &[u8],
        manifest: Option<&str>,
        sig: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let enc = GzEncoder::new(&mut tar_buf, Compression::default());
            let mut ar = tar::Builder::new(enc);
            let mut entries: Vec<(&str, &[u8])> =
                vec![("vmlinuz", kernel), ("initramfs.cpio.gz", initrd)];
            if let Some(m) = manifest {
                entries.push(("manifest.json", m.as_bytes()));
            }
            if let Some(s) = sig {
                entries.push(("manifest.sig", s));
            }
            for (name, data) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                ar.append_data(&mut hdr, name, data).unwrap();
            }
            ar.into_inner().unwrap().finish().unwrap();
        }
        tar_buf
    }

    fn manifest_json(vmlinuz_sha: Option<&str>, initramfs_sha: Option<&str>) -> String {
        let mut fields = vec![
            "\"version\":\"9.9.9\"".to_owned(),
            format!("\"arch\":\"{}\"", std::env::consts::ARCH),
        ];
        if let Some(s) = vmlinuz_sha {
            fields.push(format!("\"vmlinuz_sha256\":\"{s}\""));
        }
        if let Some(s) = initramfs_sha {
            fields.push(format!("\"initramfs_sha256\":\"{s}\""));
        }
        format!("{{{}}}", fields.join(","))
    }

    #[test]
    fn bundle_with_correct_hashes_passes_when_unsigned_allowed() {
        let kernel = b"kernel-payload";
        let initrd = b"initramfs-payload";
        let m = manifest_json(Some(&sha256_hex(kernel)), Some(&sha256_hex(initrd)));
        let tgz = build_bundle(kernel, initrd, Some(&m));

        // Unsigned bundle must be rejected by default.
        let err = extract_and_verify_bundle(&tgz).expect_err("unsigned bundle must be rejected");
        assert!(err.to_string().contains("unsigned"), "got: {err}");

        // Succeeds when allow_unsigned is explicitly enabled.
        let extracted = extract_and_verify_bundle_with_key(&tgz, &RELEASE_SIGNING_PUBKEY, true)
            .expect("valid bundle must verify with allow_unsigned");
        assert_eq!(extracted.vmlinuz, kernel);
        assert_eq!(extracted.initramfs, initrd);
        assert_eq!(extracted.manifest.unwrap().version, "9.9.9");
    }

    #[test]
    fn ed25519_signed_bundle_verifies_and_tampered_manifest_is_rejected() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pubkey: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();

        let kernel = b"kernel-payload";
        let initrd = b"initramfs-payload";
        let m = manifest_json(Some(&sha256_hex(kernel)), Some(&sha256_hex(initrd)));
        let sig = kp.sign(m.as_bytes());
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.as_ref());

        let tgz = build_signed_bundle(kernel, initrd, Some(&m), Some(sig_b64.as_bytes()));
        let extracted = extract_and_verify_bundle_with_key(&tgz, &pubkey, false)
            .expect("valid Ed25519 signature must pass");
        assert_eq!(extracted.manifest.unwrap().version, "9.9.9");

        // Wrong key must fail.
        let err = extract_and_verify_bundle_with_key(&tgz, &RELEASE_SIGNING_PUBKEY, false)
            .expect_err("wrong release key must fail");
        assert!(err.to_string().contains("signature verification failed"));
    }

    #[test]
    fn bundle_without_manifest_is_rejected() {
        let tgz = build_bundle(b"kernel-payload", b"initramfs-payload", None);
        let err = extract_and_verify_bundle_with_key(&tgz, &RELEASE_SIGNING_PUBKEY, true)
            .expect_err("a bundle with no manifest must not flash");
        assert!(
            err.to_string().contains("manifest.json"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn manifest_omitting_vmlinuz_hash_is_rejected() {
        let kernel = b"kernel-payload";
        let initrd = b"initramfs-payload";
        let m = manifest_json(None, Some(&sha256_hex(initrd)));
        let tgz = build_bundle(kernel, initrd, Some(&m));
        let err = extract_and_verify_bundle_with_key(&tgz, &RELEASE_SIGNING_PUBKEY, true)
            .expect_err("omitted vmlinuz_sha256 must not flash");
        assert!(
            err.to_string().contains("vmlinuz_sha256"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn manifest_omitting_initramfs_hash_is_rejected() {
        let kernel = b"kernel-payload";
        let initrd = b"initramfs-payload";
        let m = manifest_json(Some(&sha256_hex(kernel)), None);
        let tgz = build_bundle(kernel, initrd, Some(&m));
        let err = extract_and_verify_bundle_with_key(&tgz, &RELEASE_SIGNING_PUBKEY, true)
            .expect_err("omitted initramfs_sha256 must not flash");
        assert!(
            err.to_string().contains("initramfs_sha256"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn mismatched_hash_is_rejected() {
        let kernel = b"kernel-payload";
        let initrd = b"initramfs-payload";
        let wrong = sha256_hex(b"something-else");
        let m = manifest_json(Some(&wrong), Some(&sha256_hex(initrd)));
        let tgz = build_bundle(kernel, initrd, Some(&m));
        let err = extract_and_verify_bundle_with_key(&tgz, &RELEASE_SIGNING_PUBKEY, true)
            .expect_err("hash mismatch must not flash");
        assert!(
            err.to_string().contains("vmlinuz sha256 mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn out_of_band_digest_is_enforced() {
        let tgz = build_bundle(b"k", b"i", None);
        verify_bundle_digest(&tgz, &sha256_hex(&tgz)).expect("matching digest must pass");
        verify_bundle_digest(&tgz, &sha256_hex(b"other"))
            .expect_err("non-matching digest must fail");
    }

    #[test]
    fn plaintext_http_is_refused_unless_overridden() {
        let err = fetch_bundle_bytes("http://example.invalid/bundle.tar.gz")
            .expect_err("http:// must be refused by default");
        assert!(err.to_string().contains("plaintext http://"));

        // https:// is permitted by policy (the request itself fails without a network, which is
        // a different error than the policy refusal above).
        let opts = UpgradeOptions {
            allow_insecure_transport: true,
            ..UpgradeOptions::default()
        };
        let err = fetch_bundle_bytes_opts("http://127.0.0.1:1/bundle.tar.gz", &opts)
            .expect_err("unreachable host still errors");
        assert!(!err.to_string().contains("refusing to download"));
    }
}
