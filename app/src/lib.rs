// SPDX-License-Identifier: GPL-3.0-or-later

pub mod osrelease;

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde::Deserialize;

/// Parsed extension-release manifest from a candidate image.
#[derive(Debug)]
pub struct Manifest {
    pub name: String,
    pub id: Option<String>,
    pub version_id: Option<String>,
    pub sysext_level: Option<String>,
    pub architecture: Option<String>,
}

/// Absolute search dirs, in systemd's priority order.
const PROD_SEARCH_DIRS: &[&str] = &[
    "/etc/extensions",
    "/run/extensions",
    "/var/lib/extensions",
    "/usr/lib/extensions",
];

/// Production key/cert/trust locations.
const PROD_KEY_DIR: &str = "/etc/extctl";
const PROD_TRUST_DIR: &str = "/etc/verity.d";

/// Verify trust-store dirs, in systemd's search order.
const PROD_TRUST_DIRS: &[&str] = &[
    "/etc/verity.d",
    "/run/verity.d",
    "/usr/local/lib/verity.d",
    "/usr/lib/verity.d",
];

/// Prefix for all absolute paths. Empty in production; tests set
/// `EXTCTL_SYSROOT` to a fixture root so no test touches real
/// `/etc` or `/var/lib/extensions`.
fn sysroot() -> PathBuf {
    match std::env::var_os("EXTCTL_SYSROOT") {
        Some(root) if !root.is_empty() => PathBuf::from(root),
        _ => PathBuf::from("/"),
    }
}

fn prefixed(abs: &str) -> PathBuf {
    sysroot().join(abs.trim_start_matches('/'))
}

fn search_dirs() -> Vec<PathBuf> {
    PROD_SEARCH_DIRS.iter().map(|d| prefixed(d)).collect()
}

fn trust_dirs() -> Vec<PathBuf> {
    PROD_TRUST_DIRS.iter().map(|d| prefixed(d)).collect()
}

fn key_dir() -> PathBuf {
    prefixed(PROD_KEY_DIR)
}
fn key_path() -> PathBuf {
    key_dir().join("sysext.key")
}
fn cert_path() -> PathBuf {
    key_dir().join("sysext.crt")
}
fn trust_cert() -> PathBuf {
    prefixed(PROD_TRUST_DIR).join("sysext.crt")
}
fn install_dir(boot: bool) -> PathBuf {
    prefixed(if boot {
        "/run/extensions"
    } else {
        "/var/lib/extensions"
    })
}

pub fn init(name: &str) -> Result<(), String> {
    if !valid_name(name) {
        return Err(format!(
            "invalid extension name '{name}': must be [A-Za-z0-9._-]+"
        ));
    }
    let root = Path::new(name);
    if root.exists() {
        return Err(format!("directory '{name}' already exists"));
    }

    let release = osrelease::OsRelease::read_host()?;
    let manifest_dir = root.join("usr").join("lib").join("extension-release.d");
    fs::create_dir_all(root.join("usr").join("bin"))
        .map_err(|e| format!("creating {}/usr/bin: {e}", root.display()))?;
    fs::create_dir_all(&manifest_dir)
        .map_err(|e| format!("creating {}: {e}", manifest_dir.display()))?;

    let mut manifest = String::new();
    manifest.push_str(&format!("EXTENSION={name}\n"));
    if let Some(id) = &release.id {
        manifest.push_str(&format!("ID={id}\n"));
    }
    if let Some(v) = &release.version_id {
        manifest.push_str(&format!("VERSION_ID={v}\n"));
    }
    if let Some(s) = &release.sysext_level {
        manifest.push_str(&format!("SYSEXT_LEVEL={s}\n"));
    }
    let manifest_path = manifest_dir.join(format!("extension-release.{name}"));
    fs::write(&manifest_path, manifest)
        .map_err(|e| format!("writing {}: {e}", manifest_path.display()))?;

    println!("Created {name}/");
    println!("  usr/bin/                         <- drop your tool here");
    println!("  usr/lib/extension-release.d/extension-release.{name}");
    println!("Manifest populated from host os-release. Package it with:");
    println!("  extctl build {name}");
    Ok(())
}

pub fn build(name: &str) -> Result<(), String> {
    if !valid_name(name) {
        return Err(format!(
            "invalid extension name '{name}': must be [A-Za-z0-9._-]+"
        ));
    }
    let root = Path::new(name);
    if !root.is_dir() {
        return Err(format!(
            "no extension tree '{name}' found; run 'extctl init {name}' first"
        ));
    }
    let manifest_dir = root.join("usr").join("lib").join("extension-release.d");
    let manifest = manifest_dir.join(format!("extension-release.{name}"));
    if !manifest.exists() {
        return Err(format!(
            "{} missing; run 'extctl init {name}' to scaffold it",
            manifest.display()
        ));
    }

    let raw = format!("{name}.raw");
    if Path::new(&raw).exists() {
        return Err(format!("{raw} already exists; remove it first"));
    }

    run("mkfs.erofs", &["-L", name, &raw, name], None)?;
    println!("Built {raw}");
    println!("Sign it with:");
    println!("  extctl sign {raw}");
    Ok(())
}

pub fn keygen() -> Result<(), String> {
    keygen_impl(libc_geteuid())
}

fn keygen_impl(euid: u32) -> Result<(), String> {
    let key_path = key_path();
    let cert_path = cert_path();
    let trust_cert = trust_cert();
    if euid != 0 {
        return Err("must be run as root (writes /etc/extctl and /etc/verity.d)".into());
    }
    if key_path.exists() || cert_path.exists() {
        return Err(format!(
            "{} already exists; remove it to regenerate (your existing extensions will break)",
            key_dir().display()
        ));
    }
    let kd = key_dir();
    fs::create_dir_all(&kd).map_err(|e| format!("creating {}: {e}", kd.display()))?;

    run(
        "openssl",
        &[
            "req",
            "-new",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key_path.to_str().unwrap(),
            "-out",
            cert_path.to_str().unwrap(),
            "-nodes",
            "-days",
            "3650",
            "-subj",
            "/CN=extctl sysext signing key",
        ],
        None,
    )?;
    // Keep the private key root-only.
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 600 {}: {e}", key_path.display()))?;

    // Trust the cert: drop it into the verity.d store so verify/install
    // accept extensions signed with this key out of the box.
    let td = prefixed(PROD_TRUST_DIR);
    fs::create_dir_all(&td).map_err(|e| format!("creating {}: {e}", td.display()))?;
    fs::copy(&cert_path, &trust_cert)
        .map_err(|e| format!("installing {}: {e}", trust_cert.display()))?;

    println!("Generated signing key:");
    println!("  {}", key_path.display());
    println!("  {}", cert_path.display());
    println!("Trusted for verification:");
    println!("  {}", trust_cert.display());
    println!("Now sign extensions without flags: 'extctl sign <name>.raw'");
    Ok(())
}

pub fn sign(image: &Path, cert: Option<&Path>, key: Option<&Path>) -> Result<(), String> {
    let name = image_name(image)?;
    let verity = sidecar(image, "verity");
    let roothash = sidecar(image, "roothash");
    let sig = sidecar(image, "roothash.p7s");

    match sign_impl(image, cert, key, &verity, &roothash, &sig) {
        Ok(()) => {
            println!("Signed {name}:");
            println!(
                "  {} ({})",
                verity.display(),
                fs::metadata(&verity).map(|m| m.len()).unwrap_or(0)
            );
            println!("  {} (64 bytes)", roothash.display());
            println!("  {}", sig.display());
            println!("Install with: extctl install {}", image.display());
            Ok(())
        }
        Err(e) => {
            // Don't leave truncated/partial sidecars behind: a 0-byte
            // .roothash.p7s would make later verify/install fail confusingly.
            for p in [&verity, &roothash, &sig] {
                let _ = fs::remove_file(p);
            }
            Err(e)
        }
    }
}

fn sign_impl(
    image: &Path,
    cert: Option<&Path>,
    key: Option<&Path>,
    verity: &Path,
    roothash: &Path,
    sig: &Path,
) -> Result<(), String> {
    let cert = match cert {
        Some(c) => c.to_path_buf(),
        None => default_cert()?,
    };
    let key = match key {
        Some(k) => k.to_path_buf(),
        None => default_key()?,
    };

    // 1. Compute verity.
    let out = run_capture(
        "veritysetup",
        &["format", image.to_str().unwrap(), verity.to_str().unwrap()],
        None,
    )?;
    if !out.status.success() {
        return Err(format!(
            "veritysetup format {} {} failed: {}",
            image.display(),
            verity.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let root_hash = stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("Root hash:"))
        .map(|h| h.trim().to_string())
        .ok_or_else(|| "could not parse Root hash from veritysetup output".to_string())?;
    if root_hash.len() != 64 || !root_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "unexpected root hash '{root_hash}' (want 64 hex chars)"
        ));
    }

    // 2. Write the hex with NO trailing newline, byte-exact.
    let mut f =
        fs::File::create(roothash).map_err(|e| format!("creating {}: {e}", roothash.display()))?;
    f.write_all(root_hash.as_bytes())
        .map_err(|e| format!("writing {}: {e}", roothash.display()))?;
    f.sync_all()
        .map_err(|e| format!("syncing {}: {e}", roothash.display()))?;
    drop(f);
    let size = fs::metadata(roothash).map_err(|e| e.to_string())?.len();
    if size != 64 {
        return Err(format!(
            "roothash file is {size} bytes, want 64 (trailing newline?); aborting"
        ));
    }

    // 3. Detached DER PKCS#7 signature over the exact hex bytes.
    run(
        "openssl",
        &[
            "smime",
            "-sign",
            "-binary",
            "-in",
            roothash.to_str().unwrap(),
            "-signer",
            cert.to_str().unwrap(),
            "-inkey",
            key.to_str().unwrap(),
            "-outform",
            "DER",
            "-noattr",
            "-out",
            sig.to_str().unwrap(),
        ],
        None,
    )?;
    Ok(())
}

pub fn verify(image: &Path) -> Result<(), String> {
    let manifest = read_manifest(image)?;
    let host = osrelease::OsRelease::read_host()?;
    check_metadata(&manifest, &host)?;
    check_signature(image)?;
    println!("OK: {} is a valid extension for this host", manifest.name);
    Ok(())
}

pub fn install(image: &Path, boot: bool, dry_run: bool) -> Result<(), String> {
    install_impl(image, boot, dry_run, libc_geteuid())
}

fn install_impl(image: &Path, boot: bool, dry_run: bool, euid: u32) -> Result<(), String> {
    let manifest = read_manifest(image)?;
    let host = osrelease::OsRelease::read_host()?;
    check_metadata(&manifest, &host)?;
    check_signature(image)?;

    let target_dir = install_dir(boot);
    let dest = target_dir.join(format!("{}.raw", manifest.name));

    if dry_run {
        if dest.exists() {
            return Err(format!(
                "{} already installed; remove it first (extctl remove {})",
                dest.display(),
                manifest.name
            ));
        }
        println!("Would install {}", manifest.name);
        println!("  {} -> {}", image.display(), dest.display());
        for ext in ["verity", "roothash", "roothash.p7s"] {
            if sidecar(image, ext).exists() {
                println!(
                    "  {} -> {}",
                    sidecar(image, ext).display(),
                    target_dir
                        .join(format!("{}.{}", manifest.name, ext))
                        .display()
                );
            }
        }
        println!("  then refresh and confirm merge");
        return Ok(());
    }

    if euid != 0 {
        return Err("must be run as root to install extensions".into());
    }

    fs::create_dir_all(&target_dir)
        .map_err(|e| format!("creating {}: {e}", target_dir.display()))?;
    if dest.exists() {
        return Err(format!(
            "{} already installed; remove it first (extctl remove {})",
            dest.display(),
            manifest.name
        ));
    }

    // Atomic copy: write to temp, rename into place.
    let tmp = target_dir.join(format!(".{}.raw.tmp", manifest.name));
    fs::copy(image, &tmp).map_err(|e| format!("copying to {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &dest).map_err(|e| format!("renaming to {}: {e}", dest.display()))?;

    // Also copy sidecars if present next to the source.
    for ext in ["verity", "roothash", "roothash.p7s"] {
        let src = sidecar(image, ext);
        if src.exists() {
            let dst = target_dir.join(format!("{}.{}", manifest.name, ext));
            fs::copy(&src, &dst).map_err(|e| format!("copying {}: {e}", src.display()))?;
        }
    }

    match refresh() {
        Ok(()) => {}
        Err(e) => {
            // Roll back: remove the image and every sidecar we copied.
            remove_installed(&target_dir, &manifest.name);
            // A single un-installable sibling image makes systemd-sysext
            // refresh fail for *everyone*, so point at the culprits instead
            // of leaving the user staring at a one-line refresh error.
            let blockers = blocking_candidates();
            if blockers.is_empty() {
                return Err(format!("refresh failed; rolled back install: {e}"));
            }
            let mut msg = format!("refresh failed; rolled back install: {e}");
            msg.push_str("\nblocked by other candidate image(s):");
            for (file, reason) in blockers {
                msg.push_str(&format!("\n  - {file}: {reason}"));
            }
            return Err(msg);
        }
    }

    if merged(&manifest.name)? {
        println!("Installed and merged: {}", manifest.name);
        Ok(())
    } else {
        // Not merged; roll back.
        remove_installed(&target_dir, &manifest.name);
        Err(format!(
            "{} installed but did not merge; rolled back. Run 'extctl status' for why.",
            manifest.name
        ))
    }
}

/// Delete an installed extension image and all of its sidecars, ignoring
/// errors (used for rollback).
fn remove_installed(target_dir: &Path, name: &str) {
    let _ = fs::remove_file(target_dir.join(format!("{name}.raw")));
    for ext in ["verity", "roothash", "roothash.p7s"] {
        let _ = fs::remove_file(target_dir.join(format!("{name}.{ext}")));
    }
}

pub fn status() -> Result<(), String> {
    let merged = merged_names()?;
    let cands = candidates();
    for c in &cands {
        let mut reasons = Vec::new();
        if let Some(r) = candidate_reason(c) {
            reasons.push(r);
        }
        if !merged.contains(&c.stem) && reasons.is_empty() {
            reasons.push("not merged (see systemd-sysext status)".to_string());
        }

        if reasons.is_empty() {
            println!("{}  merged", c.file);
        } else {
            println!("{}  NOT merged:", c.file);
            for r in reasons {
                println!("    - {r}");
            }
        }
    }
    if cands.is_empty() {
        println!("(no extensions installed)");
    }
    Ok(())
}

/// One installed extension: its directory, filename, and stem name.
struct Candidate {
    dir: PathBuf,
    file: String,
    stem: String,
}

/// Why a candidate cannot be merged, if we can tell: a metadata mismatch or
/// an unreadable release. Returns None if nothing is obviously wrong.
fn candidate_reason(c: &Candidate) -> Option<String> {
    let path = c.dir.join(&c.file);
    match read_manifest(&path) {
        Ok(manifest) => {
            let host = osrelease::OsRelease::read_host().unwrap_or_default();
            metadata_problem(&manifest, &host)
        }
        Err(_) => Some("could not read extension-release".to_string()),
    }
}

/// Candidates that would make `systemd-sysext refresh` fail for everyone:
/// images systemd cannot even read metadata from, or whose release does not
/// match the host. Used to explain a refresh failure.
fn blocking_candidates() -> Vec<(String, String)> {
    candidates()
        .iter()
        .filter_map(|c| candidate_reason(c).map(|r| (c.file.clone(), r)))
        .collect()
}

fn candidates() -> Vec<Candidate> {
    let mut out = Vec::new();
    for dir in search_dirs() {
        if !dir.is_dir() {
            continue;
        }
        let mut names: Vec<String> = fs::read_dir(&dir)
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.path().extension().map(|x| x == "raw").unwrap_or(false))
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        for fname in names {
            out.push(Candidate {
                dir: dir.clone(),
                stem: fname.strip_suffix(".raw").unwrap_or(&fname).to_string(),
                file: fname,
            });
        }
    }
    out
}

/// docker ps-style one-liner: name + source dir + merged state.
pub fn ls() -> Result<(), String> {
    let merged = merged_names()?;
    let mut any = false;
    for c in candidates() {
        any = true;
        let state = if merged.contains(&c.stem) {
            "merged".to_string()
        } else {
            match candidate_reason(&c) {
                Some(why) => format!("not merged ({why})"),
                None => "not merged".to_string(),
            }
        };
        println!("{:<24} {:<22} {}", c.stem, c.dir.display(), state);
    }
    if !any {
        println!("(no extensions installed)");
    }
    Ok(())
}

pub fn remove(name: &str, boot: bool, dry_run: bool) -> Result<(), String> {
    remove_impl(name, boot, dry_run, libc_geteuid())
}

fn remove_impl(name: &str, boot: bool, dry_run: bool, euid: u32) -> Result<(), String> {
    if !valid_name(name) {
        return Err(format!("invalid extension name '{name}'"));
    }
    let target_dir = install_dir(boot);

    let raw = target_dir.join(format!("{name}.raw"));
    if !raw.exists() {
        return Err(format!(
            "{name} not installed in {} (nothing to remove)",
            target_dir.display()
        ));
    }

    if dry_run {
        println!("Would remove {name} from {}", target_dir.display());
        for ext in ["", "verity", "roothash", "roothash.p7s"] {
            let suffix = if ext.is_empty() { "raw" } else { ext };
            let f = target_dir.join(format!("{name}.{suffix}"));
            if f.exists() {
                println!("  {}", f.display());
            }
        }
        println!("  then refresh and confirm unmerge");
        return Ok(());
    }

    if euid != 0 {
        return Err("must be run as root to remove extensions".into());
    }

    fs::remove_file(&raw).map_err(|e| format!("removing {}: {e}", raw.display()))?;
    for ext in ["verity", "roothash", "roothash.p7s"] {
        let side = target_dir.join(format!("{name}.{ext}"));
        if side.exists() {
            fs::remove_file(&side).map_err(|e| format!("removing {}: {e}", side.display()))?;
        }
    }

    refresh()?;
    if merged(name)? {
        return Err(format!(
            "{name} removed but still merged after refresh; run 'extctl status'"
        ));
    }
    println!("Removed: {name}");
    Ok(())
}

pub fn refresh() -> Result<(), String> {
    run("systemd-sysext", &["refresh"], None)
}

pub fn unmerge() -> Result<(), String> {
    run("systemd-sysext", &["unmerge"], None)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn libc_geteuid() -> u32 {
    // SAFETY: geteuid is async-signal-safe and has no preconditions.
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn libc_geteuid() -> u32 {
    0
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn image_name(image: &Path) -> Result<String, String> {
    let file = image
        .file_name()
        .ok_or_else(|| format!("invalid image path {}", image.display()))?
        .to_string_lossy()
        .to_string();
    let stem = match file.strip_suffix(".raw") {
        Some(s) if !s.is_empty() => s,
        _ => return Err(format!("{}: expected a .raw image file", image.display())),
    };
    Ok(stem.to_string())
}

fn sidecar(image: &Path, ext: &str) -> PathBuf {
    let mut p = image.as_os_str().to_owned();
    p.push(format!(".{ext}"));
    PathBuf::from(p)
}

fn default_cert() -> Result<PathBuf, String> {
    let p = cert_path();
    if p.exists() {
        Ok(p)
    } else {
        Err(format!(
            "no signing cert at {}; run 'sudo extctl keygen' first (or pass --cert)",
            p.display()
        ))
    }
}

fn default_key() -> Result<PathBuf, String> {
    let p = key_path();
    if p.exists() {
        Ok(p)
    } else {
        Err(format!(
            "no signing key at {}; run 'sudo extctl keygen' first (or pass --key)",
            p.display()
        ))
    }
}

fn run(prog: &str, args: &[&str], cwd: Option<&Path>) -> Result<(), String> {
    let out = run_capture(prog, args, cwd)?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{prog} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn run_capture(prog: &str, args: &[&str], cwd: Option<&Path>) -> Result<Output, String> {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(c) = cwd {
        cmd.current_dir(c);
    }
    cmd.output().map_err(|e| format!("spawning {prog}: {e}"))
}

fn read_manifest(image: &Path) -> Result<Manifest, String> {
    let out = run_capture(
        "systemd-dissect",
        &["--json=short", image.to_str().unwrap()],
        None,
    )?;
    if !out.status.success() {
        return Err(format!(
            "systemd-dissect failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let info: DissectInfo =
        serde_json::from_str(&text).map_err(|e| format!("parsing systemd-dissect output: {e}"))?;
    if !info.use_system_extension {
        return Err(format!(
            "{} is not a system extension (systemd-dissect reports useSystemExtension=false)",
            image.display()
        ));
    }
    let mut id = None;
    let mut version_id = None;
    let mut sysext_level = None;
    let mut architecture = None;
    for line in info.sysext_release {
        if let Some(v) = line.strip_prefix("ID=") {
            id = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            version_id = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("SYSEXT_LEVEL=") {
            sysext_level = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("ARCHITECTURE=") {
            architecture = Some(v.to_string());
        }
    }
    // systemd derives the extension name from the image filename (the
    // release file must be `extension-release.<filename-stem>`); the
    // EXTENSION= field is ignored. Match that behavior so install never
    // renames the image away from the name systemd expects.
    let name = image_name(image)?;
    Ok(Manifest {
        name,
        id,
        version_id,
        sysext_level,
        architecture,
    })
}

#[derive(Deserialize)]
struct DissectInfo {
    #[serde(rename = "sysextRelease", default)]
    sysext_release: Vec<String>,
    #[serde(rename = "useSystemExtension")]
    use_system_extension: bool,
}

fn check_metadata(m: &Manifest, host: &osrelease::OsRelease) -> Result<(), String> {
    if let Some(problem) = metadata_problem(m, host) {
        return Err(problem);
    }
    Ok(())
}

/// The host CPU architecture, named the way systemd does (e.g. "x86-64",
/// "arm64"). Returns None for architectures we don't recognize, in which
/// case ARCHITECTURE= validation is skipped rather than falsely rejected.
fn host_architecture() -> Option<String> {
    #[cfg(unix)]
    {
        // SAFETY: uname() has no preconditions and writes into the provided
        // buffer; we zero it first and check the return value.
        let mut u: libc::utsname = unsafe { std::mem::zeroed() };
        if unsafe { libc::uname(&mut u) } != 0 {
            return None;
        }
        // SAFETY: uname() guarantees machine is a NUL-terminated C string.
        let machine = unsafe { std::ffi::CStr::from_ptr(u.machine.as_ptr()) };
        machine_to_systemd_arch(&machine.to_string_lossy()).map(str::to_string)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Map a `uname -m` machine string to systemd's `architecture_to_string()`
/// value (see systemd's src/basic/architecture.c).
fn machine_to_systemd_arch(machine: &str) -> Option<&'static str> {
    Some(match machine {
        "aarch64" => "arm64",
        "aarch64_be" => "arm64-be",
        "armv8l" | "armv7ml" | "armv7l" | "armv6l" | "armv5tl" | "armv5tel" | "armv5tejl"
        | "armv4tl" | "armv4l" => "arm",
        "armv8b" | "armv7mb" | "armv7b" | "armv6b" | "armv5tejb" | "armv5teb" | "armv5tb"
        | "armv4tb" | "armv4b" => "arm-be",
        "x86_64" => "x86-64",
        "i686" | "i586" | "i486" | "i386" => "x86",
        "alpha" => "alpha",
        "arc" => "arc",
        "arceb" => "arc-be",
        "crisv32" => "cris",
        "ia64" => "ia64",
        "loongarch64" => "loongarch64",
        "m68k" => "m68k",
        "mips64" => "mips64",
        "mips" => "mips",
        "nios2" => "nios2",
        "parisc64" => "parisc64",
        "parisc" => "parisc",
        "ppc64le" => "ppc64-le",
        "ppc64" => "ppc64",
        "ppcle" => "ppc-le",
        "ppc" => "ppc",
        "riscv64" => "riscv64",
        "riscv32" => "riscv32",
        "s390x" => "s390x",
        "s390" => "s390",
        "sh5" => "sh64",
        "sh4a" | "sh4" | "sh3" | "sh2a" | "sh2" => "sh",
        "sparc64" => "sparc64",
        "sparc" => "sparc",
        "tilegx" => "tilegx",
        _ => return None,
    })
}

fn metadata_problem(m: &Manifest, host: &osrelease::OsRelease) -> Option<String> {
    // Mirror systemd's extension_release_validate(): architecture and ID
    // must match, and version matching differs depending on whether
    // SYSEXT_LEVEL is in play.
    if let Some(ext_arch) = m.architecture.as_deref()
        && !ext_arch.is_empty()
        && ext_arch != "_any"
        && let Some(host_arch) = host_architecture()
        && ext_arch != host_arch.as_str()
    {
        return Some(format!(
            "ARCHITECTURE='{ext_arch}' does not match host '{host_arch}'"
        ));
    }

    let id = match m.id.as_deref() {
        Some(v) if !v.is_empty() => v,
        _ => {
            return Some(
                "extension-release has no ID= (systemd requires ID= or ID=_any)".to_string(),
            );
        }
    };

    // A host-OS-independent extension matches any host and skips version checks.
    if id == "_any" {
        return None;
    }

    if let Some(host_id) = host.id.as_deref() {
        let id_like_ok = host
            .id_like
            .as_deref()
            .map(|l| l.split_whitespace().any(|t| t == id))
            .unwrap_or(false);
        if id != host_id && !id_like_ok {
            let like = host
                .id_like
                .as_deref()
                .map(|l| format!(" (or ID_LIKE '{l}')"))
                .unwrap_or_default();
            return Some(format!("ID='{id}' does not match host '{host_id}'{like}"));
        }
    }

    let host_has_version = host.version_id.is_some();
    let host_has_level = host.sysext_level.is_some();

    // Rolling releases typically set neither VERSION_ID nor SYSEXT_LEVEL.
    if !host_has_version && !host_has_level {
        return None;
    }

    // If both the host and the extension declare an API level, those must
    // match; otherwise fall back to comparing the OS VERSION_ID.
    if host_has_level && m.sysext_level.is_some() {
        if m.sysext_level != host.sysext_level {
            return Some(format!(
                "SYSEXT_LEVEL='{}' does not match host '{}'",
                m.sysext_level.as_deref().unwrap_or("(unset)"),
                host.sysext_level.as_deref().unwrap_or("(unset)")
            ));
        }
        return None;
    }

    if host_has_version {
        match m.version_id.as_deref() {
            Some(v) if Some(v) == host.version_id.as_deref() => {}
            Some(v) => {
                return Some(format!(
                    "VERSION_ID='{v}' does not match host '{}' (set SYSEXT_LEVEL to bypass)",
                    host.version_id.as_deref().unwrap_or("(unset)")
                ));
            }
            None => {
                return Some(format!(
                    "extension-release has no VERSION_ID= but host requires '{}'",
                    host.version_id.as_deref().unwrap_or("(unset)")
                ));
            }
        }
    }
    None
}

fn check_signature(image: &Path) -> Result<(), String> {
    let name = image_name(image)?;
    let has_sidecars = ["verity", "roothash", "roothash.p7s"]
        .iter()
        .any(|e| sidecar(image, e).exists());
    if !has_sidecars {
        // Unsigned accepted (no authenticity verification). Matches systemd.
        return Ok(());
    }
    // At minimum require all three sidecars present together.
    for ext in ["verity", "roothash", "roothash.p7s"] {
        if !sidecar(image, ext).exists() {
            return Err(format!(
                "{} has signature sidecars but {} is missing",
                name,
                sidecar(image, ext).display()
            ));
        }
    }
    // Verify the PKCS#7 signature against every cert in the trust store.
    let certs = trust_certs();
    if certs.is_empty() {
        return Err(format!(
            "{name}: signed extension but no verity.d trust certs found to verify against"
        ));
    }
    let roothash = sidecar(image, "roothash");
    let sig = sidecar(image, "roothash.p7s");
    let mut ok = false;
    let mut last_err = String::new();
    for cert in &certs {
        let out = run_capture(
            "openssl",
            &[
                "smime",
                "-verify",
                "-inform",
                "DER",
                "-in",
                sig.to_str().unwrap(),
                "-content",
                roothash.to_str().unwrap(),
                "-CAfile",
                cert.to_str().unwrap(),
            ],
            None,
        );
        match out {
            Ok(o) if o.status.success() => {
                ok = true;
                break;
            }
            Ok(o) => last_err = String::from_utf8_lossy(&o.stderr).trim().to_string(),
            Err(e) => last_err = e,
        }
    }
    if ok {
        Ok(())
    } else {
        Err(format!("{name}: signature verification failed: {last_err}"))
    }
}

fn trust_certs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for d in trust_dirs() {
        if let Ok(rd) = fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().map(|x| x == "crt").unwrap_or(false) {
                    out.push(p);
                }
            }
        }
    }
    out
}

fn merged_names() -> Result<Vec<String>, String> {
    let out = run_capture("systemd-sysext", &["status", "--no-legend"], None)?;
    if !out.status.success() {
        return Err(format!(
            "systemd-sysext status failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(parse_merged_names(&String::from_utf8_lossy(&out.stdout)))
}

fn parse_merged_names(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in text.lines() {
        // Format: <hierarchy> <extensions> <since>; extensions is a
        // comma-separated list or "none".
        let mut it = line.split_whitespace();
        let _hier = it.next();
        let Some(ext) = it.next() else { continue };
        if ext == "none" || ext == "-" {
            continue;
        }
        for name in ext.split(',') {
            names.push(name.to_string());
        }
    }
    names
}

fn merged(name: &str) -> Result<bool, String> {
    Ok(merged_names()?.iter().any(|n| n == name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    static CTR: AtomicU64 = AtomicU64::new(0);

    fn good_hash() -> String {
        "ab".repeat(32)
    }

    fn host_os() -> osrelease::OsRelease {
        osrelease::OsRelease {
            id: Some("operator".into()),
            id_like: None,
            version_id: Some("45".into()),
            sysext_level: None,
        }
    }

    fn manifest(
        name: &str,
        id: Option<&str>,
        version_id: Option<&str>,
        sysext_level: Option<&str>,
    ) -> Manifest {
        Manifest {
            name: name.into(),
            id: id.map(str::to_string),
            version_id: version_id.map(str::to_string),
            sysext_level: sysext_level.map(str::to_string),
            architecture: None,
        }
    }

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Self {
            let n = CTR.fetch_add(1, Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("extctl-unit-{}-{tag}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn write_exec(path: &Path, content: &str) {
        write(path, content);
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn fake_bin(base: &Path, scripts: &[(&str, &str)]) -> PathBuf {
        let bin = base.join("bin");
        fs::create_dir_all(&bin).unwrap();
        for (name, script) in scripts {
            write_exec(&bin.join(name), script);
        }
        bin
    }

    /// Serializes tests that mutate PATH / EXTCTL_SYSROOT.
    struct EnvGuard {
        _guard: MutexGuard<'static, ()>,
        prev_path: Option<std::ffi::OsString>,
        prev_sysroot: Option<std::ffi::OsString>,
    }
    impl EnvGuard {
        fn new(bin: &Path, sysroot: &Path) -> Self {
            let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let prev_path = std::env::var_os("PATH");
            let prev_sysroot = std::env::var_os("EXTCTL_SYSROOT");
            // SAFETY: guarded by ENV_LOCK; no other thread reads env concurrently.
            unsafe { std::env::set_var("PATH", format!("{}:/usr/bin:/bin", bin.display())) };
            unsafe { std::env::set_var("EXTCTL_SYSROOT", sysroot) };
            Self {
                _guard: guard,
                prev_path,
                prev_sysroot,
            }
        }
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            restore("PATH", &self.prev_path);
            restore("EXTCTL_SYSROOT", &self.prev_sysroot);
        }
    }
    fn restore(key: &str, prev: &Option<std::ffi::OsString>) {
        // SAFETY: guarded by ENV_LOCK in EnvGuard.
        unsafe {
            match prev {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }

    fn dissect_json(
        name: Option<&str>,
        id: Option<&str>,
        version_id: Option<&str>,
        level: Option<&str>,
    ) -> String {
        let mut release: Vec<String> = Vec::new();
        if let Some(n) = name {
            release.push(format!("EXTENSION={n}"));
        }
        if let Some(v) = id {
            release.push(format!("ID={v}"));
        }
        if let Some(v) = version_id {
            release.push(format!("VERSION_ID={v}"));
        }
        if let Some(v) = level {
            release.push(format!("SYSEXT_LEVEL={v}"));
        }
        serde_json::json!({"sysextRelease": release, "useSystemExtension": true}).to_string()
    }

    fn dissect_script(json: &str) -> String {
        format!("#!/bin/sh\nprintf '%s' '{json}'\n")
    }

    const OPENSSL_OK: &str = "#!/bin/sh\nexit 0\n";
    const OPENSSL_BAD: &str = "#!/bin/sh\necho bad-signature >&2\nexit 9\n";

    fn add_sidecars(image: &Path) {
        for ext in ["verity", "roothash", "roothash.p7s"] {
            write(&sidecar(image, ext), "sidecar");
        }
    }

    fn write_host_os(sysroot: &Path) {
        write(
            &sysroot.join("usr/lib/os-release"),
            "ID=operator\nVERSION_ID=45\n",
        );
    }

    // -- valid_name / image_name / sidecar ---------------------------------

    #[test]
    fn valid_name_accepts_documented_charset() {
        assert!(valid_name("smoke-app"));
        assert!(valid_name("my_tool.v2"));
        assert!(valid_name("A9-_"));
        assert!(valid_name(&"x".repeat(64)));
    }

    #[test]
    fn valid_name_rejects_bad_names() {
        assert!(!valid_name(""));
        assert!(!valid_name("bad/name"));
        assert!(!valid_name("bad name"));
        assert!(!valid_name("bad;rm"));
        assert!(!valid_name("caf\u{e9}"));
        assert!(!valid_name(&"x".repeat(65)));
    }

    fn up_manifest(id: Option<&str>, version: Option<&str>, level: Option<&str>) -> Manifest {
        Manifest {
            name: "ext".to_string(),
            id: id.map(str::to_string),
            version_id: version.map(str::to_string),
            sysext_level: level.map(str::to_string),
            architecture: None,
        }
    }

    fn up_host(
        id: &str,
        id_like: Option<&str>,
        version: Option<&str>,
        level: Option<&str>,
    ) -> osrelease::OsRelease {
        osrelease::OsRelease {
            id: Some(id.to_string()),
            id_like: id_like.map(str::to_string),
            version_id: version.map(str::to_string),
            sysext_level: level.map(str::to_string),
        }
    }

    #[test]
    fn exact_id_and_version_match() {
        let m = up_manifest(Some("fedora"), Some("44"), None);
        let h = up_host("fedora", None, Some("44"), None);
        assert_eq!(metadata_problem(&m, &h), None);
    }

    #[test]
    fn version_mismatch_is_reported() {
        let m = up_manifest(Some("fedora"), Some("99"), None);
        let h = up_host("fedora", None, Some("44"), None);
        let p = metadata_problem(&m, &h).unwrap();
        assert!(p.contains("VERSION_ID='99'"), "{p}");
    }

    #[test]
    fn id_like_is_accepted() {
        let m = up_manifest(Some("rhel"), Some("44"), None);
        let h = up_host("fedora", Some("rhel centos"), Some("44"), None);
        assert_eq!(metadata_problem(&m, &h), None);
    }

    #[test]
    fn id_any_bypasses_version_checks() {
        let m = up_manifest(Some("_any"), Some("99"), None);
        let h = up_host("fedora", None, Some("44"), None);
        assert_eq!(metadata_problem(&m, &h), None);
    }

    #[test]
    fn missing_id_is_rejected() {
        let m = up_manifest(None, Some("44"), None);
        let h = up_host("fedora", None, Some("44"), None);
        assert!(metadata_problem(&m, &h).is_some());
    }

    #[test]
    fn sysext_level_mismatch_is_reported() {
        let m = up_manifest(Some("fedora"), None, Some("999"));
        let h = up_host("fedora", None, Some("44"), Some("1"));
        let p = metadata_problem(&m, &h).unwrap();
        assert!(p.contains("SYSEXT_LEVEL"), "{p}");
    }

    #[test]
    fn sysext_level_match_is_accepted() {
        let m = up_manifest(Some("fedora"), Some("99"), Some("1"));
        let h = up_host("fedora", None, Some("44"), Some("1"));
        assert_eq!(metadata_problem(&m, &h), None);
    }

    #[test]
    fn extension_level_without_host_level_falls_back_to_version() {
        // Host has no SYSEXT_LEVEL, so systemd compares VERSION_ID even when
        // the extension declares SYSEXT_LEVEL.
        let m = up_manifest(Some("fedora"), Some("99"), Some("1"));
        let h = up_host("fedora", None, Some("44"), None);
        assert!(metadata_problem(&m, &h).is_some());
    }

    #[test]
    fn rolling_host_accepts_any_version() {
        let m = up_manifest(Some("fedora"), None, None);
        let h = up_host("fedora", None, None, None);
        assert_eq!(metadata_problem(&m, &h), None);
    }

    #[test]
    fn dissect_info_tolerates_missing_sysext_release() {
        let json = r#"{"useSystemExtension":false}"#;
        let info: DissectInfo = serde_json::from_str(json).unwrap();
        assert!(!info.use_system_extension);
        assert!(info.sysext_release.is_empty());
    }

    #[test]
    fn image_name_strips_raw_suffix() {
        assert_eq!(image_name(Path::new("demo.raw")).unwrap(), "demo");
        assert_eq!(
            image_name(Path::new("/some/dir/my-tool.raw")).unwrap(),
            "my-tool"
        );
    }

    #[test]
    fn image_name_strips_only_one_raw_suffix() {
        // Regression: trim_end_matches(".raw") stripped repeatedly, so
        // `sign demo.raw.raw` printed "Signed demo:". Only one suffix
        // is the image extension; a doubled suffix is part of the name.
        assert_eq!(image_name(Path::new("demo.raw.raw")).unwrap(), "demo.raw");
        assert_eq!(
            image_name(Path::new("demo.raw.raw.raw")).unwrap(),
            "demo.raw.raw"
        );
    }

    #[test]
    fn image_name_rejects_non_raw_and_bare_suffix() {
        assert!(image_name(Path::new("demo.txt")).is_err());
        assert!(image_name(Path::new(".raw")).is_err());
        assert!(image_name(Path::new("demo")).is_err());
    }

    #[test]
    fn sidecar_appends_extension_to_full_filename() {
        assert_eq!(
            sidecar(Path::new("demo.raw"), "roothash.p7s"),
            PathBuf::from("demo.raw.roothash.p7s")
        );
        assert_eq!(
            sidecar(Path::new("/a/demo.raw"), "verity"),
            PathBuf::from("/a/demo.raw.verity")
        );
    }

    // -- metadata_problem ----------------------------------------------------

    #[test]
    fn metadata_accepts_exact_match_and_any_id() {
        let host = host_os();
        assert!(
            metadata_problem(&manifest("d", Some("operator"), Some("45"), None), &host).is_none()
        );
        assert!(metadata_problem(&manifest("d", Some("_any"), Some("45"), None), &host).is_none());
    }

    #[test]
    fn metadata_rejects_id_mismatch_and_unset_id() {
        let host = host_os();
        let e = metadata_problem(&manifest("d", Some("fedora"), Some("45"), None), &host).unwrap();
        assert_eq!(e, "ID='fedora' does not match host 'operator'");
        let e = metadata_problem(&manifest("d", None, Some("45"), None), &host).unwrap();
        assert_eq!(
            e,
            "extension-release has no ID= (systemd requires ID= or ID=_any)"
        );
    }

    #[test]
    fn metadata_rejects_version_mismatch_without_sysext_level() {
        let host = host_os();
        let e =
            metadata_problem(&manifest("d", Some("operator"), Some("99"), None), &host).unwrap();
        assert_eq!(
            e,
            "VERSION_ID='99' does not match host '45' (set SYSEXT_LEVEL to bypass)"
        );
    }

    #[test]
    fn metadata_sysext_level_bypasses_version_check() {
        // Upstream semantics: the level bypass only applies when the host
        // also declares SYSEXT_LEVEL and it matches the extension's.
        let mut host = host_os();
        host.sysext_level = Some("2".into());
        assert!(
            metadata_problem(
                &manifest("d", Some("operator"), Some("99"), Some("2")),
                &host
            )
            .is_none()
        );
        assert!(
            metadata_problem(&manifest("d", Some("operator"), None, Some("2")), &host).is_none()
        );
    }

    #[test]
    fn metadata_skips_checks_host_does_not_define() {
        let bare = osrelease::OsRelease::default();
        assert!(metadata_problem(&manifest("d", Some("operator"), None, None), &bare).is_none());
        let id_only = osrelease::OsRelease {
            id: Some("operator".into()),
            ..Default::default()
        };
        assert!(
            metadata_problem(
                &manifest("d", Some("operator"), Some("anything"), None),
                &id_only
            )
            .is_none()
        );
    }

    // -- parse_merged_names ---------------------------------------------------

    #[test]
    fn parse_merged_names_handles_status_output() {
        assert_eq!(parse_merged_names(""), Vec::<String>::new());
        assert_eq!(
            parse_merged_names("usr none 2024-01-01\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_merged_names("usr - 2024-01-01\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_merged_names("usr demo 2024-01-01\n"),
            vec!["demo".to_string()]
        );
        assert_eq!(
            parse_merged_names("usr demo,other 2024-01-01\nopt none 2024-01-01\n"),
            vec!["demo".to_string(), "other".to_string()]
        );
        assert_eq!(parse_merged_names("\n\nusr\n"), Vec::<String>::new());
    }

    // -- read_manifest (fake systemd-dissect) ---------------------------------

    fn manifest_fixture(tag: &str, script: &str) -> (Tmp, PathBuf, PathBuf) {
        let tmp = Tmp::new(tag);
        let bin = fake_bin(tmp.path(), &[("systemd-dissect", script)]);
        let image = tmp.path().join("demo.raw");
        write(&image, "raw");
        (tmp, image, bin)
    }

    #[test]
    fn read_manifest_parses_dissect_json() {
        let json = dissect_json(Some("demo"), Some("operator"), Some("45"), Some("2"));
        let (_tmp, image, bin) = manifest_fixture("rm-ok", &dissect_script(&json));
        let sysroot = _tmp.path().join("root");
        let _env = EnvGuard::new(&bin, &sysroot);
        let m = read_manifest(&image).unwrap();
        assert_eq!(m.name, "demo");
        assert_eq!(m.id.as_deref(), Some("operator"));
        assert_eq!(m.version_id.as_deref(), Some("45"));
        assert_eq!(m.sysext_level.as_deref(), Some("2"));
    }

    #[test]
    fn read_manifest_falls_back_to_filename_without_extension() {
        // mkosi-built sysexts carry no EXTENSION= line; systemd (and extctl)
        // derive the name from the filename.
        let json = dissect_json(None, Some("_any"), None, None);
        let (_tmp, image, bin) = manifest_fixture("rm-fallback", &dissect_script(&json));
        let sysroot = _tmp.path().join("root");
        let _env = EnvGuard::new(&bin, &sysroot);
        let m = read_manifest(&image).unwrap();
        assert_eq!(m.name, "demo");
        assert_eq!(m.id.as_deref(), Some("_any"));
    }

    #[test]
    fn read_manifest_rejects_non_extension() {
        let script =
            "#!/bin/sh\nprintf '%s' '{\"sysextRelease\":[],\"useSystemExtension\":false}'\n";
        let (_tmp, image, bin) = manifest_fixture("rm-notext", script);
        let sysroot = _tmp.path().join("root");
        let _env = EnvGuard::new(&bin, &sysroot);
        let e = read_manifest(&image).unwrap_err();
        assert!(e.contains("not a system extension"), "{e}");
    }

    #[test]
    fn read_manifest_rejects_bad_json_and_dissect_failure() {
        let (_tmp, image, bin) = manifest_fixture("rm-badjson", "#!/bin/sh\nprintf 'not json'\n");
        let sysroot = _tmp.path().join("root");
        let _env = EnvGuard::new(&bin, &sysroot);
        let e = read_manifest(&image).unwrap_err();
        assert!(e.contains("parsing systemd-dissect output"), "{e}");

        drop(_env);
        let bin2 = fake_bin(
            _tmp.path(),
            &[(
                "systemd-dissect",
                "#!/bin/sh\necho dissect-boom >&2\nexit 3\n",
            )],
        );
        let _env = EnvGuard::new(&bin2, &sysroot);
        let e = read_manifest(&image).unwrap_err();
        assert!(e.contains("systemd-dissect failed: dissect-boom"), "{e}");
    }

    #[test]
    fn missing_tool_is_reported_as_spawn_failure() {
        let tmp = Tmp::new("rm-missing");
        let bin = fake_bin(tmp.path(), &[]);
        let image = tmp.path().join("demo.raw");
        write(&image, "raw");
        let _env = EnvGuard::new(&bin, tmp.path());
        // PATH also gains /usr/bin:/bin from EnvGuard, so point at a name
        // that cannot exist there instead of a real tool.
        let e = run_capture("extctl-nonexistent-tool-xyz", &[], None).unwrap_err();
        assert!(e.contains("spawning extctl-nonexistent-tool-xyz"), "{e}");
        let e = read_manifest(&image).unwrap_err();
        // Real systemd-dissect in /usr/bin runs; on a bare text file it
        // fails inside dissect, which read_manifest reports as an error.
        assert!(e.contains("systemd-dissect failed"), "{e}");
    }

    // -- check_signature -------------------------------------------------------

    #[test]
    fn unsigned_extension_is_accepted() {
        let tmp = Tmp::new("sig-unsigned");
        let image = tmp.path().join("demo.raw");
        write(&image, "raw");
        check_signature(&image).unwrap();
    }

    #[test]
    fn partial_sidecars_are_refused() {
        let tmp = Tmp::new("sig-partial");
        let image = tmp.path().join("demo.raw");
        write(&image, "raw");
        write(&sidecar(&image, "roothash"), "x");
        let e = check_signature(&image).unwrap_err();
        assert!(e.contains("has signature sidecars but"), "{e}");
        assert!(e.contains("missing"), "{e}");
    }

    #[test]
    fn signed_without_trust_store_is_refused() {
        let tmp = Tmp::new("sig-notrust");
        let image = tmp.path().join("demo.raw");
        write(&image, "raw");
        add_sidecars(&image);
        let bin = fake_bin(tmp.path(), &[("openssl", OPENSSL_OK)]);
        let sysroot = tmp.path().join("root");
        let _env = EnvGuard::new(&bin, &sysroot);
        let e = check_signature(&image).unwrap_err();
        assert!(e.contains("no verity.d trust certs"), "{e}");
    }

    #[test]
    fn signed_extension_verifies_against_trust_cert() {
        let tmp = Tmp::new("sig-good");
        let image = tmp.path().join("demo.raw");
        write(&image, "raw");
        add_sidecars(&image);
        let sysroot = tmp.path().join("root");
        write(&sysroot.join("etc/verity.d/trusted.crt"), "cert");
        let bin = fake_bin(tmp.path(), &[("openssl", OPENSSL_OK)]);
        let _env = EnvGuard::new(&bin, &sysroot);
        check_signature(&image).unwrap();
    }

    #[test]
    fn bad_signature_is_refused_with_openssl_error() {
        let tmp = Tmp::new("sig-bad");
        let image = tmp.path().join("demo.raw");
        write(&image, "raw");
        add_sidecars(&image);
        let sysroot = tmp.path().join("root");
        write(&sysroot.join("etc/verity.d/trusted.crt"), "cert");
        let bin = fake_bin(tmp.path(), &[("openssl", OPENSSL_BAD)]);
        let _env = EnvGuard::new(&bin, &sysroot);
        let e = check_signature(&image).unwrap_err();
        assert!(e.contains("signature verification failed"), "{e}");
        assert!(e.contains("bad-signature"), "{e}");
    }

    // -- trust store / search dirs / default key --------------------------------

    #[test]
    fn trust_certs_collects_only_crt_files_across_dirs() {
        let tmp = Tmp::new("trust");
        let sysroot = tmp.path().join("root");
        write(&sysroot.join("etc/verity.d/a.crt"), "a");
        write(&sysroot.join("etc/verity.d/notes.txt"), "n");
        write(&sysroot.join("usr/lib/verity.d/c.crt"), "c");
        let bin = fake_bin(tmp.path(), &[]);
        let _env = EnvGuard::new(&bin, &sysroot);
        let certs = trust_certs();
        assert_eq!(certs.len(), 2);
        assert!(certs.iter().any(|p| p.ends_with("a.crt")));
        assert!(certs.iter().any(|p| p.ends_with("c.crt")));
        assert!(certs.iter().all(|p| p.extension().unwrap() == "crt"));
    }

    #[test]
    fn search_and_install_dirs_follow_sysroot() {
        let tmp = Tmp::new("dirs");
        let bin = fake_bin(tmp.path(), &[]);
        let sysroot = Path::new("/fixture-root");
        let _env = EnvGuard::new(&bin, sysroot);
        let dirs = search_dirs();
        assert_eq!(
            dirs,
            vec![
                PathBuf::from("/fixture-root/etc/extensions"),
                PathBuf::from("/fixture-root/run/extensions"),
                PathBuf::from("/fixture-root/var/lib/extensions"),
                PathBuf::from("/fixture-root/usr/lib/extensions"),
            ]
        );
        assert_eq!(
            install_dir(false),
            PathBuf::from("/fixture-root/var/lib/extensions")
        );
        assert_eq!(
            install_dir(true),
            PathBuf::from("/fixture-root/run/extensions")
        );
        assert_eq!(
            trust_cert(),
            PathBuf::from("/fixture-root/etc/verity.d/sysext.crt")
        );
    }

    #[test]
    fn empty_sysroot_means_production_paths() {
        let tmp = Tmp::new("dirs-prod");
        let bin = fake_bin(tmp.path(), &[]);
        let _env = EnvGuard::new(&bin, Path::new(""));
        assert_eq!(
            prefixed("/etc/extensions"),
            PathBuf::from("/etc/extensions")
        );
        assert_eq!(key_path(), PathBuf::from("/etc/extctl/sysext.key"));
    }

    #[test]
    fn default_cert_and_key_resolve_under_sysroot() {
        let tmp = Tmp::new("defaults");
        let bin = fake_bin(tmp.path(), &[]);
        let sysroot = tmp.path().join("root");
        let _env = EnvGuard::new(&bin, &sysroot);
        assert!(default_cert().unwrap_err().contains("no signing cert"));
        assert!(default_key().unwrap_err().contains("no signing key"));
        write(&sysroot.join("etc/extctl/sysext.crt"), "cert");
        write(&sysroot.join("etc/extctl/sysext.key"), "key");
        assert_eq!(
            default_cert().unwrap(),
            sysroot.join("etc/extctl/sysext.crt")
        );
        assert_eq!(
            default_key().unwrap(),
            sysroot.join("etc/extctl/sysext.key")
        );
    }

    #[test]
    fn read_host_honours_sysroot() {
        let tmp = Tmp::new("readhost");
        let bin = fake_bin(tmp.path(), &[]);
        let sysroot = tmp.path().join("root");
        write_host_os(&sysroot);
        let _env = EnvGuard::new(&bin, &sysroot);
        let r = osrelease::OsRelease::read_host().unwrap();
        assert_eq!(r.id.as_deref(), Some("operator"));
        assert_eq!(r.version_id.as_deref(), Some("45"));
    }

    // -- sign --------------------------------------------------------------------

    fn veritysetup_script(hash: &str) -> String {
        format!("#!/bin/sh\nprintf 'veritydata' > \"$3\"\nprintf 'Root hash: {hash}\\n'\n")
    }

    const OPENSSL_SIGN: &str = "#!/bin/sh\nout=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"-out\" ]; then out=\"$2\"; shift 2; else shift; fi\ndone\nprintf 'fake-sig' > \"$out\"\n";

    fn sign_fixture(tag: &str, hash: &str) -> (Tmp, PathBuf, PathBuf, PathBuf) {
        let tmp = Tmp::new(tag);
        let vs = veritysetup_script(hash);
        let _bin = fake_bin(
            tmp.path(),
            &[("veritysetup", &vs), ("openssl", OPENSSL_SIGN)],
        );
        let image = tmp.path().join("demo.raw");
        write(&image, "rawdata");
        let cert = tmp.path().join("signer.crt");
        let key = tmp.path().join("signer.key");
        write(&cert, "cert");
        write(&key, "key");
        (tmp, image, cert, key)
        // bin returned via tmp path below by caller convention
    }

    #[test]
    fn sign_writes_byte_exact_sidecars() {
        let hash = good_hash();
        let (tmp, image, cert, key) = sign_fixture("sign-ok", &hash);
        let bin = tmp.path().join("bin");
        let _env = EnvGuard::new(&bin, tmp.path());
        sign(&image, Some(&cert), Some(&key)).unwrap();
        let roothash = fs::read(sidecar(&image, "roothash")).unwrap();
        assert_eq!(roothash.len(), 64);
        assert_eq!(roothash, hash.as_bytes());
        assert_ne!(roothash.last(), Some(&b'\n'));
        assert_eq!(fs::read(sidecar(&image, "verity")).unwrap(), b"veritydata");
        assert_eq!(
            fs::read(sidecar(&image, "roothash.p7s")).unwrap(),
            b"fake-sig"
        );
    }

    #[test]
    fn sign_rejects_short_and_non_hex_root_hash() {
        for (tag, hash) in [("sign-short", "abc123"), ("sign-nonhex", &"z".repeat(64))] {
            let (tmp, image, cert, key) = sign_fixture(tag, hash);
            let bin = tmp.path().join("bin");
            let _env = EnvGuard::new(&bin, tmp.path());
            let e = sign(&image, Some(&cert), Some(&key)).unwrap_err();
            assert!(e.contains("unexpected root hash"), "{e}");
            assert!(!sidecar(&image, "roothash").exists());
        }
    }

    #[test]
    fn sign_rejects_missing_root_hash_line() {
        let tmp = Tmp::new("sign-noline");
        let vs = "#!/bin/sh\nprintf 'no hash here\\n'\n";
        let bin = fake_bin(
            tmp.path(),
            &[("veritysetup", vs), ("openssl", OPENSSL_SIGN)],
        );
        let image = tmp.path().join("demo.raw");
        write(&image, "raw");
        let _env = EnvGuard::new(&bin, tmp.path());
        let e = sign(&image, Some(Path::new("c.crt")), Some(Path::new("k.key"))).unwrap_err();
        assert!(e.contains("could not parse Root hash"), "{e}");
    }

    #[test]
    fn sign_rejects_veritysetup_failure_with_stderr() {
        // Regression: sign ignored veritysetup's exit status, so a real
        // failure (e.g. missing image) surfaced only as "could not parse
        // Root hash" with the tool's own error discarded.
        let tmp = Tmp::new("sign-verity-fail");
        let vs =
            "#!/bin/sh\nprintf 'veritydata' > \"$3\"\necho device-does-not-exist >&2\nexit 4\n";
        let bin = fake_bin(
            tmp.path(),
            &[("veritysetup", vs), ("openssl", OPENSSL_SIGN)],
        );
        let image = tmp.path().join("demo.raw");
        write(&image, "raw");
        let _env = EnvGuard::new(&bin, tmp.path());
        let e = sign(&image, Some(Path::new("c.crt")), Some(Path::new("k.key"))).unwrap_err();
        assert!(e.contains("veritysetup format"), "{e}");
        assert!(e.contains("device-does-not-exist"), "{e}");
        assert!(!sidecar(&image, "roothash").exists());
    }

    #[test]
    fn sign_requires_default_cert_and_key_when_omitted() {
        let tmp = Tmp::new("sign-nodefault");
        let bin = fake_bin(tmp.path(), &[]);
        let image = tmp.path().join("demo.raw");
        write(&image, "raw");
        let sysroot = tmp.path().join("root");
        let _env = EnvGuard::new(&bin, &sysroot);
        let e = sign(&image, None, None).unwrap_err();
        assert!(e.contains("no signing cert"), "{e}");
    }

    #[test]
    fn sign_rejects_non_raw_image() {
        let e = sign(
            Path::new("demo.txt"),
            Some(Path::new("c")),
            Some(Path::new("k")),
        )
        .unwrap_err();
        assert!(e.contains("expected a .raw image file"), "{e}");
    }

    // -- install_impl -------------------------------------------------------------

    fn sysext_script(merged_names: &str, refresh_ok: bool) -> String {
        let refresh = if refresh_ok {
            "exit 0".to_string()
        } else {
            "echo refresh-boom >&2; exit 1".to_string()
        };
        format!(
            "#!/bin/sh\ncase \"$1\" in\n  refresh) {refresh} ;;\n  status) printf 'usr {merged_names} 2024\\n' ;;\nesac\n"
        )
    }

    struct InstallFixture {
        _tmp: Tmp,
        sysroot: PathBuf,
        bin: PathBuf,
        image: PathBuf,
    }

    fn install_fixture(
        tag: &str,
        merged_line: &str,
        refresh_ok: bool,
        sign: bool,
    ) -> InstallFixture {
        let tmp = Tmp::new(tag);
        let sysroot = tmp.path().join("root");
        write_host_os(&sysroot);
        let json = dissect_script(&dissect_json(
            Some("demo"),
            Some("operator"),
            Some("45"),
            None,
        ));
        let sysext = sysext_script(merged_line, refresh_ok);
        let bin = fake_bin(
            tmp.path(),
            &[
                ("systemd-dissect", &json),
                ("systemd-sysext", &sysext),
                ("openssl", OPENSSL_OK),
            ],
        );
        if sign {
            write(&sysroot.join("etc/verity.d/trusted.crt"), "cert");
        }
        let image = tmp.path().join("demo.raw");
        write(&image, "rawcontent");
        if sign {
            add_sidecars(&image);
        }
        InstallFixture {
            _tmp: tmp,
            sysroot,
            bin,
            image,
        }
    }

    #[test]
    fn install_dry_run_writes_nothing_and_needs_no_root() {
        let f = install_fixture("inst-dry", "none", true, false);
        let _env = EnvGuard::new(&f.bin, &f.sysroot);
        install_impl(&f.image, false, true, 1000).unwrap();
        let dest = f.sysroot.join("var/lib/extensions/demo.raw");
        assert!(!dest.exists());
    }

    #[test]
    fn install_dry_run_refuses_already_installed() {
        let f = install_fixture("inst-dry-dup", "none", true, false);
        write(&f.sysroot.join("var/lib/extensions/demo.raw"), "old");
        let _env = EnvGuard::new(&f.bin, &f.sysroot);
        let e = install_impl(&f.image, false, true, 1000).unwrap_err();
        assert!(e.contains("already installed"), "{e}");
    }

    #[test]
    fn install_boot_mode_targets_run_dir() {
        let f = install_fixture("inst-boot", "none", true, false);
        // Present only under /var: a --boot dry-run must still succeed.
        write(&f.sysroot.join("var/lib/extensions/demo.raw"), "old");
        let _env = EnvGuard::new(&f.bin, &f.sysroot);
        install_impl(&f.image, true, true, 1000).unwrap();
        write(&f.sysroot.join("run/extensions/demo.raw"), "old");
        let e = install_impl(&f.image, true, true, 1000).unwrap_err();
        assert!(e.contains("already installed"), "{e}");
    }

    #[test]
    fn install_requires_root_when_not_dry_run() {
        let f = install_fixture("inst-noroot", "demo", true, false);
        let _env = EnvGuard::new(&f.bin, &f.sysroot);
        let e = install_impl(&f.image, false, false, 1000).unwrap_err();
        assert!(e.contains("must be run as root"), "{e}");
        assert!(!f.sysroot.join("var/lib/extensions/demo.raw").exists());
    }

    #[test]
    fn install_copies_raw_and_sidecars_when_merged() {
        let f = install_fixture("inst-ok", "demo", true, true);
        let _env = EnvGuard::new(&f.bin, &f.sysroot);
        install_impl(&f.image, false, false, 0).unwrap();
        let dir = f.sysroot.join("var/lib/extensions");
        assert_eq!(fs::read(dir.join("demo.raw")).unwrap(), b"rawcontent");
        for ext in ["verity", "roothash", "roothash.p7s"] {
            assert!(dir.join(format!("demo.{ext}")).exists(), "{ext}");
        }
        assert!(f.image.exists(), "source image stays in place");
    }

    #[test]
    fn install_rolls_back_when_not_merged() {
        let f = install_fixture("inst-nomerge", "none", true, false);
        let _env = EnvGuard::new(&f.bin, &f.sysroot);
        let e = install_impl(&f.image, false, false, 0).unwrap_err();
        assert!(e.contains("did not merge; rolled back"), "{e}");
        assert!(!f.sysroot.join("var/lib/extensions/demo.raw").exists());
    }

    #[test]
    fn install_rolls_back_when_refresh_fails() {
        let f = install_fixture("inst-refreshfail", "demo", false, false);
        let _env = EnvGuard::new(&f.bin, &f.sysroot);
        let e = install_impl(&f.image, false, false, 0).unwrap_err();
        assert!(e.contains("refresh failed; rolled back"), "{e}");
        assert!(e.contains("refresh-boom"), "{e}");
        assert!(!f.sysroot.join("var/lib/extensions/demo.raw").exists());
    }

    // -- remove_impl --------------------------------------------------------------

    struct RemoveFixture {
        _tmp: Tmp,
        sysroot: PathBuf,
        bin: PathBuf,
    }

    fn remove_fixture(tag: &str, merged_line: &str) -> RemoveFixture {
        let tmp = Tmp::new(tag);
        let sysroot = tmp.path().join("root");
        write_host_os(&sysroot);
        let sysext = sysext_script(merged_line, true);
        let bin = fake_bin(tmp.path(), &[("systemd-sysext", &sysext)]);
        write(&sysroot.join("var/lib/extensions/demo.raw"), "raw");
        for ext in ["verity", "roothash", "roothash.p7s"] {
            write(&sysroot.join(format!("var/lib/extensions/demo.{ext}")), "s");
        }
        RemoveFixture {
            _tmp: tmp,
            sysroot,
            bin,
        }
    }

    #[test]
    fn remove_dry_run_keeps_files_and_needs_no_root() {
        let f = remove_fixture("rm-dry", "none");
        let _env = EnvGuard::new(&f.bin, &f.sysroot);
        remove_impl("demo", false, true, 1000).unwrap();
        assert!(f.sysroot.join("var/lib/extensions/demo.raw").exists());
    }

    #[test]
    fn remove_rejects_invalid_name_and_missing_extension() {
        let f = remove_fixture("rm-missing", "none");
        let _env = EnvGuard::new(&f.bin, &f.sysroot);
        assert!(
            remove_impl("bad/name", false, true, 0)
                .unwrap_err()
                .contains("invalid extension name")
        );
        assert!(
            remove_impl("ghost", false, true, 0)
                .unwrap_err()
                .contains("not installed")
        );
        assert!(
            remove_impl("ghost", true, true, 0)
                .unwrap_err()
                .contains("run/extensions")
        );
    }

    #[test]
    fn remove_requires_root_when_not_dry_run() {
        let f = remove_fixture("rm-noroot", "none");
        let _env = EnvGuard::new(&f.bin, &f.sysroot);
        let e = remove_impl("demo", false, false, 1000).unwrap_err();
        assert!(e.contains("must be run as root"), "{e}");
        assert!(f.sysroot.join("var/lib/extensions/demo.raw").exists());
    }

    #[test]
    fn remove_deletes_raw_and_sidecars() {
        let f = remove_fixture("rm-ok", "none");
        let _env = EnvGuard::new(&f.bin, &f.sysroot);
        remove_impl("demo", false, false, 0).unwrap();
        let dir = f.sysroot.join("var/lib/extensions");
        assert!(!dir.join("demo.raw").exists());
        for ext in ["verity", "roothash", "roothash.p7s"] {
            assert!(!dir.join(format!("demo.{ext}")).exists(), "{ext}");
        }
    }

    #[test]
    fn remove_errors_when_still_merged_after_refresh() {
        let f = remove_fixture("rm-stillmerged", "demo");
        let _env = EnvGuard::new(&f.bin, &f.sysroot);
        let e = remove_impl("demo", false, false, 0).unwrap_err();
        assert!(e.contains("still merged"), "{e}");
    }

    // -- keygen_impl ----------------------------------------------------------------

    const OPENSSL_KEYGEN: &str = "#!/bin/sh\nkey=\"\"; out=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -keyout) key=\"$2\"; shift 2 ;;\n    -out) out=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nprintf 'keydata' > \"$key\"\nprintf 'certdata' > \"$out\"\n";

    #[test]
    fn keygen_requires_root() {
        let tmp = Tmp::new("keygen-noroot");
        let bin = fake_bin(tmp.path(), &[("openssl", OPENSSL_KEYGEN)]);
        let sysroot = tmp.path().join("root");
        let _env = EnvGuard::new(&bin, &sysroot);
        let e = keygen_impl(1000).unwrap_err();
        assert!(e.contains("must be run as root"), "{e}");
    }

    #[test]
    fn keygen_refuses_to_clobber_existing_key() {
        let tmp = Tmp::new("keygen-clobber");
        let bin = fake_bin(tmp.path(), &[("openssl", OPENSSL_KEYGEN)]);
        let sysroot = tmp.path().join("root");
        write(&sysroot.join("etc/extctl/sysext.key"), "existing");
        let _env = EnvGuard::new(&bin, &sysroot);
        let e = keygen_impl(0).unwrap_err();
        assert!(e.contains("already exists"), "{e}");
        assert_eq!(
            fs::read(sysroot.join("etc/extctl/sysext.key")).unwrap(),
            b"existing"
        );
    }

    #[test]
    fn keygen_generates_root_only_key_and_trusts_cert() {
        let tmp = Tmp::new("keygen-ok");
        let bin = fake_bin(tmp.path(), &[("openssl", OPENSSL_KEYGEN)]);
        let sysroot = tmp.path().join("root");
        let _env = EnvGuard::new(&bin, &sysroot);
        keygen_impl(0).unwrap();
        let key = sysroot.join("etc/extctl/sysext.key");
        let mode = fs::metadata(&key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let cert = fs::read(sysroot.join("etc/extctl/sysext.crt")).unwrap();
        let trust = fs::read(sysroot.join("etc/verity.d/sysext.crt")).unwrap();
        assert_eq!(cert, b"certdata");
        assert_eq!(trust, cert);
    }
    #[test]
    fn architecture_any_is_accepted() {
        let mut m = up_manifest(Some("fedora"), Some("44"), None);
        m.architecture = Some("_any".to_string());
        let h = up_host("fedora", None, Some("44"), None);
        assert_eq!(metadata_problem(&m, &h), None);
    }

    #[test]
    fn architecture_mismatch_is_reported() {
        // Pick an architecture that can't match our real host: if the host
        // reports x86-64, claim arm64, and vice versa.
        let fake = if host_architecture().as_deref() == Some("arm64") {
            "x86-64"
        } else {
            "arm64"
        };
        let mut m = up_manifest(Some("fedora"), Some("44"), None);
        m.architecture = Some(fake.to_string());
        let h = up_host("fedora", None, Some("44"), None);
        let p = metadata_problem(&m, &h).unwrap();
        assert!(p.contains("ARCHITECTURE="), "{p}");
    }

    #[test]
    fn architecture_mapping_matches_systemd_strings() {
        assert_eq!(machine_to_systemd_arch("x86_64"), Some("x86-64"));
        assert_eq!(machine_to_systemd_arch("aarch64"), Some("arm64"));
        assert_eq!(machine_to_systemd_arch("armv7l"), Some("arm"));
        assert_eq!(machine_to_systemd_arch("ppc64le"), Some("ppc64-le"));
        assert_eq!(machine_to_systemd_arch("s390x"), Some("s390x"));
        assert_eq!(machine_to_systemd_arch("made-up"), None);
    }
}
