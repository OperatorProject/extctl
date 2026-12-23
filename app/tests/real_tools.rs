// SPDX-License-Identifier: GPL-3.0-or-later

//! Unprivileged real-tools harness (default suite).
//!
//! Unlike `tests/cli.rs`, which fakes the external tools on PATH, these
//! tests use the REAL `mkfs.erofs`, `veritysetup`, `openssl`,
//! `systemd-dissect` and `systemd-sysext` found on this host, as a
//! regular unprivileged user: tempdirs and a fixture `EXTCTL_SYSROOT`
//! only, no network, no root, no writes to host `/etc`,
//! `/var/lib/extensions` or `/usr`, and no real sysext merge
//! (`systemd-sysext refresh`/`unmerge` unprivileged refuse; that
//! refusal itself is asserted here).
//!
//! Skip policy: a test whose required tool is absent prints
//! `SKIP ...: missing tool <name>` and returns. It never stubs the
//! tool back into a fake pass. The privileged merge tier lives in
//! `tests/privileged.rs` (opt-in, `#[ignore]`).
//!
//! `systemd-dissect --json=short` needs loop-device / user-namespace
//! access that uid 1000 does not have on every host (here it fails
//! with "Failed to allocate user namespace with 64K users"). The
//! `verify` assertions therefore probe dissect first: if the probe
//! shows the host cannot dissect unprivileged, the test prints a
//! loud SKIP naming that reason and skips only the extctl-verify
//! assertions. Signature checks are additionally verified
//! independently with real `openssl`, which needs no loop device.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

unsafe extern "C" {
    fn geteuid() -> u32;
}

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { geteuid() }
}

static CTR: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    work: PathBuf,
    sysroot: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let n = CTR.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("extctl-real-{}-{tag}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let work = root.join("work");
        let sysroot = root.join("sysroot");
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&sysroot).unwrap();
        let f = Self {
            root,
            work,
            sysroot,
        };
        f.host("operator", "45", None);
        f
    }

    fn host(&self, id: &str, version_id: &str, level: Option<&str>) {
        let mut text = format!("ID={id}\nVERSION_ID={version_id}\n");
        if let Some(level) = level {
            text.push_str(&format!("SYSEXT_LEVEL={level}\n"));
        }
        write(&self.sysroot.join("usr/lib/os-release"), &text);
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_in(&self.work, "PATH", "/usr/bin:/bin", args)
    }

    fn run_in(&self, dir: &Path, path_key: &str, path_val: &str, args: &[&str]) -> Output {
        let _ = path_key;
        Command::new(env!("CARGO_BIN_EXE_extctl"))
            .args(args)
            .current_dir(dir)
            .env_remove("LD_LIBRARY_PATH")
            .env("EXTCTL_SYSROOT", &self.sysroot)
            .env("PATH", path_val)
            .output()
            .expect("spawning extctl")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Restore writability first: a test may chmod a dir read-only.
        let _ = Command::new("chmod")
            .args(["-R", "u+w", &self.root.to_string_lossy()])
            .output();
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn assert_ok(out: &Output) {
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout: {}\nstderr: {}",
        out.status,
        stdout(out),
        stderr(out)
    );
}

fn assert_fails_with(out: &Output, needle: &str) {
    assert!(
        !out.status.success(),
        "expected failure containing {needle:?}\nstdout: {}\nstderr: {}",
        stdout(out),
        stderr(out)
    );
    assert!(
        stderr(out).contains(needle),
        "stderr should contain {needle:?}, got: {}",
        stderr(out)
    );
}

fn find_tool(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && meta.permissions().mode() & 0o111 != 0
        {
            return Some(candidate);
        }
    }
    None
}

/// Loud skip: returns true when a required tool is missing.
fn skip_if_missing(tools: &[&str]) -> bool {
    let missing: Vec<&str> = tools
        .iter()
        .copied()
        .filter(|t| find_tool(t).is_none())
        .collect();
    if missing.is_empty() {
        false
    } else {
        eprintln!(
            "SKIP: missing tool {} (real-tools test not run; not stubbed)",
            missing.join(", ")
        );
        true
    }
}

fn run_tool(tool: &Path, args: &[&str], dir: &Path) -> Output {
    Command::new(tool)
        .args(args)
        .current_dir(dir)
        .env_remove("LD_LIBRARY_PATH")
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap_or_else(|e| panic!("spawning {}: {e}", tool.display()))
}

/// Real `openssl req` keygen into `cert`/`key` paths.
fn openssl_keygen(cert: &Path, key: &Path) {
    for p in [cert, key] {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
    }
    let openssl = find_tool("openssl").expect("openssl present (checked by caller)");
    let out = run_tool(
        &openssl,
        &[
            "req",
            "-new",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            &key.to_string_lossy(),
            "-out",
            &cert.to_string_lossy(),
            "-nodes",
            "-days",
            "3650",
            "-subj",
            "/CN=extctl sysext signing key",
        ],
        Path::new("/tmp"),
    );
    assert_ok(&out);
}

/// Keygen into the fixture sysroot (`/etc/extctl` + trust store), exactly
/// where `keygen_impl` would put them, using real openssl.
fn sysroot_key(f: &Fixture) -> (PathBuf, PathBuf) {
    let cert = f.sysroot.join("etc/extctl/sysext.crt");
    let key = f.sysroot.join("etc/extctl/sysext.key");
    openssl_keygen(&cert, &key);
    let trust = f.sysroot.join("etc/verity.d/sysext.crt");
    if let Some(parent) = trust.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::copy(&cert, &trust).unwrap();
    (cert, key)
}

fn sidecar(image: &Path, ext: &str) -> PathBuf {
    let mut p = image.as_os_str().to_owned();
    p.push(format!(".{ext}"));
    PathBuf::from(p)
}

/// Build `<name>.raw` with real mkfs.erofs from a hand-written tree.
fn build_manual(f: &Fixture, name: &str, manifest: &str) -> PathBuf {
    let mkfs = find_tool("mkfs.erofs").expect("mkfs.erofs present (checked by caller)");
    let tree = f.work.join(format!("{name}-tree"));
    let _ = fs::remove_dir_all(&tree);
    write(
        &tree.join(format!(
            "usr/lib/extension-release.d/extension-release.{name}"
        )),
        manifest,
    );
    let script = tree.join(format!("usr/bin/{name}"));
    write(&script, "#!/bin/sh\necho smoke\n");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let image = f.work.join(format!("{name}.raw"));
    let out = run_tool(
        &mkfs,
        &[
            "-L",
            name,
            &image.to_string_lossy(),
            &tree.to_string_lossy(),
        ],
        &f.work,
    );
    assert_ok(&out);
    image
}

fn sign_default(f: &Fixture, image_name: &str) {
    let out = f.run(&["sign", image_name]);
    assert_ok(&out);
}

/// Independent real-openssl verification of a signed image.
fn independent_verify(image: &Path, cert: &Path) -> Output {
    let openssl = find_tool("openssl").expect("openssl present (checked by caller)");
    run_tool(
        &openssl,
        &[
            "smime",
            "-verify",
            "-inform",
            "DER",
            "-in",
            &sidecar(image, "roothash.p7s").to_string_lossy(),
            "-content",
            &sidecar(image, "roothash").to_string_lossy(),
            "-CAfile",
            &cert.to_string_lossy(),
        ],
        Path::new("/tmp"),
    )
}

/// Why real `systemd-dissect --json=short` may be unusable unprivileged
/// on this host. Empty means the probe succeeded.
fn dissect_probe(image: &Path) -> Result<String, String> {
    let dissect = find_tool("systemd-dissect").expect("systemd-dissect present");
    let out = run_tool(
        &dissect,
        &["--json=short", &image.to_string_lossy()],
        Path::new("/tmp"),
    );
    if out.status.success() {
        Ok(stdout(&out))
    } else {
        Err(stderr(&out))
    }
}

fn dissect_blocked_reason(cause: &str) -> bool {
    [
        "Failed to allocate user namespace",
        "Failed to set up loopback",
        "Failed to create loopback",
        "loopback device",
        "io.systemd.NamespaceResource",
        "systemd-mountfsd",
        "Lacking permissions",
        "/dev/loop-control",
    ]
    .iter()
    .any(|m| cause.contains(m))
}

/// Returns Some(blocked_reason) if dissect cannot run here, else None.
fn probe_blocked(image: &Path) -> Option<String> {
    match dissect_probe(image) {
        Ok(_) => None,
        Err(e) if dissect_blocked_reason(&e) => Some(e.trim().to_string()),
        Err(_) => None,
    }
}

fn matching_manifest(name: &str) -> String {
    format!("EXTENSION={name}\nID=operator\nVERSION_ID=45\n")
}

// -- lifecycle ----------------------------------------------------------------

#[test]
fn real_init_build_sign_verify_lifecycle() {
    if skip_if_missing(&["mkfs.erofs", "veritysetup", "openssl", "systemd-dissect"]) {
        return;
    }
    let f = Fixture::new("lifecycle");
    let out = f.run(&["init", "demo"]);
    assert_ok(&out);
    let script = f.work.join("demo/usr/bin/demo");
    write(&script, "#!/bin/sh\necho smoke\n");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let out = f.run(&["build", "demo"]);
    assert_ok(&out);
    assert!(stdout(&out).contains("Built demo.raw"), "{}", stdout(&out));
    let image = f.work.join("demo.raw");
    let bytes = fs::read(&image).unwrap();
    // erofs superblock magic, little-endian 0xE0F5E1E2 at offset 1024.
    assert_eq!(&bytes[1024..1028], &[0xe2, 0xe1, 0xf5, 0xe0]);

    if let Some(dump) = find_tool("dump.erofs") {
        let out = run_tool(&dump, &["-s", &image.to_string_lossy()], &f.work);
        assert_ok(&out);
        assert!(stdout(&out).contains("0xE0F5E1E2"), "{}", stdout(&out));
    }
    if let Some(fsck) = find_tool("fsck.erofs") {
        let extracted = f.work.join("extracted");
        fs::create_dir_all(&extracted).unwrap();
        let out = run_tool(
            &fsck,
            &[
                &format!("--extract={}", extracted.display()),
                &image.to_string_lossy(),
            ],
            &f.work,
        );
        assert_ok(&out);
        let manifest = fs::read_to_string(
            extracted.join("usr/lib/extension-release.d/extension-release.demo"),
        )
        .unwrap();
        assert_eq!(manifest, "EXTENSION=demo\nID=operator\nVERSION_ID=45\n");
        assert!(extracted.join("usr/bin/demo").exists());
    }

    let (cert, _key) = sysroot_key(&f);
    sign_default(&f, "demo.raw");
    let roothash = fs::read(sidecar(&image, "roothash")).unwrap();
    assert_eq!(roothash.len(), 64);
    assert!(roothash.iter().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(roothash.last(), Some(&b'\n'));
    assert!(fs::metadata(sidecar(&image, "verity")).unwrap().len() > 0);
    assert!(fs::metadata(sidecar(&image, "roothash.p7s")).unwrap().len() > 0);
    // The signature must verify with real openssl, independently of extctl.
    assert_ok(&independent_verify(&image, &cert));

    match probe_blocked(&image) {
        Some(reason) => eprintln!(
            "SKIP extctl verify assertions: systemd-dissect unusable unprivileged here: {reason}"
        ),
        None => {
            let out = f.run(&["verify", "demo.raw"]);
            assert_ok(&out);
            assert!(
                stdout(&out).contains("OK: demo is a valid"),
                "{}",
                stdout(&out)
            );
        }
    }
}

#[test]
fn real_verify_rejects_id_and_version_mismatch() {
    if skip_if_missing(&["mkfs.erofs", "veritysetup", "openssl", "systemd-dissect"]) {
        return;
    }
    let f = Fixture::new("mismatch");
    sysroot_key(&f);

    let cases: Vec<(&str, &str, Option<&str>, &str)> = vec![
        (
            "badid",
            "EXTENSION=badid\nID=fedora\nVERSION_ID=45\n",
            None,
            "ID='fedora' does not match host 'operator'",
        ),
        (
            "badver",
            "EXTENSION=badver\nID=operator\nVERSION_ID=99\n",
            None,
            "VERSION_ID='99' does not match host '45' (set SYSEXT_LEVEL to bypass)",
        ),
    ];
    for (name, manifest, _level, needle) in &cases {
        let image = build_manual(&f, name, manifest);
        sign_default(&f, &format!("{name}.raw"));
        match probe_blocked(&image) {
            Some(reason) => eprintln!(
                "SKIP verify mismatch for {name}: systemd-dissect unusable unprivileged here: {reason}"
            ),
            None => assert_fails_with(&f.run(&["verify", &format!("{name}.raw")]), needle),
        }
    }

    // A matching host SYSEXT_LEVEL bypasses the VERSION_ID check.
    // Upstream semantics: the bypass only applies when both host and
    // extension declare the same level.
    f.host("operator", "45", Some("2"));
    let image = build_manual(
        &f,
        "levelok",
        "EXTENSION=levelok\nID=operator\nVERSION_ID=99\nSYSEXT_LEVEL=2\n",
    );
    sign_default(&f, "levelok.raw");
    if let Some(reason) = probe_blocked(&image) {
        eprintln!(
            "SKIP verify SYSEXT_LEVEL bypass: systemd-dissect unusable unprivileged here: {reason}"
        );
    } else {
        assert_ok(&f.run(&["verify", "levelok.raw"]));
    }
}

#[test]
fn real_verify_signature_failures() {
    if skip_if_missing(&["mkfs.erofs", "veritysetup", "openssl", "systemd-dissect"]) {
        return;
    }
    let f = Fixture::new("sigfail");
    let (cert, _key) = sysroot_key(&f);
    let image = build_manual(&f, "demo", &matching_manifest("demo"));
    sign_default(&f, "demo.raw");
    let blocked = probe_blocked(&image);
    if let Some(reason) = &blocked {
        eprintln!("SKIP extctl verify signature assertions (dissect blocked): {reason}");
    }
    let verify = |f: &Fixture| f.run(&["verify", "demo.raw"]);

    // Missing trust cert: signed, but nothing to verify against.
    let trust = f.sysroot.join("etc/verity.d/sysext.crt");
    let trust_bytes = fs::read(&trust).unwrap();
    fs::remove_file(&trust).unwrap();
    if blocked.is_none() {
        assert_fails_with(&verify(&f), "no verity.d trust certs");
    }
    fs::write(&trust, &trust_bytes).unwrap();

    // Partial sidecars: exactly one missing is refused.
    let verity = sidecar(&image, "verity");
    let verity_bytes = fs::read(&verity).unwrap();
    fs::remove_file(&verity).unwrap();
    if blocked.is_none() {
        assert_fails_with(&verify(&f), "has signature sidecars but");
    }
    fs::write(&verity, &verity_bytes).unwrap();

    // Bad signature: real openssl refuses, and extctl verify must too.
    let sig = sidecar(&image, "roothash.p7s");
    let sig_bytes = fs::read(&sig).unwrap();
    fs::write(&sig, "garbage-not-a-signature").unwrap();
    assert!(!independent_verify(&image, &cert).status.success());
    if blocked.is_none() {
        assert_fails_with(&verify(&f), "signature verification failed");
    }
    fs::write(&sig, &sig_bytes).unwrap();
    assert_ok(&independent_verify(&image, &cert));
}

#[test]
fn real_ls_status_name_from_filename() {
    if skip_if_missing(&["mkfs.erofs", "systemd-dissect", "systemd-sysext"]) {
        return;
    }
    let f = Fixture::new("filename");
    let image = build_manual(&f, "demo", &matching_manifest("demo"));
    let installed = f.sysroot.join("var/lib/extensions/wrong.raw");
    if let Some(parent) = installed.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::copy(&image, &installed).unwrap();
    if let Some(reason) = probe_blocked(&installed) {
        eprintln!(
            "SKIP ls/status filename-derived name: systemd-dissect unusable unprivileged here: {reason}"
        );
        return;
    }
    // Upstream derives the extension name from the filename and ignores
    // EXTENSION=, so wrong.raw is simply "wrong": metadata matches the
    // host and there is no filename-mismatch case, only not-merged.
    let out = f.run(&["ls"]);
    assert_ok(&out);
    let text = stdout(&out);
    assert!(
        text.contains("wrong") && text.contains("not merged"),
        "{text}"
    );
    assert!(!text.contains("filename != NAME"), "{text}");
    let out = f.run(&["status"]);
    assert_ok(&out);
    let text = stdout(&out);
    assert!(text.contains("wrong.raw  NOT merged:"), "{text}");
    assert!(
        text.contains("not merged (see systemd-sysext status)"),
        "{text}"
    );
    assert!(!text.contains("NAME 'demo'"), "{text}");
}

#[test]
fn real_sysext_status_and_privilege_refusals() {
    if skip_if_missing(&["systemd-sysext"]) {
        return;
    }
    let f = Fixture::new("sysext-status");
    let out = f.run(&["ls"]);
    assert_ok(&out);
    assert!(
        stdout(&out).contains("(no extensions installed)"),
        "{}",
        stdout(&out)
    );
    assert_ok(&f.run(&["status"]));
    if euid() != 0 {
        // Real systemd-sysext refuses refresh/unmerge unprivileged; extctl
        // must surface that refusal instead of masking it.
        assert_fails_with(&f.run(&["refresh"]), "Need to be privileged");
        assert_fails_with(&f.run(&["unmerge"]), "Need to be privileged");
    } else {
        eprintln!("SKIP refresh/unmerge privilege refusal: running as root");
    }
}

// -- adversarial, as a regular user would hit it -------------------------------

#[test]
fn real_adversarial_names() {
    if skip_if_missing(&["mkfs.erofs", "veritysetup", "openssl"]) {
        return;
    }
    let f = Fixture::new("adv-names");
    // Doubled .raw suffix is part of the name (regression: sign printed
    // "Signed demo:" for demo.raw.raw).
    assert_ok(&f.run(&["init", "demo.raw"]));
    write(
        &f.work.join("demo.raw/usr/bin/demo.raw"),
        "#!/bin/sh\necho x\n",
    );
    assert_ok(&f.run(&["build", "demo.raw"]));
    assert!(f.work.join("demo.raw.raw").exists());
    let cert = f.work.join("sign.crt");
    let key = f.work.join("sign.key");
    openssl_keygen(&cert, &key);
    let out = f.run(&[
        "sign",
        "demo.raw.raw",
        "--cert",
        cert.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
    ]);
    assert_ok(&out);
    assert!(
        stdout(&out).contains("Signed demo.raw:"),
        "{}",
        stdout(&out)
    );
    assert!(f.work.join("demo.raw.raw.roothash").exists());

    // Trailing-dot name builds demo..raw.
    assert_ok(&f.run(&["init", "demo."]));
    assert_ok(&f.run(&["build", "demo."]));
    assert!(f.work.join("demo..raw").exists());

    // Dot names are refused because the directory already exists.
    assert_fails_with(&f.run(&["init", ".."]), "already exists");
    assert_fails_with(&f.run(&["init", "."]), "already exists");
    assert_fails_with(&f.run(&["init", "bad/name"]), "invalid extension name");

    // Leading-dash name needs `--` (clap), then inits fine.
    assert_ok(&f.run(&["init", "--", "-x"]));
    assert!(
        f.work
            .join("-x/usr/lib/extension-release.d/extension-release.-x")
            .exists()
    );
}

#[test]
fn real_missing_tools_on_path() {
    if skip_if_missing(&["mkfs.erofs", "openssl"]) {
        return;
    }
    let f = Fixture::new("missing-tools");
    assert_ok(&f.run(&["init", "demo"]));
    let empty = f.work.join("empty-bin");
    fs::create_dir_all(&empty).unwrap();
    let run_empty = |args: &[&str]| f.run_in(&f.work, "PATH", &empty.to_string_lossy(), args);
    // Build must be exercised before any demo.raw exists, or extctl
    // (correctly) refuses on the pre-existing output before spawning.
    assert_fails_with(&run_empty(&["build", "demo"]), "spawning mkfs.erofs");
    let image = f.work.join("demo.raw");
    write(&image, "not-an-erofs");
    write(&f.work.join("c.crt"), "cert");
    write(&f.work.join("k.key"), "key");
    assert_fails_with(
        &run_empty(&["sign", "demo.raw", "--cert", "c.crt", "--key", "k.key"]),
        "spawning veritysetup",
    );
    if find_tool("systemd-dissect").is_some() {
        assert_fails_with(
            &run_empty(&["verify", "demo.raw"]),
            "spawning systemd-dissect",
        );
    } else {
        eprintln!("SKIP verify missing-tool case: systemd-dissect absent on this host");
    }
    if find_tool("systemd-sysext").is_some() {
        assert_fails_with(&run_empty(&["refresh"]), "spawning systemd-sysext");
    } else {
        eprintln!("SKIP refresh missing-tool case: systemd-sysext absent on this host");
    }
}

#[test]
fn real_readonly_preexisting_and_wrong_cwd() {
    if skip_if_missing(&["mkfs.erofs", "veritysetup", "openssl"]) {
        return;
    }
    let f = Fixture::new("readonly");
    fs::set_permissions(&f.work, fs::Permissions::from_mode(0o500)).unwrap();
    let out = f.run(&["init", "demo"]);
    fs::set_permissions(&f.work, fs::Permissions::from_mode(0o700)).unwrap();
    assert_fails_with(&out, "Permission denied");

    assert_ok(&f.run(&["init", "demo"]));
    assert_ok(&f.run(&["build", "demo"]));
    assert_fails_with(&f.run(&["build", "demo"]), "demo.raw already exists");

    let elsewhere = f.work.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    let out = f.run_in(&elsewhere, "PATH", "/usr/bin:/bin", &["build", "demo"]);
    assert_fails_with(&out, "no extension tree 'demo'");

    // Signing a missing image surfaces real veritysetup's stderr (regression).
    write(&f.work.join("c.crt"), "cert");
    write(&f.work.join("k.key"), "key");
    let out = f.run(&["sign", "ghost.raw", "--cert", "c.crt", "--key", "k.key"]);
    assert_fails_with(&out, "veritysetup format");
    assert!(stderr(&out).contains("does not exist"), "{}", stderr(&out));
    assert!(!f.work.join("ghost.raw.roothash").exists());
}
