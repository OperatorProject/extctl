// SPDX-License-Identifier: GPL-3.0-or-later

//! End-to-end CLI tests: spawn the real `extctl` binary against a fixture
//! sysroot (`EXTCTL_SYSROOT`) and PATH fakes for `mkfs.erofs`,
//! `veritysetup`, `openssl`, `systemd-dissect` and `systemd-sysext`.
//!
//! Hermetic by construction: no network, no root, no real
//! `/etc` or `/var/lib/extensions` writes, no real sysext merge.
//! The only privileged paths (install/remove/keygen without `--dry-run`)
//! are exercised at the `*_impl(euid)` level in lib unit tests; here the
//! binary runs unprivileged, so non-dry-run variants assert the
//! "must be run as root" refusal (when the test runner is not root).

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
    bin: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let n = CTR.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("extctl-cli-{}-{tag}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let work = root.join("work");
        let sysroot = root.join("sysroot");
        let bin = root.join("bin");
        for d in [&work, &sysroot, &bin] {
            fs::create_dir_all(d).unwrap();
        }
        let f = Self {
            root,
            work,
            sysroot,
            bin,
        };
        f.host(None);
        f
    }

    fn host(&self, sysext_level: Option<&str>) {
        let mut text = "ID=operator\nVERSION_ID=45\n".to_string();
        if let Some(level) = sysext_level {
            text.push_str(&format!("SYSEXT_LEVEL={level}\n"));
        }
        write(&self.sysroot.join("usr/lib/os-release"), &text);
    }

    fn fake(&self, name: &str, script: &str) {
        let p = self.bin.join(name);
        write(&p, script);
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_in(&self.work, args)
    }

    fn run_in(&self, dir: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_extctl"))
            .args(args)
            .current_dir(dir)
            .env("EXTCTL_SYSROOT", &self.sysroot)
            .env("PATH", format!("{}:/usr/bin:/bin", self.bin.display()))
            .output()
            .expect("spawning extctl")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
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

/// `systemd-dissect --json=short` payload for one manifest.
fn release_json(
    name: Option<&str>,
    id: Option<&str>,
    version_id: Option<&str>,
    level: Option<&str>,
) -> String {
    let mut entries: Vec<String> = Vec::new();
    if let Some(v) = name {
        entries.push(format!("\"EXTENSION={v}\""));
    }
    if let Some(v) = id {
        entries.push(format!("\"ID={v}\""));
    }
    if let Some(v) = version_id {
        entries.push(format!("\"VERSION_ID={v}\""));
    }
    if let Some(v) = level {
        entries.push(format!("\"SYSEXT_LEVEL={v}\""));
    }
    format!(
        "{{\"sysextRelease\":[{}],\"useSystemExtension\":true}}",
        entries.join(",")
    )
}

fn matching_json(name: &str) -> String {
    release_json(Some(name), Some("operator"), Some("45"), None)
}

/// Dissect fake dispatching on the image basename (`$2`).
/// A value of `"__FAIL__"` makes that image fail to dissect.
fn dissect_script(map: &[(&str, &str)], default: &str) -> String {
    let mut s = String::from("#!/bin/sh\ncase \"$2\" in\n");
    for (pattern, value) in map {
        if *value == "__FAIL__" {
            s.push_str(&format!(
                "  *{pattern}*) echo dissect-boom >&2; exit 1 ;;\n"
            ));
        } else {
            s.push_str(&format!("  *{pattern}*) printf '%s' '{value}' ;;\n"));
        }
    }
    if default == "__FAIL__" {
        s.push_str("  *) echo dissect-boom >&2; exit 1 ;;\n");
    } else {
        s.push_str(&format!("  *) printf '%s' '{default}' ;;\n"));
    }
    s.push_str("esac\n");
    s
}

fn sysext_script(merged_line: &str, refresh_exit: i32) -> String {
    let refresh = if refresh_exit == 0 {
        "exit 0".to_string()
    } else {
        "echo refresh-boom >&2; exit 1".to_string()
    };
    format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"${{0%/*}}/sysext.log\"\ncase \"$1\" in\n  refresh) {refresh} ;;\n  unmerge) exit 0 ;;\n  status) printf 'usr {merged_line} 2024-01-01\\n' ;;\nesac\n"
    )
}

const MKFS_FAKE: &str =
    "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"${0%/*}/mkfs.log\"\nprintf 'fake-erofs' > \"$3\"\n";

fn openssl_script(verify_ok: bool) -> String {
    let verify = if verify_ok {
        "printf 'Verification successful\\n'; exit 0"
    } else {
        "echo bad-signature >&2; exit 9"
    };
    format!(
        "#!/bin/sh\nif [ \"$1\" = \"req\" ]; then\n  key=\"\"; out=\"\"\n  while [ $# -gt 0 ]; do\n    case \"$1\" in\n      -keyout) key=\"$2\"; shift 2 ;;\n      -out) out=\"$2\"; shift 2 ;;\n      *) shift ;;\n    esac\n  done\n  printf 'keydata' > \"$key\"\n  printf 'certdata' > \"$out\"\n  exit 0\nfi\ncase \"$2\" in\n  -sign)\n    out=\"\"\n    while [ $# -gt 0 ]; do\n      if [ \"$1\" = \"-out\" ]; then out=\"$2\"; shift 2; else shift; fi\n    done\n    printf 'fake-sig' > \"$out\"\n    ;;\n  -verify) {verify} ;;\nesac\n"
    )
}

fn veritysetup_script(hash: &str) -> String {
    format!("#!/bin/sh\nprintf 'veritydata' > \"$3\"\nprintf 'Root hash: {hash}\\n'\n")
}

fn good_hash() -> String {
    "cd".repeat(32)
}

fn image(f: &Fixture, name: &str) -> PathBuf {
    let p = f.work.join(format!("{name}.raw"));
    write(&p, "rawcontent");
    p
}

fn installed(f: &Fixture, rel: &str) -> PathBuf {
    f.sysroot.join("var/lib/extensions").join(rel)
}

// -- CLI surface ------------------------------------------------------------

#[test]
fn help_lists_subcommands_and_no_args_fails() {
    let f = Fixture::new("help");
    let out = f.run(&["--help"]);
    assert_ok(&out);
    for sub in [
        "init", "build", "keygen", "sign", "verify", "install", "ls", "remove", "status", "doctor",
        "refresh", "unmerge",
    ] {
        assert!(stdout(&out).contains(sub), "help should list {sub}");
    }
    let out = f.run(&[]);
    assert!(!out.status.success());
}

#[test]
fn keygen_without_root_is_refused() {
    if euid() == 0 {
        return; // impl-level coverage lives in lib unit tests
    }
    let f = Fixture::new("keygen-noroot");
    f.fake("openssl", &openssl_script(true));
    let out = f.run(&["keygen"]);
    assert_fails_with(&out, "must be run as root");
    assert!(!f.sysroot.join("etc/extctl/sysext.key").exists());
}

#[test]
fn refresh_and_unmerge_delegate_to_systemd_sysext() {
    let f = Fixture::new("refresh");
    f.fake("systemd-sysext", &sysext_script("none", 0));
    assert_ok(&f.run(&["refresh"]));
    assert_ok(&f.run(&["unmerge"]));
    let log = fs::read_to_string(f.bin.join("sysext.log")).unwrap();
    assert!(log.contains("refresh"), "{log}");
    assert!(log.contains("unmerge"), "{log}");

    f.fake("systemd-sysext", &sysext_script("none", 1));
    let out = f.run(&["refresh"]);
    assert_fails_with(&out, "systemd-sysext refresh failed: refresh-boom");
}

// -- init / build -------------------------------------------------------------

#[test]
fn init_derives_manifest_from_host_os_release() {
    let f = Fixture::new("init-level");
    f.host(Some("1"));
    let out = f.run(&["init", "smoke-ext"]);
    assert_ok(&out);
    assert!(stdout(&out).contains("Created smoke-ext/"));
    let manifest = f
        .work
        .join("smoke-ext/usr/lib/extension-release.d/extension-release.smoke-ext");
    assert_eq!(
        fs::read_to_string(&manifest).unwrap(),
        "EXTENSION=smoke-ext\nID=operator\nVERSION_ID=45\nSYSEXT_LEVEL=1\n"
    );
    assert!(f.work.join("smoke-ext/usr/bin").is_dir());
}

#[test]
fn init_omits_sysext_level_when_host_does_not_set_it() {
    let f = Fixture::new("init-nolevel");
    assert_ok(&f.run(&["init", "plain"]));
    let manifest = fs::read_to_string(
        f.work
            .join("plain/usr/lib/extension-release.d/extension-release.plain"),
    )
    .unwrap();
    assert_eq!(manifest, "EXTENSION=plain\nID=operator\nVERSION_ID=45\n");
}

#[test]
fn init_rejects_invalid_names_and_existing_directory() {
    let f = Fixture::new("init-bad");
    assert_fails_with(&f.run(&["init", "bad/name"]), "invalid extension name");
    assert_fails_with(&f.run(&["init", "bad name"]), "invalid extension name");
    assert_ok(&f.run(&["init", "dup"]));
    assert_fails_with(&f.run(&["init", "dup"]), "already exists");
}

#[test]
fn build_packages_tree_via_mkfs_erofs() {
    let f = Fixture::new("build-ok");
    f.fake("mkfs.erofs", MKFS_FAKE);
    assert_ok(&f.run(&["init", "smoke-pkg"]));
    let out = f.run(&["build", "smoke-pkg"]);
    assert_ok(&out);
    assert!(stdout(&out).contains("Built smoke-pkg.raw"));
    assert_eq!(
        fs::read(f.work.join("smoke-pkg.raw")).unwrap(),
        b"fake-erofs"
    );
    let log = fs::read_to_string(f.bin.join("mkfs.log")).unwrap();
    assert!(
        log.contains("-L\nsmoke-pkg\nsmoke-pkg.raw\nsmoke-pkg"),
        "{log}"
    );
}

#[test]
fn build_requires_tree_manifest_and_fresh_output() {
    let f = Fixture::new("build-errs");
    f.fake("mkfs.erofs", MKFS_FAKE);
    assert_fails_with(&f.run(&["build", "ghost"]), "no extension tree 'ghost'");
    assert_fails_with(&f.run(&["build", "bad/name"]), "invalid extension name");

    fs::create_dir_all(f.work.join("bare/usr/lib/extension-release.d")).unwrap();
    assert_fails_with(
        &f.run(&["build", "bare"]),
        "missing; run 'extctl init bare'",
    );

    assert_ok(&f.run(&["init", "once"]));
    assert_ok(&f.run(&["build", "once"]));
    assert_fails_with(&f.run(&["build", "once"]), "once.raw already exists");
}

// -- sign ---------------------------------------------------------------------

#[test]
fn sign_writes_byte_exact_sidecars_with_explicit_cert_and_key() {
    let f = Fixture::new("sign-flags");
    let hash = good_hash();
    f.fake("veritysetup", &veritysetup_script(&hash));
    f.fake("openssl", &openssl_script(true));
    let img = image(&f, "demo");
    write(&f.work.join("my.crt"), "cert");
    write(&f.work.join("my.key"), "key");
    let out = f.run(&[
        "sign",
        img.to_str().unwrap(),
        "--cert",
        "my.crt",
        "--key",
        "my.key",
    ]);
    assert_ok(&out);
    assert!(stdout(&out).contains("Signed demo"));
    let roothash = fs::read(f.work.join("demo.raw.roothash")).unwrap();
    assert_eq!(roothash.len(), 64);
    assert_eq!(roothash, hash.as_bytes());
    assert!(!roothash.ends_with(b"\n"));
    assert_eq!(
        fs::read(f.work.join("demo.raw.verity")).unwrap(),
        b"veritydata"
    );
    assert_eq!(
        fs::read(f.work.join("demo.raw.roothash.p7s")).unwrap(),
        b"fake-sig"
    );
}

#[test]
fn sign_defaults_to_keygen_pair_under_sysroot() {
    let f = Fixture::new("sign-default");
    f.fake("veritysetup", &veritysetup_script(&good_hash()));
    f.fake("openssl", &openssl_script(true));
    image(&f, "demo");
    let out = f.run(&["sign", "demo.raw"]);
    assert_fails_with(&out, "no signing cert");

    write(&f.sysroot.join("etc/extctl/sysext.crt"), "cert");
    write(&f.sysroot.join("etc/extctl/sysext.key"), "key");
    assert_ok(&f.run(&["sign", "demo.raw"]));
    assert!(f.work.join("demo.raw.roothash").exists());
}

#[test]
fn sign_rejects_bad_root_hash_and_non_raw_image() {
    let f = Fixture::new("sign-badhash");
    f.fake("veritysetup", &veritysetup_script("abc123"));
    f.fake("openssl", &openssl_script(true));
    image(&f, "demo");
    let out = f.run(&["sign", "demo.raw", "--cert", "c", "--key", "k"]);
    assert_fails_with(&out, "unexpected root hash 'abc123'");
    assert!(!f.work.join("demo.raw.roothash").exists());

    let out = f.run(&["sign", "demo.txt", "--cert", "c", "--key", "k"]);
    assert_fails_with(&out, "expected a .raw image file");
}

// -- verify -------------------------------------------------------------------

fn verify_fixture(tag: &str, json: &str) -> (Fixture, PathBuf) {
    let f = Fixture::new(tag);
    f.fake("systemd-dissect", &dissect_script(&[], json));
    f.fake("openssl", &openssl_script(true));
    let img = image(&f, "demo");
    (f, img)
}

#[test]
fn verify_accepts_unsigned_and_any_id_with_sysext_level() {
    let (f, img) = verify_fixture("verify-unsigned", &matching_json("demo"));
    let out = f.run(&["verify", img.to_str().unwrap()]);
    assert_ok(&out);
    assert!(stdout(&out).contains("OK: demo is a valid"));

    // ID=_any plus a SYSEXT_LEVEL bypasses both host checks.
    let json = release_json(Some("demo"), Some("_any"), Some("99"), Some("2"));
    let (f, img) = verify_fixture("verify-any", &json);
    assert_ok(&f.run(&["verify", img.to_str().unwrap()]));
}

#[test]
fn verify_rejects_id_and_version_mismatch() {
    let json = release_json(Some("demo"), Some("fedora"), Some("45"), None);
    let (f, img) = verify_fixture("verify-badid", &json);
    assert_fails_with(
        &f.run(&["verify", img.to_str().unwrap()]),
        "ID='fedora' does not match host 'operator'",
    );

    let json = release_json(Some("demo"), Some("operator"), Some("99"), None);
    let (f, img) = verify_fixture("verify-badver", &json);
    assert_fails_with(
        &f.run(&["verify", img.to_str().unwrap()]),
        "VERSION_ID='99' does not match host '45' (set SYSEXT_LEVEL to bypass)",
    );
}

#[test]
fn verify_rejects_partial_sidecars_missing_trust_and_bad_signature() {
    let (f, img) = verify_fixture("verify-sig", &matching_json("demo"));
    let run = |f: &Fixture| f.run(&["verify", img.to_str().unwrap()]);

    write(&f.work.join("demo.raw.roothash"), "x");
    assert_fails_with(&run(&f), "has signature sidecars but");

    for ext in ["verity", "roothash.p7s"] {
        write(&f.work.join(format!("demo.raw.{ext}")), "x");
    }
    assert_fails_with(&run(&f), "no verity.d trust certs");

    write(&f.sysroot.join("etc/verity.d/trusted.crt"), "cert");
    f.fake("openssl", &openssl_script(false));
    let out = run(&f);
    assert_fails_with(&out, "signature verification failed");
    assert!(stderr(&out).contains("bad-signature"), "{}", stderr(&out));

    f.fake("openssl", &openssl_script(true));
    assert_ok(&run(&f));
}

#[test]
fn verify_rejects_non_extension_and_unreadable_manifest() {
    let json = "{\"sysextRelease\":[],\"useSystemExtension\":false}";
    let (f, img) = verify_fixture("verify-notext", json);
    assert_fails_with(
        &f.run(&["verify", img.to_str().unwrap()]),
        "is not a system extension",
    );

    let (f, img) = verify_fixture("verify-unreadable", "__FAIL__");
    assert_fails_with(
        &f.run(&["verify", img.to_str().unwrap()]),
        "systemd-dissect failed: dissect-boom",
    );
}

// -- install / remove dry-run ---------------------------------------------------

#[test]
fn install_and_remove_dry_runs_leave_filesystem_untouched() {
    let (f, img) = verify_fixture("dryrun", &matching_json("demo"));
    f.fake("systemd-sysext", &sysext_script("none", 0));

    let out = f.run(&["install", "--dry-run", img.to_str().unwrap()]);
    assert_ok(&out);
    assert!(stdout(&out).contains("Would install demo"));
    assert!(!installed(&f, "demo.raw").exists());

    // --boot targets /run/extensions (under the fixture sysroot).
    let out = f.run(&["install", "--boot", "--dry-run", img.to_str().unwrap()]);
    assert_ok(&out);
    assert!(
        stdout(&out).contains(
            &f.sysroot
                .join("run/extensions/demo.raw")
                .display()
                .to_string()
        ),
        "{}",
        stdout(&out)
    );

    write(&installed(&f, "demo.raw"), "old");
    assert_fails_with(
        &f.run(&["install", "--dry-run", img.to_str().unwrap()]),
        "already installed; remove it first",
    );

    write(&installed(&f, "demo.raw.roothash"), "x");
    let out = f.run(&["remove", "--dry-run", "demo"]);
    assert_ok(&out);
    assert!(stdout(&out).contains("Would remove demo"));
    assert!(installed(&f, "demo.raw").exists());

    assert_fails_with(&f.run(&["remove", "--dry-run", "ghost"]), "not installed");
    assert_fails_with(
        &f.run(&["remove", "--dry-run", "bad/name"]),
        "invalid extension name",
    );
}

#[test]
fn install_without_dry_run_requires_root() {
    if euid() == 0 {
        return;
    }
    let (f, img) = verify_fixture("install-noroot", &matching_json("demo"));
    f.fake("systemd-sysext", &sysext_script("demo", 0));
    assert_fails_with(
        &f.run(&["install", img.to_str().unwrap()]),
        "must be run as root to install",
    );
    assert!(!installed(&f, "demo.raw").exists());
}

// -- ls / status ----------------------------------------------------------------

fn listing_fixture(tag: &str, merged_line: &str) -> Fixture {
    let f = Fixture::new(tag);
    let alpha = matching_json("alpha");
    let bravo = release_json(Some("bravo"), Some("operator"), Some("99"), None);
    let wrong = release_json(Some("other"), Some("operator"), Some("45"), None);
    f.fake(
        "systemd-dissect",
        &dissect_script(
            &[
                ("bravo.raw", &bravo),
                ("charlie.raw", &wrong),
                ("delta.raw", "__FAIL__"),
            ],
            &alpha,
        ),
    );
    f.fake("systemd-sysext", &sysext_script(merged_line, 0));
    for name in ["alpha", "bravo", "charlie", "delta"] {
        write(&installed(&f, &format!("{name}.raw")), "raw");
    }
    f
}

#[test]
fn ls_reports_empty_merged_and_not_merged_reasons() {
    let f = Fixture::new("ls-empty");
    f.fake("systemd-sysext", &sysext_script("none", 0));
    let out = f.run(&["ls"]);
    assert_ok(&out);
    assert!(stdout(&out).contains("(no extensions installed)"));

    let f = listing_fixture("ls-reasons", "none");
    let out = f.run(&["ls"]);
    assert_ok(&out);
    let text = stdout(&out);
    assert!(
        text.contains("alpha") && text.contains("not merged"),
        "{text}"
    );
    assert!(text.contains("VERSION_ID='99'"), "{text}");
    assert!(text.contains("could not read extension-release"), "{text}");
    // Upstream ignores EXTENSION=: charlie's name comes from its filename
    // and its metadata matches the host, so it is only generically not merged.
    assert!(
        text.lines()
            .any(|l| l.starts_with("charlie") && l.ends_with("not merged")),
        "{text}"
    );

    f.fake("systemd-sysext", &sysext_script("alpha", 0));
    let text = stdout(&f.run(&["ls"]));
    assert!(text.contains("alpha") && text.contains("merged"), "{text}");
    assert!(
        !text.contains("alpha")
            || !text
                .lines()
                .any(|l| l.contains("alpha") && l.contains("not merged")),
        "{text}"
    );
}

#[test]
fn status_and_doctor_report_merge_reasons() {
    let f = listing_fixture("status-reasons", "alpha");
    for args in [["status"], ["doctor"]] {
        let out = f.run(&args);
        assert_ok(&out);
        let text = stdout(&out);
        assert!(text.contains("alpha.raw  merged"), "{text}");
        assert!(text.contains("bravo.raw  NOT merged:"), "{text}");
        assert!(
            text.contains("VERSION_ID='99' does not match host '45'"),
            "{text}"
        );
        // EXTENSION= is ignored upstream: charlie has no filename-mismatch
        // case, only the generic not-merged reason.
        assert!(text.contains("charlie.raw  NOT merged:"), "{text}");
        assert!(!text.contains("NAME 'other'"), "{text}");
        assert!(text.contains("could not read extension-release"), "{text}");
    }

    // Matching but not merged: no specific reason beyond sysext state.
    let f = listing_fixture("status-nomerge", "none");
    let text = stdout(&f.run(&["status"]));
    assert!(
        text.contains("alpha.raw  NOT merged:")
            && text.contains("not merged (see systemd-sysext status)"),
        "{text}"
    );

    // Missing systemd-sysext is a hard error, not an empty list. PATH in
    // run_in still gains /usr/bin, so use a failing fake instead.
    f.fake(
        "systemd-sysext",
        "#!/bin/sh\necho sysext-boom >&2\nexit 1\n",
    );
    assert_fails_with(
        &f.run(&["status"]),
        "systemd-sysext status failed: sysext-boom",
    );
}

// -- full lifecycle (mirrors the VM happy path, minus the merge) ----------------

#[test]
fn init_build_sign_verify_lifecycle() {
    let f = Fixture::new("lifecycle");
    f.fake("mkfs.erofs", MKFS_FAKE);
    f.fake("veritysetup", &veritysetup_script(&good_hash()));
    f.fake("openssl", &openssl_script(true));
    f.fake(
        "systemd-dissect",
        &dissect_script(&[], &matching_json("smoke-app")),
    );
    write(&f.sysroot.join("etc/verity.d/trusted.crt"), "cert");

    assert_ok(&f.run(&["init", "smoke-app"]));
    write(
        &f.work.join("smoke-app/usr/bin/smoke-app"),
        "#!/bin/sh\necho smoke\n",
    );
    assert_ok(&f.run(&["build", "smoke-app"]));
    assert!(f.work.join("smoke-app.raw").exists());

    let out = f.run(&[
        "sign",
        "smoke-app.raw",
        "--cert",
        "smoke-app/usr/lib/extension-release.d/extension-release.smoke-app",
        "--key",
        "smoke-app/usr/bin/smoke-app",
    ]);
    assert_ok(&out);
    assert_eq!(
        fs::read(f.work.join("smoke-app.raw.roothash"))
            .unwrap()
            .len(),
        64
    );

    let out = f.run(&["verify", "smoke-app.raw"]);
    assert_ok(&out);
    assert!(stdout(&out).contains("OK: smoke-app is a valid"));
}
