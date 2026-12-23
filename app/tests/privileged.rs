// SPDX-License-Identifier: GPL-3.0-or-later

//! Privileged harness (opt-in only; NOT part of default `cargo test`).
//!
//! Run it explicitly, as root, e.g.:
//!
//!   sudo env EXTCTL_PRIVILEGED_TESTS=1 cargo test --locked --test privileged -- --ignored --nocapture
//!
//! Why a separate tier: `systemd-nspawn` is inherently privileged.
//! Unprivileged (uid 1000) it fails immediately with
//! "Failed to allocate user namespace with 64K users: No such file or
//! directory" on this host, and a real sysext merge additionally needs
//! loop devices. This tier therefore cannot honestly run rootless:
//! without root, without the env opt-in, or without nspawn/tools it
//! fails loudly naming the reason. It never fakes a pass.
//!
//! What it does, when run as root: builds a throwaway skeleton rootfs
//! in a tempdir (empty `usr/` shadowed by a read-only bind of the host
//! `/usr`, writable `etc/`, `var/lib/extensions/`, `run/`, `tmp/`),
//! copies in a real extctl-built image plus the extctl binary, and
//! starts an ephemeral, private-network nspawn container
//! (`--ephemeral`, no host `/etc`, `/var` or `/usr` writes, no
//! network). Inside, as root, it runs real `extctl keygen`,
//! `extctl sign`, `extctl install`, checks the merged file actually
//! appears and runs, then real `systemd-sysext unmerge`/`refresh`
//! and `extctl remove`, checking the file disappears. The rootfs is
//! deleted afterwards even on failure.
//!
//! `extctl` itself has no runtime dependency on nspawn; nspawn is
//! only a test-harness vehicle here.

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

fn privileged_enabled() -> bool {
    matches!(
        std::env::var("EXTCTL_PRIVILEGED_TESTS").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE")
    )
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

struct Guard(PathBuf);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn host_os_release_fields() -> (String, String, Option<String>) {
    let text = fs::read_to_string("/usr/lib/os-release").unwrap_or_default();
    let mut id = String::new();
    let mut version = String::new();
    let mut level = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("ID=") {
            id = v.trim().trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            version = v.trim().trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("SYSEXT_LEVEL=") {
            level = Some(v.trim().trim_matches('"').to_string());
        }
    }
    (id, version, level)
}

fn find_loop_device() -> Option<PathBuf> {
    for n in 0..16 {
        let p = PathBuf::from(format!("/dev/loop{n}"));
        if p.exists() {
            return Some(p);
        }
    }
    None
}

#[test]
#[ignore = "privileged nspawn harness: sudo env EXTCTL_PRIVILEGED_TESTS=1 cargo test --locked --test privileged -- --ignored --nocapture"]
fn privileged_nspawn_merge_unmerge() {
    if !privileged_enabled() {
        panic!(
            "SKIP-FAIL privileged harness not opted in: set EXTCTL_PRIVILEGED_TESTS=1 \\\n             and run as root: sudo env EXTCTL_PRIVILEGED_TESTS=1 cargo test --locked \\\n             --test privileged -- --ignored --nocapture"
        );
    }
    if euid() != 0 {
        panic!(
            "SKIP-FAIL privileged nspawn harness requires root (euid={}); systemd-nspawn \\\n             is inherently privileged and cannot run rootless for a real merge",
            euid()
        );
    }
    for tool in ["systemd-nspawn", "mkfs.erofs", "openssl", "veritysetup"] {
        if find_tool(tool).is_none() {
            panic!("SKIP-FAIL privileged harness: missing tool {tool}");
        }
    }
    if !Path::new("/dev/loop-control").exists() {
        panic!(
            "SKIP-FAIL privileged harness: /dev/loop-control missing (loop devices unavailable)"
        );
    }
    let loop_dev = find_loop_device()
        .unwrap_or_else(|| panic!("SKIP-FAIL privileged harness: no /dev/loopN device available"));

    let n = CTR.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("extctl-priv-{}-{n}", std::process::id()));
    let _guard = Guard(root.clone());
    let _ = fs::remove_dir_all(&root);
    let rootfs = root.join("rootfs");
    for d in [
        "usr",
        "etc",
        "var/lib/extensions",
        "run",
        "tmp",
        "root",
        "work",
    ] {
        fs::create_dir_all(rootfs.join(d)).unwrap();
    }
    for (link, target) in [
        ("bin", "usr/bin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib64"),
        ("sbin", "usr/sbin"),
    ] {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, rootfs.join(link)).unwrap();
    }

    // Build the extension image on the host with real mkfs.erofs,
    // manifest matching the container's /usr/lib/os-release (host /usr).
    let (id, version, level) = host_os_release_fields();
    assert!(
        !id.is_empty() && !version.is_empty(),
        "host os-release ID/VERSION_ID required"
    );
    let mut manifest = format!("EXTENSION=demo2\nID={id}\nVERSION_ID={version}\n");
    if let Some(level) = &level {
        manifest.push_str(&format!("SYSEXT_LEVEL={level}\n"));
    }
    let tree = root.join("tree");
    write(
        &tree.join("usr/lib/extension-release.d/extension-release.demo2"),
        &manifest,
    );
    let script = tree.join("usr/bin/demo2");
    write(&script, "#!/bin/sh\necho smoke-merged\n");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let image = root.join("demo2.raw");
    let mkfs = find_tool("mkfs.erofs").unwrap();
    let out = Command::new(&mkfs)
        .args([
            "-L",
            "demo2",
            &image.to_string_lossy(),
            &tree.to_string_lossy(),
        ])
        .env_remove("LD_LIBRARY_PATH")
        .output()
        .unwrap();
    assert!(out.status.success(), "mkfs.erofs: {}", stderr(&out));

    let extctl_bin = PathBuf::from(env!("CARGO_BIN_EXE_extctl"));
    let nspawn = find_tool("systemd-nspawn").unwrap();
    let inner = [
        "set -x",
        "id",
        "/tmp/extctl keygen",
        "test -f /etc/extctl/sysext.key && test -f /etc/extctl/sysext.crt",
        "test -f /etc/verity.d/sysext.crt",
        "test \"$(stat -c %a /etc/extctl/sysext.key)\" = 600",
        "/tmp/extctl sign /tmp/demo2.raw",
        "test \"$(wc -c < /tmp/demo2.raw.roothash)\" = 64",
        "test -s /tmp/demo2.raw.verity && test -s /tmp/demo2.raw.roothash.p7s",
        "/tmp/extctl install /tmp/demo2.raw",
        "test -x /usr/bin/demo2 && /usr/bin/demo2",
        "systemd-sysext status --no-legend",
        "/tmp/extctl ls",
        "systemd-sysext unmerge",
        "test ! -e /usr/bin/demo2",
        "systemd-sysext refresh",
        "test -x /usr/bin/demo2 && /usr/bin/demo2",
        "/tmp/extctl remove demo2",
        "test ! -e /usr/bin/demo2",
        "test ! -e /var/lib/extensions/demo2.raw",
        "echo PRIVILEGED_OK",
    ]
    .join("\n");
    let out = Command::new(&nspawn)
        .args([
            &format!("--directory={}", rootfs.display()),
            "--ephemeral",
            "--private-network",
            "--bind-ro=/usr:/usr",
            &format!("--bind={}:/tmp/extctl", extctl_bin.display()),
            &format!("--bind={}:/tmp/demo2.raw", image.display()),
            "--bind=/dev/loop-control:/dev/loop-control",
            &format!(
                "--bind={}:/dev/{}",
                loop_dev.display(),
                loop_dev.file_name().unwrap().to_string_lossy()
            ),
            "--as-pid2",
            "/bin/sh",
            "-c",
            &inner,
        ])
        .env_remove("LD_LIBRARY_PATH")
        .output()
        .unwrap();
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(
        out.status.success() && combined.contains("PRIVILEGED_OK"),
        "privileged nspawn merge/unmerge failed: status={:?}\n{combined}",
        out.status
    );
}
