// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(missing_docs, clippy::doc_markdown, clippy::unused_async)]
//! CLI tests: the real `pgate` binary against an in-process daemon with the
//! fake backend, FakeVault and real (process table) peer identification.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use assert_cmd::Command;
use passgate_backend_api::{KeyCell, KeyGuard};
use passgate_backend_fake::{FakeBackend, FakePeerIdentifier};
use passgate_daemon::clock::SystemClock;
use passgate_daemon::policy_store::PolicyStore;
use passgate_daemon::{Components, Daemon};
use passgate_domain::Policy;
use passgate_testkit::canary::{AWS_SECRET, GITHUB_PASSWORD, assert_no_canary};
use predicates::prelude::*;

struct Env {
    dir: tempfile::TempDir,
    socket: PathBuf,
    _rt: tokio::runtime::Runtime,
}

impl Env {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let backend = FakeBackend::new(&dir.path().join("fake")).unwrap();
        let key = backend.enroll().unwrap();
        PolicyStore::new(dir.path()).commit(&backend, &key, &Policy::default()).unwrap();
        let key_cell = KeyCell::new();
        let c = Components {
            approval: Arc::new(backend.clone()),
            keys: Arc::new(backend),
            peers: Arc::new(FakePeerIdentifier::system()),
            vault: Arc::new(passgate_testkit::FakeVault::seeded(key_cell.clone())),
            key_cell,
            clock: Arc::new(SystemClock::default()),
            sound: Arc::new(passgate_daemon::NoSound),
        };
        let daemon = Arc::new(Daemon::new(c, dir.path(), true).unwrap());
        let socket = dir.path().join("pgated.sock");
        let s2 = socket.clone();
        rt.block_on(async move {
            let listener = tokio::net::UnixListener::bind(&s2).unwrap();
            tokio::spawn(daemon.serve(listener));
        });
        Self { dir, socket, _rt: rt }
    }

    fn user(&self, action: &str) {
        std::fs::write(self.dir.path().join("fake/fake-approval"), action).unwrap();
    }

    fn pgate(&self) -> Command {
        let mut c = Command::cargo_bin("pgate").unwrap();
        c.env("PASSGATE_SOCKET", &self.socket).env_remove("PASSGATE_FAKE_DAEMON_VERIFY");
        c
    }

    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }
}

#[test]
fn status_needs_no_approval() {
    let e = Env::start();
    e.pgate().arg("status").assert().success().stdout(predicate::str::contains("logged in     true"));
    let out = e.pgate().args(["status", "--json"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["policy"]["grant_ttl_secs"], 60);
    assert_eq!(v["logged_in"], true);
}

#[test]
fn get_prints_value_after_approval_only() {
    let e = Env::start();
    e.user("cancel");
    e.pgate()
        .args(["get", "pass://Test/Github/password"])
        .assert()
        .code(3)
        .stdout("")
        .stderr(predicate::str::contains("not approved"));
    e.user("approve");
    e.pgate().args(["get", "pass://Test/Github/password"]).assert().success().stdout(GITHUB_PASSWORD);
    e.pgate()
        .args(["get", "--newline", "pass://Test/Github/password"])
        .assert()
        .success()
        .stdout(format!("{GITHUB_PASSWORD}\n"));
}

#[test]
fn grant_is_shared_by_calls_from_the_same_parent() {
    let e = Env::start();
    e.user("approve");
    e.pgate().args(["get", "pass://Test/Github/password"]).assert().success();
    e.user("cancel");
    // Same parent (this test process): served from the grant.
    e.pgate().args(["get", "pass://Test/Github/password"]).assert().success().stdout(GITHUB_PASSWORD);
    // Through an intermediate shell, the requester is that shell: denied.
    let bin = assert_cmd::cargo::cargo_bin("pgate");
    let cmd = format!("{} get pass://Test/Github/password; echo done", bin.display());
    let out =
        std::process::Command::new("/bin/sh").arg("-c").arg(cmd).env("PASSGATE_SOCKET", &e.socket).output().unwrap();
    assert!(!String::from_utf8_lossy(&out.stdout).contains(GITHUB_PASSWORD));
}

#[test]
fn completions_need_no_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let pgate = || {
        let mut c = Command::cargo_bin("pgate").unwrap();
        c.env("PASSGATE_SOCKET", dir.path().join("missing.sock"));
        c
    };
    for (shell, marker) in [("zsh", "#compdef pgate"), ("bash", "_pgate()"), ("fish", "complete -c pgate")] {
        pgate()
            .args(["completions", shell])
            .assert()
            .success()
            .stdout(predicate::str::contains(marker).and(predicate::str::contains("inject")));
    }
    pgate().args(["completions", "nope"]).assert().code(2);
}

#[test]
fn exit_codes() {
    let e = Env::start();
    e.user("approve");
    e.pgate().args(["get", "pass://Test/Nope/password"]).assert().code(6);
    e.pgate()
        .args(["get", "pass://Test/Github"])
        .assert()
        .code(8)
        .stderr(predicate::str::contains("must name a field"));
    e.pgate().args(["get", "not-a-ref"]).assert().code(8);
    e.pgate().arg("bogus").assert().code(2);
    e.pgate().env("PASSGATE_SOCKET", e.path("missing.sock")).arg("status").assert().code(4);
}

#[test]
fn inv8_refuses_unverified_daemon() {
    let e = Env::start();
    e.user("approve");
    e.pgate()
        .env("PASSGATE_FAKE_DAEMON_VERIFY", "fail")
        .args(["get", "pass://Test/Github/password"])
        .assert()
        .code(5)
        .stdout("")
        .stderr(predicate::str::contains("refusing to talk to the daemon"));
    let prompts = std::fs::read_to_string(e.path("fake/fake-prompts.log")).unwrap_or_default();
    assert!(prompts.is_empty(), "request never sent");
}

#[test]
fn item_view_masks_unless_reveal() {
    let e = Env::start();
    e.user("approve");
    let out = e.pgate().args(["item", "view", "pass://Test/Github"]).assert().success().get_output().stdout.clone();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("username: octocat") && text.contains("password: ********"));
    assert_no_canary("masked item view", &text);
    e.pgate()
        .args(["item", "view", "pass://Test/Github", "--fields", "password", "--reveal", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains(GITHUB_PASSWORD));
}

#[test]
fn lists() {
    let e = Env::start();
    e.user("approve");
    e.pgate().args(["vault", "list"]).assert().success().stdout("Test\nWork\n");
    let out = e.pgate().args(["item", "list", "--vault", "Work", "--json"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v[0]["title"], "AWS");
}

#[test]
fn run_injects_env_with_one_approval() {
    let e = Env::start();
    e.user("approve");
    let envf = e.path("app.env");
    std::fs::write(&envf, "AWS=pass://Work/AWS/password\nPLAIN=hello\n").unwrap();
    let out = e
        .pgate()
        .env("GH", "pass://Test/Github/password")
        .args(["run", "--env-file"])
        .arg(&envf)
        .args(["--", "/bin/sh", "-c", "echo \"$GH|$AWS|$PLAIN\""])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("{GITHUB_PASSWORD}|{AWS_SECRET}|hello\n"));
    let prompts = std::fs::read_to_string(e.path("fake/fake-prompts.log")).unwrap();
    assert_eq!(prompts.matches("---").count(), 1, "one approval for all refs");
    assert!(prompts.contains("command \"sh\"") && prompts.contains("\"AWS\"") && prompts.contains("\"Github\""));
    assert_no_canary("stderr", &String::from_utf8_lossy(&out.stderr));
}

#[test]
fn inject_writes_0600_and_refuses_overwrite() {
    let e = Env::start();
    e.user("approve");
    let tpl = e.path("t.tpl");
    let out = e.path("out.cfg");
    std::fs::write(&tpl, "user={{ pass://Test/Github/username }}\npw={{pass://Test/Github/password}}\n").unwrap();
    e.pgate().args(["inject", "-i"]).arg(&tpl).arg("-o").arg(&out).assert().success();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), format!("user=octocat\npw={GITHUB_PASSWORD}\n"));
    assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    e.pgate()
        .args(["inject", "-i"])
        .arg(&tpl)
        .arg("-o")
        .arg(&out)
        .assert()
        .code(8)
        .stderr(predicate::str::contains("--force"));
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o644)).unwrap();
    e.pgate().args(["inject", "--force", "-i"]).arg(&tpl).arg("-o").arg(&out).assert().success();
    assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn writes_take_values_from_stdin_only() {
    let e = Env::start();
    e.user("approve");
    e.pgate()
        .args(["item", "create", "--vault", "Work", "--title", "DB", "--username", "admin", "--password-stdin"])
        .write_stdin("from-stdin\n")
        .assert()
        .success();
    e.pgate().args(["get", "pass://Work/DB/password"]).assert().success().stdout("from-stdin");
    e.pgate()
        .args(["item", "edit", "pass://Work/DB", "--set", "password=literal"])
        .assert()
        .code(8)
        .stderr(predicate::str::contains("never accepted as arguments"));
    e.pgate()
        .args(["item", "edit", "pass://Work/DB", "--set", "password=-"])
        .write_stdin("changed\n")
        .assert()
        .success();
    e.pgate().args(["item", "delete", "pass://Work/DB"]).assert().success();
    e.pgate().args(["get", "pass://Work/DB/password"]).assert().code(6);
}

#[test]
fn item_create_custom_with_note_from_stdin() {
    let e = Env::start();
    e.user("approve");
    e.pgate()
        .args(["item", "create", "--vault", "Work", "--type", "custom", "--title", "X", "--password-stdin"])
        .write_stdin("hello\n")
        .assert()
        .success();
    let list = e.pgate().args(["item", "list", "--vault", "Work", "--json"]).output().unwrap();
    let items: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    let x = items.as_array().unwrap().iter().find(|i| i["title"] == "X").expect("custom item listed");
    assert_eq!(x["type"], "custom");
    let view = e.pgate().args(["item", "view", "pass://Work/X", "--json"]).output().unwrap();
    let fields: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
    let names: Vec<&str> = fields.as_array().unwrap().iter().map(|f| f["name"].as_str().unwrap()).collect();
    assert!(!names.contains(&"password"), "custom item has no password field: {names:?}");
    assert!(names.contains(&"note"));
}

#[test]
fn item_create_custom_rejects_username() {
    let e = Env::start();
    e.user("approve");
    e.pgate()
        .args(["item", "create", "--vault", "Work", "--type", "custom", "--title", "Y", "--username", "u"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("username"));
}

#[test]
fn policy_prompt_sound_settings() {
    let e = Env::start();
    e.pgate()
        .args(["policy", "show"])
        .assert()
        .success()
        .stdout(predicate::str::contains("prompt-sound         off"))
        .stdout(predicate::str::contains("prompt-sound-repeat  once"));
    let bad = e.pgate().args(["policy", "set", "prompt-sound", "nope"]).assert().code(8);
    let err = String::from_utf8(bad.get_output().stderr.clone()).unwrap();
    assert!(err.contains("Glass") && err.contains("Basso") && err.contains("off"), "{err}");
    e.pgate().args(["policy", "set", "prompt-sound-repeat", "3"]).assert().code(8);
    e.user("approve");
    e.pgate()
        .args(["policy", "set", "prompt-sound", "glass"])
        .assert()
        .success()
        .stdout(predicate::str::contains("prompt-sound         Glass"));
    e.user("approve");
    e.pgate()
        .args(["policy", "set", "prompt-sound-repeat", "15"])
        .assert()
        .success()
        .stdout(predicate::str::contains("prompt-sound-repeat  every 15 s"));
}

#[test]
fn policy_and_audit() {
    let e = Env::start();
    e.pgate().args(["policy", "show"]).assert().success().stdout(predicate::str::contains("grant-ttl            60 s"));
    e.user("cancel");
    e.pgate().args(["policy", "set", "grant-ttl", "120"]).assert().code(3);
    e.user("approve");
    e.pgate().args(["policy", "set", "grant-ttl", "120"]).assert().success().stdout(predicate::str::contains("120 s"));
    let before = std::fs::read_to_string(e.path("fake/fake-prompts.log")).unwrap().matches("---").count();
    e.pgate().args(["policy", "set", "grant-ttl", "301"]).assert().code(8);
    let after = std::fs::read_to_string(e.path("fake/fake-prompts.log")).unwrap().matches("---").count();
    assert_eq!(before, after, "invalid values are rejected before prompting");
    e.pgate().args(["policy", "set", "nope", "1"]).assert().code(8);
    let out = e.pgate().args(["audit", "tail", "-n", "3"]).assert().success().get_output().stdout.clone();
    assert!(String::from_utf8(out).unwrap().contains("change the security policy"));
}

#[allow(dead_code)]
fn unused(_: &Path) {}

/// Slice 4 acceptance: a loop script needs one Touch ID per item.
#[test]
fn loop_script_needs_one_approval_per_item() {
    let e = Env::start();
    e.user("approve");
    let bin = assert_cmd::cargo::cargo_bin("pgate");
    let b = bin.display();
    let script = format!(
        "for i in 1 2 3 4 5; do {b} get pass://Test/Github/password >/dev/null || exit 9; \
         {b} get pass://Work/AWS/password >/dev/null || exit 9; done"
    );
    let out =
        std::process::Command::new("/bin/sh").arg("-c").arg(script).env("PASSGATE_SOCKET", &e.socket).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let log = std::fs::read_to_string(e.path("fake/fake-prompts.log")).unwrap_or_default();
    assert_eq!(log.matches(" · pid ").count(), 2, "one prompt per item for 10 reads:\n{log}");
}
