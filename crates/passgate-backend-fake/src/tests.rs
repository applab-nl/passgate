// SPDX-License-Identifier: GPL-3.0-or-later
use std::sync::Mutex;

use passgate_backend_api::conformance::{self, Harness, UserAction};

use super::*;

struct FakeHarness {
    dirs: Mutex<Vec<tempfile::TempDir>>,
}

impl Harness for FakeHarness {
    type Backend = FakeBackend;

    fn fresh(&self) -> FakeBackend {
        let d = tempfile::tempdir().unwrap();
        let b = FakeBackend::new(d.path()).unwrap();
        self.dirs.lock().unwrap().push(d);
        b
    }

    fn script(&self, b: &FakeBackend, a: UserAction) {
        b.script(a);
    }

    fn delay_user(&self, b: &FakeBackend, d: std::time::Duration) {
        b.set_delay(d);
    }

    fn transplant_wrapped_key(&self, from: &FakeBackend, to: &FakeBackend) {
        std::fs::copy(from.wrapped_path(), to.wrapped_path()).unwrap();
    }

    fn shown_prompts(&self, b: &FakeBackend) -> Vec<String> {
        b.prompts()
    }
}

#[test]
fn fake_backend_passes_conformance_suite() {
    conformance::run_all(&FakeHarness { dirs: Mutex::default() });
}

#[test]
fn control_file_and_default_deny() {
    let d = tempfile::tempdir().unwrap();
    let b = FakeBackend::new(d.path()).unwrap();
    let p = passgate_domain::ApprovalPrompt { title: "t".into(), body_lines: vec![] };
    assert!(b.confirm(&p, &PromptCancel::default()).is_err(), "no script, no control file: deny");
    std::fs::write(d.path().join(APPROVAL_CONTROL_FILE), "approve\n").unwrap();
    assert!(b.confirm(&p, &PromptCancel::default()).is_ok());
    std::fs::write(d.path().join(APPROVAL_CONTROL_FILE), "ignore").unwrap();
    assert_eq!(b.confirm(&p, &PromptCancel::default()), Err(passgate_backend_api::ApprovalError::Timeout));
    assert!(std::fs::read_to_string(d.path().join(PROMPT_LOG_FILE)).unwrap().contains("t\n---"));
    assert!(!b.is_production());
}
