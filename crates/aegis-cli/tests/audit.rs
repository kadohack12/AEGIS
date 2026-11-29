//! End-to-end checks on `aegis audit`, run against the real binary.
//!
//! These exercise what a unit test cannot: argument parsing, exit codes, the
//! mode of the key file, and the fact that a reviewer can verify a trail
//! without trusting anything but the public key.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aegis_guard::{AuditEntry, AuditLog, Signer};

const TAMPERED: i32 = 5;

fn aegis() -> &'static str {
    env!("CARGO_BIN_EXE_aegis")
}

fn run(args: &[&str]) -> Output {
    Command::new(aegis())
        .args(args)
        .output()
        .expect("the aegis binary runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Removes its directory when the test ends, pass or fail.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("aegis-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Writes a trail of `count` records, signed when a signer is given.
fn trail(path: &Path, count: usize, signer: Option<Signer>) {
    let log = AuditLog::file(path).unwrap();
    let log = match signer {
        Some(signer) => log.signed(signer),
        None => log,
    };
    for index in 0..count {
        log.record(
            &AuditEntry::new("LAB", "http", &format!("host{index}.example"), 80)
                .with_method("GET")
                .allow("in_scope", 200),
        );
    }
}

#[test]
fn keygen_writes_a_private_key_and_prints_the_public_half() {
    let scratch = Scratch::new("keygen");
    let key = scratch.path("audit.key");

    let output = run(&["audit", "keygen", "--out", key.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));

    let text = stdout(&output);
    let public = text
        .lines()
        .find_map(|line| line.strip_prefix("public key : "))
        .expect("the public key is printed");
    assert_eq!(public.len(), 64);
    assert!(public.chars().all(|c| c.is_ascii_hexdigit()));

    let seed = std::fs::read_to_string(&key).unwrap();
    assert_eq!(seed.trim().len(), 64);
    assert_ne!(
        seed.trim(),
        public,
        "the secret key must not be the public one"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the key file must be owner-only");
    }
}

#[test]
fn keygen_refuses_to_overwrite_an_existing_key() {
    let scratch = Scratch::new("keygen-force");
    let key = scratch.path("audit.key");
    let first = run(&["audit", "keygen", "--out", key.to_str().unwrap()]);
    assert!(first.status.success());
    let seed = std::fs::read_to_string(&key).unwrap();

    let second = run(&["audit", "keygen", "--out", key.to_str().unwrap()]);
    assert!(!second.status.success());
    assert!(stderr(&second).contains("--force"));
    assert_eq!(std::fs::read_to_string(&key).unwrap(), seed);

    let third = run(&["audit", "keygen", "--out", key.to_str().unwrap(), "--force"]);
    assert!(third.status.success());
    assert_ne!(std::fs::read_to_string(&key).unwrap(), seed);
}

#[test]
fn verify_accepts_a_signed_trail_and_names_the_signer() {
    let scratch = Scratch::new("verify-ok");
    let log = scratch.path("audit.jsonl");
    let signer = Signer::from_seed(&[21_u8; 32]);
    let public = signer.public_hex();
    trail(&log, 3, Some(signer));

    let output = run(&[
        "audit",
        "verify",
        "--log",
        log.to_str().unwrap(),
        "--pubkey",
        &public,
        "--require-signature",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));

    let text = stdout(&output);
    assert!(text.contains("records   : 3"), "{text}");
    assert!(text.contains("signed    : 3/3"), "{text}");
    assert!(text.contains(&public), "{text}");
    assert!(text.contains("status    : verified"), "{text}");
}

#[test]
fn verify_refuses_an_edited_record() {
    let scratch = Scratch::new("verify-edited");
    let log = scratch.path("audit.jsonl");
    trail(&log, 2, Some(Signer::from_seed(&[22_u8; 32])));

    let body = std::fs::read_to_string(&log).unwrap();
    let edited = body.replacen("\"host0.example\"", "\"host9.example\"", 1);
    assert_ne!(body, edited);
    std::fs::write(&log, edited).unwrap();

    let output = run(&["audit", "verify", "--log", log.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(TAMPERED), "{}", stdout(&output));
    assert!(stderr(&output).contains("line 1"), "{}", stderr(&output));
}

#[test]
fn verify_refuses_an_unsigned_trail_when_a_signature_is_required() {
    let scratch = Scratch::new("verify-unsigned");
    let log = scratch.path("audit.jsonl");
    trail(&log, 2, None);

    let accepted = run(&["audit", "verify", "--log", log.to_str().unwrap()]);
    assert!(accepted.status.success(), "{}", stderr(&accepted));

    let refused = run(&[
        "audit",
        "verify",
        "--log",
        log.to_str().unwrap(),
        "--require-signature",
    ]);
    assert_eq!(refused.status.code(), Some(TAMPERED));
    assert!(stderr(&refused).contains("unsigned record"));
}

#[test]
fn verify_refuses_a_truncated_tail_against_the_expected_head() {
    let scratch = Scratch::new("verify-truncated");
    let log = scratch.path("audit.jsonl");
    trail(&log, 3, Some(Signer::from_seed(&[23_u8; 32])));

    let verified = run(&["audit", "verify", "--log", log.to_str().unwrap(), "--json"]);
    assert!(verified.status.success());
    let report: serde_json::Value = serde_json::from_str(&stdout(&verified)).unwrap();
    let head = report["head"].as_str().unwrap().to_owned();
    assert_eq!(report["records"], 3);

    let body = std::fs::read_to_string(&log).unwrap();
    let mut lines: Vec<&str> = body.lines().collect();
    lines.pop();
    std::fs::write(&log, format!("{}\n", lines.join("\n"))).unwrap();

    // The chain alone still holds: only the head witnesses the missing tail.
    let blind = run(&["audit", "verify", "--log", log.to_str().unwrap()]);
    assert!(blind.status.success(), "{}", stderr(&blind));

    let output = run(&[
        "audit",
        "verify",
        "--log",
        log.to_str().unwrap(),
        "--expect-head",
        &head,
        "--expect-count",
        "3",
    ]);
    assert_eq!(output.status.code(), Some(TAMPERED));
    assert!(stderr(&output).contains("expected"), "{}", stderr(&output));
}

#[test]
fn verify_reports_a_missing_log_as_a_usage_error() {
    let scratch = Scratch::new("verify-missing");
    let missing = scratch.path("absent.jsonl");

    let output = run(&["audit", "verify", "--log", missing.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("absent.jsonl"),
        "{}",
        stderr(&output)
    );
}
