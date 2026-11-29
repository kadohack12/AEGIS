//! End-to-end checks on the signed RoE, run against the real binary.
//!
//! They prove the promise the threat model makes for T16: a RoE that no longer
//! matches its signature stops every front end that enforces it, not just the
//! guard.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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
        let dir = std::env::temp_dir().join(format!("aegis-roe-{tag}-{}", std::process::id()));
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

/// Copies the example RoE into the scratch directory and returns its path.
fn copy_example(scratch: &Scratch) -> PathBuf {
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/roe.example.yaml");
    let target = scratch.path("roe.yaml");
    std::fs::copy(source, &target).unwrap();
    target
}

/// Generates a keypair, signs `roe`, and returns the public key path.
fn keygen_and_sign(scratch: &Scratch, roe: &Path) -> PathBuf {
    let out = scratch.path("ops");
    let keygen = run(&["roe", "keygen", "--out", out.to_str().unwrap()]);
    assert!(keygen.status.success(), "{}", stderr(&keygen));

    let sign = run(&[
        "roe",
        "sign",
        roe.to_str().unwrap(),
        "--key",
        scratch.path("ops.key").to_str().unwrap(),
    ]);
    assert!(sign.status.success(), "{}", stderr(&sign));
    assert!(stdout(&sign).contains("signed"));
    scratch.path("ops.pub")
}

#[test]
fn keygen_writes_an_owner_only_secret_and_a_public_half() {
    let scratch = Scratch::new("keygen");
    let out = scratch.path("ops");

    let output = run(&["roe", "keygen", "--out", out.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));

    let secret = std::fs::read_to_string(scratch.path("ops.key")).unwrap();
    let public = std::fs::read_to_string(scratch.path("ops.pub")).unwrap();
    assert_eq!(secret.trim().len(), 64);
    assert_eq!(public.trim().len(), 64);
    assert_ne!(secret.trim(), public.trim());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(scratch.path("ops.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the secret key must be owner-only");
    }

    let again = run(&["roe", "keygen", "--out", out.to_str().unwrap()]);
    assert!(!again.status.success(), "a second keygen must refuse");
    assert!(stderr(&again).contains("refusing to overwrite"));
}

#[test]
fn sign_then_verify_succeeds_and_writes_a_detached_signature() {
    let scratch = Scratch::new("sign");
    let roe = copy_example(&scratch);
    let public = keygen_and_sign(&scratch, &roe);

    let sig = scratch.path("roe.yaml.sig");
    assert_eq!(std::fs::read_to_string(&sig).unwrap().trim().len(), 128);

    let verify = run(&[
        "roe",
        "verify",
        roe.to_str().unwrap(),
        "--pubkey",
        public.to_str().unwrap(),
    ]);
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(stdout(&verify).contains("signature valid"));
}

#[test]
fn a_single_edited_byte_breaks_the_signature() {
    let scratch = Scratch::new("tamper");
    let roe = copy_example(&scratch);
    let public = keygen_and_sign(&scratch, &roe);

    let text = std::fs::read_to_string(&roe).unwrap();
    std::fs::write(&roe, text.replace("ACME-EXTERNAL-Q4", "ACME-EXTERNAL-Q5")).unwrap();

    let verify = run(&[
        "roe",
        "verify",
        roe.to_str().unwrap(),
        "--pubkey",
        public.to_str().unwrap(),
    ]);
    assert!(!verify.status.success());
    assert!(stderr(&verify).contains("does not match its signature"));
}

#[test]
fn the_wrong_public_key_is_refused() {
    let scratch = Scratch::new("wrong-key");
    let roe = copy_example(&scratch);
    keygen_and_sign(&scratch, &roe);

    let other = scratch.path("other");
    assert!(run(&["roe", "keygen", "--out", other.to_str().unwrap()])
        .status
        .success());

    let verify = run(&[
        "roe",
        "verify",
        roe.to_str().unwrap(),
        "--pubkey",
        scratch.path("other.pub").to_str().unwrap(),
    ]);
    assert!(!verify.status.success());
    assert!(stderr(&verify).contains("does not match its signature"));
}

#[test]
fn a_missing_signature_is_an_error_not_a_pass() {
    let scratch = Scratch::new("no-sig");
    let roe = copy_example(&scratch);
    let public = keygen_and_sign(&scratch, &roe);
    std::fs::remove_file(scratch.path("roe.yaml.sig")).unwrap();

    let verify = run(&[
        "roe",
        "verify",
        roe.to_str().unwrap(),
        "--pubkey",
        public.to_str().unwrap(),
    ]);
    assert!(!verify.status.success());
    assert!(stderr(&verify).contains("roe.yaml.sig"));
}

#[test]
fn mission_refuses_a_tampered_roe_before_touching_the_model() {
    let scratch = Scratch::new("mission");
    let roe = copy_example(&scratch);
    let public = keygen_and_sign(&scratch, &roe);

    let text = std::fs::read_to_string(&roe).unwrap();
    std::fs::write(&roe, text.replace("ACME-EXTERNAL-Q4", "ACME-EXTERNAL-Q5")).unwrap();

    let output = Command::new(aegis())
        .args([
            "mission",
            "run",
            "--roe",
            roe.to_str().unwrap(),
            "--target",
            "acme.example",
            "--pubkey",
            public.to_str().unwrap(),
            "--out",
            scratch.path("reports").to_str().unwrap(),
        ])
        // No model configured: if the signature check did not run first, the
        // process would complain about AEGIS_LLM_PROVIDER instead.
        .env_remove("AEGIS_LLM_PROVIDER")
        .output()
        .expect("the aegis binary runs");

    assert!(!output.status.success());
    let message = stderr(&output);
    assert!(
        message.contains("does not match its signature"),
        "{message}"
    );
    assert!(!message.contains("AEGIS_LLM_PROVIDER"), "{message}");
}

#[test]
fn guard_serve_refuses_a_tampered_roe() {
    let scratch = Scratch::new("guard");
    let roe = copy_example(&scratch);
    let public = keygen_and_sign(&scratch, &roe);

    let text = std::fs::read_to_string(&roe).unwrap();
    std::fs::write(&roe, text.replace("ACME-EXTERNAL-Q4", "ACME-EXTERNAL-Q5")).unwrap();

    let output = run(&[
        "guard",
        "serve",
        "--roe",
        roe.to_str().unwrap(),
        "--pubkey",
        public.to_str().unwrap(),
        "--listen",
        "127.0.0.1:0",
        "--proxy-listen",
        "none",
        "--socks5-listen",
        "none",
        "--audit-log",
        "none",
    ]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("does not match its signature"));
}
