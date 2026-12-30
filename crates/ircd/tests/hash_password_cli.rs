//! `ircd hash-password`: password on stdin, only the PHC hash on stdout.

use std::io::Write;
use std::process::{Command, Stdio};

fn run(args: &[&str], stdin: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ircd"))
        .arg("hash-password")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn hash_password_reads_stdin_and_prints_only_the_hash() {
    let out = run(&[], b"example-not-a-real-password\n");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let hash = stdout.trim_end_matches('\n');
    assert_eq!(stdout.lines().count(), 1, "one line: {stdout:?}");
    assert!(hash.starts_with("$argon2id$v=19$"), "{hash}");
    assert!(!stdout.contains("example-not-a-real-password"));
    assert!(ircd::password::verify_password(hash, "example-not-a-real-password"));
    assert!(!ircd::password::verify_password(hash, "example-not-a-real-password\n"));
    ircd::password::validate_stored(hash).unwrap();

    // CRLF is stripped the same way.
    let out = run(&[], b"example-not-a-real-password\r\n");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(ircd::password::verify_password(
        stdout.trim_end(),
        "example-not-a-real-password"
    ));
}

#[test]
fn hash_password_refuses_argv_and_empty_input() {
    let out = run(&["example-not-a-real-password"], b"");
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());

    let out = run(&[], b"\n");
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
}
