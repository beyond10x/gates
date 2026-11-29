//! Adversary case, pass 2 of `story:hex-path-components`: memory `run` holds per
//! line of a unit. Each measurement runs in a child process of the test binary, because it
//! reads the process's peak resident set, which any concurrent test would disturb.
use b10x_gates::{
    git::Unit,
    policy::{Policy, Repository},
    scan::{self, SecretFinding, SecretScanner},
};
use std::{collections::BTreeMap, fs, process::Command};

const REPOSITORY: &str = "example/repository";
const MIB: usize = 1024 * 1024;
const SIZE: usize = 4 * MIB;
const CHILD: &str = "adv_line_memory_child";

struct NoSecrets;
impl SecretScanner for NoSecrets {
    fn scan(&mut self, _: &[Unit]) -> anyhow::Result<Vec<SecretFinding>> {
        Ok(vec![])
    }
}

fn policy() -> Policy {
    Policy {
        version: 1,
        nonce: "synthetic-policy-nonce-for-local-test-1234".into(),
        forbidden_literals: vec![["synthetic", "restricted", "identifier"].join("-")],
        forbidden_patterns: vec![],
        allow_patterns: vec![],
        repositories: BTreeMap::from([(
            REPOSITORY.into(),
            Repository {
                id: "123".into(),
                baseline: "0".repeat(40),
            },
        )]),
        signers: BTreeMap::new(),
        exceptions: vec![],
    }
}

fn status_kib(field: &str) -> usize {
    fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap()
}

/// Peak resident growth, in bytes, while `run` scans `bytes`.
fn peak_growth(bytes: Vec<u8>) -> usize {
    let u = Unit {
        location: "file:sample".into(),
        bytes,
        workflow: false,
        inherited: None,
    };
    let p = policy();
    // Writing 5 resets the peak resident set to the current one (Linux 4.0+).
    fs::write("/proc/self/clear_refs", "5").unwrap();
    let before = status_kib("VmRSS:");
    let report = scan::run(&p, REPOSITORY, &[u], &mut NoSecrets).unwrap();
    assert!(report.findings.is_empty());
    (status_kib("VmHWM:").saturating_sub(before)) * 1024
}

/// The base code streamed the unit's lines. `run` now collects every line of every
/// non-binary unit into a `Vec<&[u8]>` before the decoded and soft-wrap passes,
/// whether either finds anything or not: 16 bytes per line, so a unit of empty
/// lines costs about 16 times its size (a 128 MiB blob, about 2 GiB).
#[test]
fn adv_run_memory_does_not_grow_with_the_number_of_lines() {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            crate::test_name(module_path!(), CHILD).as_str(),
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "child failed\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let measured = |name: &str| -> usize {
        stdout
            .lines()
            .find_map(|line| line.split(&format!("{name}=")).nth(1))
            .unwrap_or_else(|| panic!("no {name} measurement\n{stdout}"))
            .trim()
            .parse()
            .unwrap()
    };
    let (control, empty) = (measured("CONTROL_BYTES"), measured("EMPTY_BYTES"));
    assert!(
        empty < control + 4 * SIZE,
        "a {} MiB unit of empty lines grew the peak resident set by {} MiB; \
         the same size in 4 KiB lines by {} MiB",
        SIZE / MIB,
        empty / MIB,
        control / MIB
    );
}

#[test]
#[ignore = "child process entry point: run by adv_run_memory_does_not_grow_with_the_number_of_lines"]
fn adv_line_memory_child() {
    // Control: the same size in 4 KiB lines.
    let mut long = Vec::with_capacity(SIZE);
    while long.len() < SIZE {
        long.extend(std::iter::repeat_n(b'x', 4095));
        long.push(b'\n');
    }
    let control = peak_growth(long);
    let empty = peak_growth(vec![b'\n'; SIZE]);
    println!("CONTROL_BYTES={control}");
    println!("EMPTY_BYTES={empty}");
}
