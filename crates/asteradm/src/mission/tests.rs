use super::*;
use aster_mesh::ReferenceProvisioner;

#[test]
fn encryption_roundtrip_recovers_same_mission() {
    assert!(rustix::process::geteuid().is_root());
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).unwrap();
    let original = ReferenceProvisioner::from_seed(*seed).unwrap();
    let encrypted = encrypt(&seed).unwrap();
    let mut child = Command::new("systemd-creds")
        .args([
            "--no-ask-password",
            "--name=root-secret.cred",
            "decrypt",
            "-",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&encrypted).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "systemd-creds decrypt failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let decrypted = Zeroizing::new(output.stdout);
    assert!(decrypted.as_slice() == seed.as_slice());
    let recovered =
        ReferenceProvisioner::from_seed(decrypted.as_slice().try_into().unwrap()).unwrap();
    // Debug contains public mission and authority identifiers, with secrets redacted.
    assert_eq!(format!("{original:?}"), format!("{recovered:?}"));
}
