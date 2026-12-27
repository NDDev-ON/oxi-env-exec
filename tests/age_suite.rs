//! Optional `age` in-memory decryption integration and adversarial test suite.

#![cfg(all(target_os = "linux", feature = "age"))]
#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use age::secrecy::{ExposeSecret, SecretString};
use nix::fcntl::{OFlag, open};
use nix::sys::memfd::{MFdFlags, memfd_create};
use nix::sys::stat::Mode;
use nix::sys::statfs::{TMPFS_MAGIC, fstatfs};
use nix::unistd::mkfifo;
use oxi_env_exec::age_decrypt::AgeKeyring;
use oxi_env_exec::policy::{MAX_AGE_CIPHERTEXT_BYTES, MAX_ENV_SECRET_BYTES};
use zeroize::Zeroizing;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(base: &Path, label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!(
            "oxi-env-exec-age-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_oxi-env-exec")
}

fn encrypt_binary(recipient: &dyn age::Recipient, plaintext: &[u8]) -> Vec<u8> {
    let encryptor = age::Encryptor::with_recipients(std::iter::once(recipient)).expect("encryptor");
    let mut out = Vec::new();
    let mut writer = encryptor.wrap_output(&mut out).expect("wrap output");
    writer.write_all(plaintext).expect("write plaintext");
    writer.finish().expect("finish encryption");
    out
}

fn encrypt_armored(recipient: &dyn age::Recipient, plaintext: &[u8]) -> Vec<u8> {
    let encryptor = age::Encryptor::with_recipients(std::iter::once(recipient)).expect("encryptor");
    let mut out = Vec::new();
    let armor = age::armor::ArmoredWriter::wrap_output(&mut out, age::armor::Format::AsciiArmor)
        .expect("armor writer");
    let mut writer = encryptor.wrap_output(armor).expect("wrap armored output");
    writer.write_all(plaintext).expect("write plaintext");
    writer
        .finish()
        .expect("finish inner")
        .finish()
        .expect("finish armor");
    out
}

#[test]
fn age_binary_and_armored_round_trip_from_disk_ciphertext() {
    let shm_dir = TempDirGuard::new(Path::new("/dev/shm"), "id");
    let disk_dir = TempDirGuard::new(Path::new("/var/tmp"), "ct");

    let identity = age::pq::Identity::generate();
    let pubkey = identity.to_public();
    let key_text = format!(
        "# test identity\n{}\n",
        identity.to_string().expose_secret()
    );
    let id_path = shm_dir.path().join("age.key");
    fs::write(&id_path, key_text.as_bytes()).expect("write identity");
    fs::set_permissions(&id_path, fs::Permissions::from_mode(0o400)).expect("chmod identity");

    let env_secret = "age-env-canary-token-0123456789";
    let fd_secret =
        "-----BEGIN PRIVATE KEY-----\nAGE_FD_CANARY_887766\n-----END PRIVATE KEY-----\n";

    let env_ct = encrypt_binary(&pubkey, env_secret.as_bytes());
    let fd_ct = encrypt_armored(&pubkey, fd_secret.as_bytes());

    let env_ct_path = disk_dir.path().join("db.age");
    let fd_ct_path = disk_dir.path().join("tls.age.asc");
    fs::write(&env_ct_path, &env_ct).expect("write env ct");
    fs::write(&fd_ct_path, &fd_ct).expect("write fd ct");
    fs::set_permissions(&env_ct_path, fs::Permissions::from_mode(0o444)).expect("chmod ct");
    fs::set_permissions(&fd_ct_path, fs::Permissions::from_mode(0o444)).expect("chmod ct");

    let output = Command::new(bin_path())
        .args([
            "--age-identity-file",
            &id_path.display().to_string(),
            "--env-from-age",
            &format!("DB_PASS={}", env_ct_path.display()),
            "--fd-from-age",
            &format!("TLS_FD={}", fd_ct_path.display()),
            "--",
            "/bin/sh",
            "-c",
            "set -eu
if tr '\\0' '\\n' < /proc/self/environ | grep -q 'AGE_FD_CANARY_887766'; then
  echo FD_SECRET_LEAKED_TO_ENV >&2
  exit 21
fi
if tr '\\0' '\\n' < /proc/self/environ | grep -q 'AGE-SECRET-KEY-'; then
  echo IDENTITY_KEY_LEAKED_TO_ENV >&2
  exit 22
fi
printf '%s|' \"$DB_PASS\"
cat \"$TLS_FD\"",
        ])
        .output()
        .expect("run age round-trip");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expected = format!("{env_secret}|{fd_secret}");
    assert_eq!(output.stdout, expected.as_bytes());

    // Verify no extra files were created in disk_dir (zero plaintext staging on disk).
    let entries: Vec<_> = fs::read_dir(disk_dir.path())
        .expect("read disk_dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(entries.len(), 2);
}

fn generate_dynamic_x25519_identity() -> age::x25519::Identity {
    // Generate 32 random bytes from /dev/urandom and encode as a Bech32 AGE-SECRET-KEY-1...
    // string so tests exercise classic X25519 decryption dynamically without deprecated APIs
    // or hardcoded key material.
    let mut key_bytes = [0u8; 32];
    File::open("/dev/urandom")
        .expect("open /dev/urandom")
        .read_exact(&mut key_bytes)
        .expect("read 32 random bytes");

    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];

    fn polymod(values: &[u8]) -> u32 {
        let mut chk: u32 = 1;
        for &v in values {
            let top = chk >> 25;
            chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
            for (i, &g) in GEN.iter().enumerate() {
                if ((top >> i) & 1) != 0 {
                    chk ^= g;
                }
            }
        }
        chk
    }

    let hrp = b"age-secret-key-";
    let mut data5 = Vec::with_capacity(52);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in &key_bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data5.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data5.push(((acc << (5 - bits)) & 31) as u8);
    }

    let mut expand = Vec::with_capacity(hrp.len() * 2 + 1 + data5.len() + 6);
    for &c in hrp {
        expand.push(c >> 5);
    }
    expand.push(0);
    for &c in hrp {
        expand.push(c & 31);
    }
    expand.extend_from_slice(&data5);
    expand.extend_from_slice(&[0u8; 6]);
    let chk = polymod(&expand) ^ 1;
    for i in 0..6 {
        data5.push(((chk >> (5 * (5 - i))) & 31) as u8);
    }

    let mut encoded = String::from("age-secret-key-1");
    for &v in &data5 {
        encoded.push(CHARSET[usize::from(v)] as char);
    }
    encoded
        .to_ascii_uppercase()
        .parse::<age::x25519::Identity>()
        .expect("parse dynamic x25519 identity")
}

#[test]
fn age_classic_x25519_dynamic_round_trip() {
    let shm_dir = TempDirGuard::new(Path::new("/dev/shm"), "x25519-id");
    let disk_dir = TempDirGuard::new(Path::new("/var/tmp"), "x25519-ct");

    let identity = generate_dynamic_x25519_identity();
    let pubkey = identity.to_public();
    let id_str = identity.to_string().expose_secret().to_owned();

    // Library-level AgeKeyring decrypt check.
    let keyring = AgeKeyring::from_identity_bytes(Zeroizing::new(id_str.as_bytes().to_vec()))
        .expect("parse classic x25519 identity");
    assert_eq!(keyring.len(), 1);
    let ct_bin = encrypt_binary(&pubkey, b"classic-x25519-secret-77");
    let pt = keyring
        .decrypt_bounded(&ct_bin, MAX_ENV_SECRET_BYTES, "X25519_VAR")
        .expect("decrypt classic x25519 ciphertext");
    assert_eq!(pt.as_slice(), b"classic-x25519-secret-77");

    // End-to-end binary check with armored ciphertext on regular disk.
    let id_path = shm_dir.path().join("x25519.key");
    fs::write(&id_path, id_str.as_bytes()).expect("write x25519 id");
    fs::set_permissions(&id_path, fs::Permissions::from_mode(0o400)).expect("chmod x25519 id");

    let ct_path = disk_dir.path().join("x25519.age.asc");
    fs::write(&ct_path, encrypt_armored(&pubkey, b"classic-x25519-e2e")).expect("write ct");

    let out = Command::new(bin_path())
        .args([
            "--age-identity-file",
            &id_path.display().to_string(),
            "--env-from-age",
            &format!("CLASSIC_VAR={}", ct_path.display()),
            "--",
            "/bin/sh",
            "-c",
            "printf '%s' \"$CLASSIC_VAR\"",
        ])
        .output()
        .expect("run classic x25519 e2e");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"classic-x25519-e2e");
}

#[test]
fn age_post_quantum_mlkem768_x25519_round_trip() {
    let identity = age::pq::Identity::generate();
    let recipient = identity.to_public();
    let key_bytes = Zeroizing::new(identity.to_string().expose_secret().as_bytes().to_vec());
    let keyring = AgeKeyring::from_identity_bytes(key_bytes).expect("parse pq identity");
    assert_eq!(keyring.len(), 1);
    assert!(!format!("{keyring:?}").contains("AGE-SECRET-KEY-"));

    let ct = encrypt_binary(&recipient, b"post-quantum-secret-42");
    let pt = keyring
        .decrypt_bounded(&ct, MAX_ENV_SECRET_BYTES, "PQ_VAR")
        .expect("decrypt pq ciphertext");
    assert_eq!(pt.as_slice(), b"post-quantum-secret-42");
}

#[test]
fn age_identity_fd_reads_from_pipe_and_tmpfs_and_closes_fd_before_exec() {
    let shm_dir = TempDirGuard::new(Path::new("/dev/shm"), "id-fd");
    let disk_dir = TempDirGuard::new(Path::new("/var/tmp"), "ct-fd");

    let identity = age::pq::Identity::generate();
    let pubkey = identity.to_public();
    let id_str = identity.to_string().expose_secret().to_owned();

    let id_path = shm_dir.path().join("id.key");
    fs::write(&id_path, id_str.as_bytes()).expect("write id");
    fs::set_permissions(&id_path, fs::Permissions::from_mode(0o400)).expect("chmod id");

    let ct_path = disk_dir.path().join("s.age");
    fs::write(&ct_path, encrypt_binary(&pubkey, b"via-fd-secret")).expect("write ct");

    // Pass identity over FD 3 backed by a tmpfs 0400 file, verify secret decrypted AND
    // verify FD 3 is CLOSED in the exec'd child so the private key cannot be re-read!
    let script = format!(
        "exec '{}' --age-identity-fd 3 --env-from-age S='{}' -- /bin/sh -c 'if cat <&3 2>/dev/null; then echo ID_FD_STILL_OPEN >&2; exit 33; fi; printf \"%s\" \"$S\"' 3<'{}'",
        bin_path(),
        ct_path.display(),
        id_path.display()
    );
    let out = Command::new("/bin/sh")
        .args(["-c", &script])
        .output()
        .expect("run age-identity-fd tmpfs test");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"via-fd-secret");

    // Pass identity over FD 3 backed by an anonymous pipe (zero filesystem path for identity!).
    let out_pipe = Command::new("bash")
        .env("TEST_AGE_ID", &id_str)
        .args([
            "-c",
            &format!(
                "exec '{}' --age-identity-fd 3 --env-from-age S='{}' -- /bin/sh -c 'printf \"%s\" \"$S\"' 3< <(printf '%s\\n' \"$TEST_AGE_ID\")",
                bin_path(),
                ct_path.display()
            ),
        ])
        .output()
        .expect("run age-identity-fd pipe test");
    assert!(
        out_pipe.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_pipe.stderr)
    );
    assert_eq!(out_pipe.stdout, b"via-fd-secret");
}

#[test]
fn age_identity_fd_reads_from_memfd_and_closes_fd_before_exec() {
    let disk_dir = TempDirGuard::new(Path::new("/var/tmp"), "ct-memfd");

    let identity = age::pq::Identity::generate();
    let pubkey = identity.to_public();
    let id_str = identity.to_string().expose_secret().to_owned();

    let ct_path = disk_dir.path().join("memfd_secret.age");
    fs::write(&ct_path, encrypt_binary(&pubkey, b"via-memfd-identity-99")).expect("write ct");

    // Create an anonymous inheritable memfd (no MFD_CLOEXEC), populate it, rewind to 0, and
    // pass its FD number directly to oxi-env-exec --age-identity-fd.
    let raw_memfd = memfd_create(c"test-age-identity", MFdFlags::empty()).expect("memfd_create");
    let mut memfd_file = File::from(raw_memfd);
    memfd_file
        .write_all(id_str.as_bytes())
        .expect("write memfd identity");
    memfd_file
        .seek(SeekFrom::Start(0))
        .expect("rewind memfd identity");
    let fd_num = memfd_file.as_raw_fd();
    assert!(fd_num >= 3);

    let out = Command::new(bin_path())
        .args([
            "--age-identity-fd",
            &fd_num.to_string(),
            "--env-from-age",
            &format!("MEMFD_AGE_VAR={}", ct_path.display()),
            "--",
            "/bin/sh",
            "-c",
            &format!(
                "if cat <&{fd_num} 2>/dev/null; then echo MEMFD_ID_STILL_OPEN >&2; exit 44; fi; printf '%s' \"$MEMFD_AGE_VAR\""
            ),
        ])
        .output()
        .expect("run age-identity-fd memfd test");
    drop(memfd_file);

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"via-memfd-identity-99");
}

#[test]
fn age_identity_fd_rejects_world_writable_named_fifo_without_hanging() {
    let shm_dir = TempDirGuard::new(Path::new("/dev/shm"), "fifo-id");
    let disk_dir = TempDirGuard::new(Path::new("/var/tmp"), "fifo-ct");

    let identity = age::pq::Identity::generate();
    let ct_path = disk_dir.path().join("fifo.age");
    fs::write(
        &ct_path,
        encrypt_binary(&identity.to_public(), b"never-used"),
    )
    .expect("write ct");

    let fifo_path = shm_dir.path().join("world.fifo");
    mkfifo(&fifo_path, Mode::from_bits_truncate(0o666)).expect("mkfifo");
    fs::set_permissions(&fifo_path, fs::Permissions::from_mode(0o666)).expect("chmod 0666 fifo");

    // Open read-only non-blocking (inheritable, no O_CLOEXEC) with no writer attached.
    let fifo_fd = open(
        &fifo_path,
        OFlag::O_RDONLY | OFlag::O_NONBLOCK,
        Mode::empty(),
    )
    .expect("open fifo nonblock");
    let fd_num = fifo_fd.as_raw_fd();
    assert!(fd_num >= 3);

    let out = Command::new(bin_path())
        .args([
            "--age-identity-fd",
            &fd_num.to_string(),
            "--env-from-age",
            &format!("F_VAR={}", ct_path.display()),
            "--",
            "/bin/true",
        ])
        .output()
        .expect("run world-writable fifo test");
    drop(fifo_fd);

    assert_eq!(
        out.status.code(),
        Some(1),
        "world-writable named FIFO must fail fast with policy error, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn age_rejects_malformed_tampered_wrong_key_oversized_scrypt_and_unsafe_identity() {
    let shm_dir = TempDirGuard::new(Path::new("/dev/shm"), "neg-id");
    let disk_dir = TempDirGuard::new(Path::new("/var/tmp"), "neg-ct");

    let id1 = age::pq::Identity::generate();
    let id2 = age::pq::Identity::generate();
    let id1_str = id1.to_string().expose_secret().to_owned();

    let good_id = shm_dir.path().join("good.key");
    fs::write(&good_id, id1_str.as_bytes()).expect("write id1");
    fs::set_permissions(&good_id, fs::Permissions::from_mode(0o400)).expect("chmod id1");

    // 1. Wrong identity key.
    let wrong_ct_path = disk_dir.path().join("wrong.age");
    fs::write(
        &wrong_ct_path,
        encrypt_binary(&id2.to_public(), b"CANARY_WRONG_KEY_999"),
    )
    .expect("write wrong ct");
    let out_wrong = Command::new(bin_path())
        .args([
            "--age-identity-file",
            &good_id.display().to_string(),
            "--env-from-age",
            &format!("W={}", wrong_ct_path.display()),
            "--",
            "/bin/true",
        ])
        .output()
        .expect("wrong key");
    assert_eq!(out_wrong.status.code(), Some(1));
    let wrong_stderr = String::from_utf8_lossy(&out_wrong.stderr);
    assert!(!wrong_stderr.contains("CANARY_WRONG_KEY_999"));
    assert!(!wrong_stderr.contains("AGE-SECRET-KEY-"));

    // 2. Tampered ciphertext (flip last byte in AEAD tag).
    let mut tampered = encrypt_binary(&id1.to_public(), b"tamper-canary");
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    let tampered_path = disk_dir.path().join("tampered.age");
    fs::write(&tampered_path, &tampered).expect("write tampered");
    let out_tampered = Command::new(bin_path())
        .args([
            "--age-identity-file",
            &good_id.display().to_string(),
            "--env-from-age",
            &format!("T={}", tampered_path.display()),
            "--",
            "/bin/true",
        ])
        .output()
        .expect("tampered");
    assert_eq!(out_tampered.status.code(), Some(1));

    // 3. Garbage / malformed ciphertext.
    let bad_ct_path = disk_dir.path().join("garbage.age");
    fs::write(&bad_ct_path, b"not an age file at all").expect("write garbage");
    let out_bad = Command::new(bin_path())
        .args([
            "--age-identity-file",
            &good_id.display().to_string(),
            "--env-from-age",
            &format!("G={}", bad_ct_path.display()),
            "--",
            "/bin/true",
        ])
        .output()
        .expect("garbage");
    assert_eq!(out_bad.status.code(), Some(1));

    // 4. Oversized ciphertext (> 131072 bytes).
    let over_ct_path = disk_dir.path().join("oversized.age");
    fs::write(&over_ct_path, vec![b'A'; MAX_AGE_CIPHERTEXT_BYTES + 1]).expect("write oversized");
    let out_over = Command::new(bin_path())
        .args([
            "--age-identity-file",
            &good_id.display().to_string(),
            "--env-from-age",
            &format!("O={}", over_ct_path.display()),
            "--",
            "/bin/true",
        ])
        .output()
        .expect("oversized");
    assert_eq!(out_over.status.code(), Some(1));

    // 5. Decrypted plaintext violating env policy (contains newline) must fail without leaking plaintext.
    let nl_canary = "CANARY_AGE_NL_SECRET_112233";
    let nl_ct_path = disk_dir.path().join("nl.age");
    fs::write(
        &nl_ct_path,
        encrypt_binary(&id1.to_public(), format!("{nl_canary}\nline2").as_bytes()),
    )
    .expect("write nl ct");
    let out_nl = Command::new(bin_path())
        .args([
            "--age-identity-file",
            &good_id.display().to_string(),
            "--env-from-age",
            &format!("NL={}", nl_ct_path.display()),
            "--",
            "/bin/true",
        ])
        .output()
        .expect("nl ct");
    assert_eq!(out_nl.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&out_nl.stderr).contains(nl_canary));

    // 6. Decrypted plaintext exceeding MAX_ENV_SECRET_BYTES (4096) in --env-from-age rejected.
    let big_pt_path = disk_dir.path().join("bigpt.age");
    fs::write(
        &big_pt_path,
        encrypt_binary(&id1.to_public(), &vec![b'X'; MAX_ENV_SECRET_BYTES + 1]),
    )
    .expect("write big pt");
    let out_big_pt = Command::new(bin_path())
        .args([
            "--age-identity-file",
            &good_id.display().to_string(),
            "--env-from-age",
            &format!("BP={}", big_pt_path.display()),
            "--",
            "/bin/true",
        ])
        .output()
        .expect("big pt");
    assert_eq!(out_big_pt.status.code(), Some(1));

    // 7. Passphrase-encrypted (scrypt) ciphertext rejected fail-closed.
    let passphrase = SecretString::from("test-passphrase".to_owned());
    let scrypt_recipient = age::scrypt::Recipient::new(passphrase);
    let scrypt_ct = encrypt_binary(&scrypt_recipient, b"scrypt-secret");
    let scrypt_ct_path = disk_dir.path().join("scrypt.age");
    fs::write(&scrypt_ct_path, &scrypt_ct).expect("write scrypt ct");
    let out_scrypt = Command::new(bin_path())
        .args([
            "--age-identity-file",
            &good_id.display().to_string(),
            "--env-from-age",
            &format!("SC={}", scrypt_ct_path.display()),
            "--",
            "/bin/true",
        ])
        .output()
        .expect("scrypt");
    assert_eq!(out_scrypt.status.code(), Some(1));

    // 8. Identity file with mode 0644 rejected.
    let bad_mode_id = shm_dir.path().join("badmode.key");
    fs::write(&bad_mode_id, id1_str.as_bytes()).expect("write bad mode id");
    fs::set_permissions(&bad_mode_id, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    let ok_ct_path = disk_dir.path().join("ok.age");
    fs::write(&ok_ct_path, encrypt_binary(&id1.to_public(), b"ok")).expect("write ok ct");
    let out_bad_mode = Command::new(bin_path())
        .args([
            "--age-identity-file",
            &bad_mode_id.display().to_string(),
            "--env-from-age",
            &format!("OK={}", ok_ct_path.display()),
            "--",
            "/bin/true",
        ])
        .output()
        .expect("bad mode id");
    assert_eq!(out_bad_mode.status.code(), Some(1));

    // 9. Identity file via symlink rejected.
    let link_id = shm_dir.path().join("link.key");
    symlink(&good_id, &link_id).expect("symlink id");
    let out_link_id = Command::new(bin_path())
        .args([
            "--age-identity-file",
            &link_id.display().to_string(),
            "--env-from-age",
            &format!("OK={}", ok_ct_path.display()),
            "--",
            "/bin/true",
        ])
        .output()
        .expect("symlink id");
    assert_eq!(out_link_id.status.code(), Some(1));

    // 10. Identity file on persistent disk (/var/tmp non-tmpfs) rejected.
    let disk_id = disk_dir.path().join("disk.key");
    fs::write(&disk_id, id1_str.as_bytes()).expect("write disk id");
    fs::set_permissions(&disk_id, fs::Permissions::from_mode(0o400)).expect("chmod 400");
    let f = File::open(&disk_id).expect("open disk id");
    if fstatfs(&f).expect("fstatfs").filesystem_type() != TMPFS_MAGIC {
        let out_disk_id = Command::new(bin_path())
            .args([
                "--age-identity-file",
                &disk_id.display().to_string(),
                "--env-from-age",
                &format!("OK={}", ok_ct_path.display()),
                "--",
                "/bin/true",
            ])
            .output()
            .expect("disk id");
        assert_eq!(out_disk_id.status.code(), Some(1));
    }

    // 11. CLI flag contract checks (missing identity, unused identity, stdio fd < 3).
    for args in [
        vec!["--env-from-age", "OK=/var/tmp/x", "--", "/bin/true"],
        vec![
            "--age-identity-file",
            "/dev/shm/x",
            "--env-from-file",
            "OK=/dev/shm/y",
            "--",
            "/bin/true",
        ],
        vec![
            "--age-identity-fd",
            "0",
            "--env-from-age",
            "OK=/var/tmp/x",
            "--",
            "/bin/true",
        ],
        vec![
            "--age-identity-fd",
            "2",
            "--env-from-age",
            "OK=/var/tmp/x",
            "--",
            "/bin/true",
        ],
    ] {
        let out = Command::new(bin_path())
            .args(&args)
            .output()
            .expect("cli check");
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {args:?}");
    }
}
