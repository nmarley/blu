//! Passphrase-based encryption helpers using the age crate.
//!
//! These functions protect the global identity file
//! (`$XDG_DATA_HOME/blu/identity.age`) with scrypt-derived keys. They are not
//! part of the data encryption path (which uses the KEK/DEK envelope
//! scheme via `DekProvider`).
//!
//! New encryptions pin the scrypt work factor to at least
//! [`MIN_SCRYPT_WORK_FACTOR`] (N = 2^18 = 262,144) so protection stays
//! consistent regardless of what the auto-calibration heuristic picks on a
//! given machine. Decryption reads the work factor from the file header and
//! accepts anything up to [`MAX_SCRYPT_WORK_FACTOR`] (N = 2^22 = 4,194,304):
//! the ceiling bounds the CPU and memory a hostile file can demand, and it
//! sits above the floor so every file we write can be read back anywhere.

use std::io::{Read, Write};

use crate::error::BluError;

/// Minimum scrypt work factor (log2 N) for new encryptions.
///
/// The age spec default is 18 (N = 262,144, roughly 1 second on
/// modern hardware). The auto-calibration in `age::scrypt::Recipient`
/// can pick lower values on slower machines; this constant ensures we
/// never go below a reasonable floor.
pub const MIN_SCRYPT_WORK_FACTOR: u8 = 18;

/// Maximum scrypt work factor (log2 N) accepted on decryption.
///
/// The work factor is read from the file header, so without a ceiling a
/// malicious file could demand hours of CPU and tens of GiB of RAM. 2^22 is
/// roughly 16 seconds of calibrated work on a modern machine, matching the
/// bound `age::scrypt::Identity` applies by itself.
///
/// The ceiling must stay at or above [`MIN_SCRYPT_WORK_FACTOR`].
/// `age::scrypt::Identity` derives its own default ceiling as four above its
/// calibration target, and that target drops on unoptimized debug builds and
/// slower CPUs. If the ceiling fell below the floor, we would write an
/// identity file at work factor 18 and then refuse to read it back.
pub const MAX_SCRYPT_WORK_FACTOR: u8 = 22;

// The ceiling must never fall below the floor, or we would write files we
// cannot read back.
const _: () = assert!(MAX_SCRYPT_WORK_FACTOR >= MIN_SCRYPT_WORK_FACTOR);

/// Decrypt some bytes using a passphrase.
pub fn passphrase_decrypt(data: &[u8], passphrase: &str) -> Result<Vec<u8>, BluError> {
    let decryptor = age::Decryptor::new(data)?;

    let mut identity = age::scrypt::Identity::new(passphrase.to_owned().into());
    identity.set_max_work_factor(MAX_SCRYPT_WORK_FACTOR);

    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|e| match e {
            // The scrypt stanza's file key failed to unwrap, which for a
            // passphrase-encrypted file means the passphrase is wrong.
            age::DecryptError::DecryptionFailed => BluError::WrongPassphrase,
            // Excessive work, invalid headers, invalid MACs, and I/O faults
            // are not passphrase problems; keep the real detail.
            other => BluError::from(other),
        })?;

    let mut decrypted = vec![];
    // The input is an in-memory slice, so a read error here can only mean a
    // corrupt or truncated payload (AEAD tag mismatch or a missing final
    // chunk), never a real I/O fault. Report it as a decryption failure
    // instead of a generic I/O error.
    reader
        .read_to_end(&mut decrypted)
        .map_err(|e| BluError::DecryptionFailed(e.to_string()))?;

    Ok(decrypted)
}

/// Encrypt some bytes using a passphrase.
///
/// Uses `age::scrypt::Recipient` directly (instead of the convenience
/// `Encryptor::with_user_passphrase`) so we can pin the work factor
/// to [`MIN_SCRYPT_WORK_FACTOR`].
pub fn passphrase_encrypt(data: &[u8], passphrase: &str) -> Result<Vec<u8>, BluError> {
    let mut recipient = age::scrypt::Recipient::new(passphrase.to_owned().into());
    recipient.set_work_factor(MIN_SCRYPT_WORK_FACTOR);

    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))?;

    let mut encrypted = vec![];
    let mut writer = encryptor.wrap_output(&mut encrypted)?;
    writer.write_all(data)?;
    writer.finish()?;

    Ok(encrypted)
}

#[cfg(test)]
mod test {
    use super::*;

    const TEST_PASSPHRASE: &str = "correct horse battery staple";
    /// Work factor for tests that must stay fast. Well under the production
    /// floor, so these tests finish in milliseconds even unoptimized.
    const FAST_WORK_FACTOR: u8 = 10;

    /// Encrypt with an explicit work factor, bypassing the production floor.
    fn encrypt_with_work_factor(data: &[u8], passphrase: &str, log_n: u8) -> Vec<u8> {
        let mut recipient = age::scrypt::Recipient::new(passphrase.to_owned().into());
        recipient.set_work_factor(log_n);

        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .unwrap();

        let mut encrypted = vec![];
        let mut writer = encryptor.wrap_output(&mut encrypted).unwrap();
        writer.write_all(data).unwrap();
        writer.finish().unwrap();

        encrypted
    }

    /// Rewrite the `log_n` argument of the scrypt stanza in an age header,
    /// leaving the payload alone. Lets a test present a header claiming more
    /// work than we accept without actually performing that work.
    fn with_header_work_factor(encrypted: &[u8], log_n: u8) -> Vec<u8> {
        let mac_start = encrypted
            .windows(4)
            .position(|window| window == b"--- ")
            .expect("age header MAC line");
        let header_len = mac_start
            + encrypted[mac_start..]
                .iter()
                .position(|&byte| byte == b'\n')
                .expect("terminated age header MAC line")
            + 1;

        let header = std::str::from_utf8(&encrypted[..header_len]).expect("ASCII age header");
        let patched = header.replacen(&format!(" {FAST_WORK_FACTOR}\n"), &format!(" {log_n}\n"), 1);

        let mut out = patched.into_bytes();
        out.extend_from_slice(&encrypted[header_len..]);
        out
    }

    #[test]
    fn passphrase_decrypt_wrong_passphrase_returns_wrong_passphrase() {
        let encrypted = encrypt_with_work_factor(b"secret", "right passphrase", FAST_WORK_FACTOR);

        let err = super::passphrase_decrypt(&encrypted, "wrong passphrase").unwrap_err();
        assert!(
            matches!(err, BluError::WrongPassphrase),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn passphrase_decrypt_excessive_work_is_not_wrong_passphrase() {
        let encrypted = encrypt_with_work_factor(b"secret", TEST_PASSPHRASE, FAST_WORK_FACTOR);
        // One step past the accepted ceiling.
        let excessive = with_header_work_factor(&encrypted, MAX_SCRYPT_WORK_FACTOR + 1);

        let err = super::passphrase_decrypt(&excessive, TEST_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, BluError::DecryptionFailed(_)),
            "excessive work must not look like a wrong passphrase: {err:?}"
        );
    }

    #[test]
    fn passphrase_decrypt_truncated_payload_errors() {
        let encrypted =
            encrypt_with_work_factor(b"secret payload", TEST_PASSPHRASE, FAST_WORK_FACTOR);
        let truncated = &encrypted[..encrypted.len() - 8];

        let err = super::passphrase_decrypt(truncated, TEST_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, BluError::DecryptionFailed(_)),
            "truncated payload must surface as a decryption failure: {err:?}"
        );
    }

    #[test]
    #[ignore] // slow (scrypt)
    fn passphrase_round_trip() {
        let data: [u8; 16] = [
            0xde, 0xae, 0xbe, 0xef, 0xde, 0xae, 0xbe, 0xef, 0xde, 0xae, 0xbe, 0xef, 0xbe, 0xef,
            0xbe, 0xef,
        ];
        let encrypted = super::passphrase_encrypt(&data, TEST_PASSPHRASE).unwrap();
        let decrypted = super::passphrase_decrypt(&encrypted, TEST_PASSPHRASE).unwrap();

        assert_eq!(decrypted, &data[..]);
    }
}
