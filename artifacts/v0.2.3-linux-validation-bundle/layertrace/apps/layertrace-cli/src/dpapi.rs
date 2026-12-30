//! Windows DPAPI helpers (user scope).
//!
//! Private key seeds are encrypted with `CryptProtectData` under the current
//! Windows user. A copied key file is useless to another user or machine.
//! Like `job_object`, this is an FFI module: every `unsafe` block is justified
//! locally and all return values are checked.

use std::io;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

/// Copy a DPAPI output blob and release the OS allocation.
fn take_output(output: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    if output.pbData.is_null() || output.cbData == 0 {
        return Vec::new();
    }
    // SAFETY: DPAPI returned a buffer of cbData bytes allocated by LocalAlloc;
    // it is copied before being freed exactly once.
    let copied =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    // SAFETY: the pointer comes from the DPAPI output and is owned here.
    unsafe {
        LocalFree(output.pbData as *mut core::ffi::c_void);
    }
    copied
}

/// Encrypt `plaintext` for the current Windows user.
pub fn protect(plaintext: &[u8], entropy: &[u8]) -> io::Result<Vec<u8>> {
    let input = blob(plaintext);
    let entropy = blob(entropy);
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: input and entropy point to live slices for the duration of the
    // call; output is written by DPAPI and freed by `take_output`.
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            &entropy,
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(take_output(output))
}

/// Decrypt a DPAPI blob produced by [`protect`] for the current user.
pub fn unprotect(ciphertext: &[u8], entropy: &[u8]) -> io::Result<Vec<u8>> {
    let input = blob(ciphertext);
    let entropy = blob(entropy);
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: same invariants as `protect`; the description out-pointer is
    // optional and we pass null.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            &entropy,
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(take_output(output))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTROPY: &[u8] = b"layertrace.signing.v1";

    #[test]
    fn roundtrip_for_the_current_user() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let protected = protect(secret, ENTROPY).unwrap();
        assert_ne!(protected, secret);
        assert_eq!(unprotect(&protected, ENTROPY).unwrap(), secret);
    }

    #[test]
    fn wrong_entropy_and_tampering_fail() {
        let protected = protect(b"secret seed material", ENTROPY).unwrap();
        assert!(unprotect(&protected, b"other entropy").is_err());

        let mut tampered = protected.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(unprotect(&tampered, ENTROPY).is_err());

        assert!(unprotect(&protected[..protected.len() / 2], ENTROPY).is_err());
    }

    #[test]
    fn empty_input_roundtrips() {
        let protected = protect(b"", ENTROPY).unwrap();
        assert_eq!(unprotect(&protected, ENTROPY).unwrap(), b"");
    }
}
