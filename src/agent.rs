//! An ssh agent for the keys of a YubiKey's PIV applet, which asks no one:
//! the PIN comes from a file, and consent is the card's touch.
//!
//!   writ-agent SOCKET PIN SEED
//!
//! Slot 9a holds an ECDSA P-384 key, opened with the PIN in the file PIN.
//! Slot 9c holds the Ed25519 half of an ssh-mldsa44-ed25519 key; the ML-DSA-44
//! half grows from SEED, 32 bytes in base64. Neither the card nor the seed
//! alone can sign as it. Keys are read off the card for every request, and
//! no signature leaves unverified.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ml_dsa::common::getrandom::SysRng;
use ml_dsa::{Keypair, MlDsa44, SigningKey};
use sha2::{Digest, Sha384};
use writ::ssh::{self, COMPOSITE_LABEL, HYBRID, MAX_MESSAGE, Reader, put_string};

use crate::piv::{self, Piv};

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const P384: &[u8] = b"ecdsa-sha2-nistp384";
const USERAUTH_REQUEST: u8 = 50;

static CARD: Mutex<()> = Mutex::new(());

struct Files {
    pin: String,
    seed: String,
}

pub fn main(args: &[String]) -> Result<(), String> {
    let [socket, pin, seed] = args else {
        return Err("usage: writ-agent SOCKET PIN SEED".into());
    };
    let files: &'static Files = Box::leak(Box::new(Files {
        pin: pin.clone(),
        seed: seed.clone(),
    }));
    let _ = fs::remove_file(socket);
    let old = unsafe { libc::umask(0o177) };
    let listener = UnixListener::bind(socket).map_err(|e| format!("{socket}: {e}"));
    unsafe { libc::umask(old) };
    for stream in listener?.incoming().flatten() {
        std::thread::spawn(move || serve(stream, files));
    }
    Ok(())
}

fn serve(mut stream: UnixStream, files: &Files) -> io::Result<()> {
    loop {
        let mut len = [0; 4];
        stream.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_MESSAGE {
            return Ok(());
        }
        let mut msg = vec![0; len];
        stream.read_exact(&mut msg)?;
        let reply = answer(&msg, files).unwrap_or_else(|e| {
            eprintln!("{e}");
            vec![FAILURE]
        });
        stream.write_all(&(reply.len() as u32).to_be_bytes())?;
        stream.write_all(&reply)?;
    }
}

fn answer(msg: &[u8], files: &Files) -> Result<Vec<u8>, String> {
    let mut r = Reader(msg);
    match r.u8() {
        Some(REQUEST_IDENTITIES) => {
            let keys = card(|piv| keys(piv, files))?;
            let mut out = vec![IDENTITIES_ANSWER];
            out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
            for key in keys {
                put_string(&mut out, &key.blob);
                put_string(&mut out, key.comment.as_bytes());
            }
            Ok(out)
        }
        Some(SIGN_REQUEST) => {
            let (Some(blob), Some(data)) = (r.string(), r.string()) else {
                return Err("malformed sign request".into());
            };
            let sig = card(|piv| sign(piv, files, blob, data))?;
            if !ssh::verify(blob, data, &sig) {
                return Err("the card's signature does not verify; refused".into());
            }
            eprintln!("signed {}", describe(data));
            let mut out = vec![SIGN_RESPONSE];
            put_string(&mut out, &sig);
            Ok(out)
        }
        _ => Ok(vec![FAILURE]),
    }
}

fn card<T>(f: impl FnOnce(&Piv) -> Result<T, String>) -> Result<T, String> {
    let _held = CARD.lock().unwrap_or_else(|e| e.into_inner());
    piv::session(f)
}

struct Key {
    blob: Vec<u8>,
    comment: &'static str,
    hybrid: Option<SigningKey<MlDsa44>>,
}

fn keys(piv: &Piv, files: &Files) -> Result<Vec<Key>, String> {
    let mut keys = Vec::new();
    if let Some(point) = piv.public(piv::AUTHENTICATION, piv::P384)? {
        let mut blob = Vec::new();
        put_string(&mut blob, P384);
        put_string(&mut blob, b"nistp384");
        put_string(&mut blob, &point);
        keys.push(Key {
            blob,
            comment: "piv 9a",
            hybrid: None,
        });
    }
    if let (Some(seed), Some(ed)) = (seed(&files.seed), piv.public(piv::SIGNATURE, piv::ED25519)?) {
        let mldsa = SigningKey::<MlDsa44>::from_seed(&seed.into());
        let mut blob = Vec::new();
        put_string(&mut blob, HYBRID);
        put_string(
            &mut blob,
            &[mldsa.verifying_key().encode().as_slice(), &ed].concat(),
        );
        keys.push(Key {
            blob,
            comment: "piv 9c + ml-dsa",
            hybrid: Some(mldsa),
        });
    }
    Ok(keys)
}

fn seed(path: &str) -> Option<[u8; 32]> {
    let text = fs::read_to_string(path).ok()?;
    BASE64.decode(text.trim()).ok()?.try_into().ok()
}

fn sign(piv: &Piv, files: &Files, blob: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let key = keys(piv, files)?
        .into_iter()
        .find(|k| k.blob == blob)
        .ok_or("not a key on this card")?;
    match key.hybrid {
        Some(mldsa) => hybrid(&mldsa, data, |m| piv.sign(piv::SIGNATURE, piv::ED25519, m)),
        None => {
            let pin = fs::read_to_string(&files.pin).map_err(|e| format!("{}: {e}", files.pin))?;
            piv.unlock(pin.trim_end_matches('\n').as_bytes())?;
            let der = piv.sign(piv::AUTHENTICATION, piv::P384, &Sha384::digest(data))?;
            let mut out = Vec::new();
            put_string(&mut out, P384);
            put_string(&mut out, &mpints(&der).ok_or("malformed DER signature")?);
            Ok(out)
        }
    }
}

/// Both halves sign the same composite message: ML-DSA-44 here, Ed25519
/// wherever `ed` keeps its key.
fn hybrid(
    mldsa: &SigningKey<MlDsa44>,
    data: &[u8],
    ed: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<Vec<u8>, String> {
    let m = ssh::composite(data);
    let half = mldsa
        .expanded_key()
        .sign_randomized(&m, COMPOSITE_LABEL, &mut SysRng)
        .map_err(|e| format!("ml-dsa: {e}"))?;
    let mut out = Vec::new();
    put_string(&mut out, HYBRID);
    put_string(&mut out, &[half.encode().as_slice(), &ed(&m)?].concat());
    Ok(out)
}

/// An ECDSA signature from DER to ssh's two mpints. A DER INTEGER's body is
/// already an mpint: big-endian, minimal, a zero before a high bit.
fn mpints(der: &[u8]) -> Option<Vec<u8>> {
    let body = match der {
        [0x30, n, rest @ ..] if *n < 0x80 && rest.len() == *n as usize => rest,
        [0x30, 0x81, n, rest @ ..] if rest.len() == *n as usize => rest,
        _ => return None,
    };
    let mut out = Vec::new();
    let mut rest = body;
    for _ in 0..2 {
        let [0x02, n, tail @ ..] = rest else {
            return None;
        };
        let (int, tail) = tail.split_at_checked(*n as usize)?;
        put_string(&mut out, int);
        rest = tail;
    }
    rest.is_empty().then_some(out)
}

fn describe(data: &[u8]) -> String {
    if let Some(rest) = data.strip_prefix(b"SSHSIG") {
        let namespace = Reader(rest).string().unwrap_or_default();
        return format!("sshsig in {}", String::from_utf8_lossy(namespace));
    }
    if let Some(terms) = data.strip_prefix(b"writ-grant\0") {
        return format!("grant lease {}", String::from_utf8_lossy(terms));
    }
    let mut r = Reader(data);
    if r.string().is_some() && r.u8() == Some(USERAUTH_REQUEST) {
        let user = r.string().unwrap_or_default();
        return format!("ssh login as {}", String::from_utf8_lossy(user));
    }
    format!("{} unknown bytes", data.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_signatures_verify() {
        let mldsa = SigningKey::<MlDsa44>::from_seed(&[7; 32].into());
        let ed = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let mut blob = Vec::new();
        put_string(&mut blob, HYBRID);
        let (mldsa_key, ed_key) = (mldsa.verifying_key().encode(), ed.verifying_key());
        put_string(
            &mut blob,
            &[mldsa_key.as_slice(), ed_key.as_bytes()].concat(),
        );
        let sig = hybrid(&mldsa, b"data", |m| {
            use ed25519_dalek::Signer;
            Ok(ed.sign(m).to_bytes().to_vec())
        })
        .unwrap();
        assert!(ssh::verify(&blob, b"data", &sig));
        assert!(!ssh::verify(&blob, b"other", &sig));
    }

    #[test]
    fn der_becomes_mpints() {
        let der = [0x30, 0x08, 0x02, 0x02, 0x00, 0x80, 0x02, 0x02, 0x01, 0x02];
        let mut want = Vec::new();
        put_string(&mut want, &[0x00, 0x80]);
        put_string(&mut want, &[0x01, 0x02]);
        assert_eq!(mpints(&der), Some(want));
        assert_eq!(mpints(&der[..9]), None);
    }

    #[test]
    fn signed_data_is_named() {
        let mut sshsig = b"SSHSIG".to_vec();
        put_string(&mut sshsig, b"git");
        assert_eq!(describe(&sshsig), "sshsig in git");
        assert_eq!(describe(b"writ-grant\0b 9"), "grant lease b 9");
        let mut auth = Vec::new();
        put_string(&mut auth, b"session");
        auth.push(USERAUTH_REQUEST);
        put_string(&mut auth, b"jack");
        assert_eq!(describe(&auth), "ssh login as jack");
    }
}
