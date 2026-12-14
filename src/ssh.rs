//! The ssh-agent protocol's two requests a grant needs, and verifying what
//! comes back. The agent is whatever SSH_AUTH_SOCK names, which a forward
//! points at the machine you sit at.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ml_dsa::MlDsa44;
use p256::ecdsa::signature::Verifier;
use sha2::{Digest, Sha256, Sha512};

pub const SIGNERS: &str = "/etc/writ/signers";
const MAX_FILE: u64 = 1 << 16;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
pub const MAX_MESSAGE: usize = 1 << 18;
const USER_PRESENT: u8 = 0x01;
pub const HYBRID: &[u8] = b"ssh-mldsa44-ed25519";
pub const MLDSA_KEY: usize = 1312;
pub const MLDSA_SIG: usize = 2420;
pub const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

pub fn sign(data: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let allowed = keys(&read(SIGNERS).map_err(|e| format!("{SIGNERS}: {e}"))?);
    let mut agent = Agent::connect().map_err(|e| e.to_string())?;
    let key = agent
        .keys()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|k| allowed.contains(k))
        .ok_or("no key in the ssh agent is a signer")?;
    let sig = agent.sign(&key, data).map_err(|e| e.to_string())?;
    Ok((key, sig))
}

pub fn keys(signers: &str) -> Vec<Vec<u8>> {
    signers
        .lines()
        .filter_map(|line| BASE64.decode(line.split_whitespace().nth(1)?).ok())
        .collect()
}

pub fn read(path: &str) -> io::Result<String> {
    bounded(fs::File::open(path)?)
}

pub fn bounded(file: fs::File) -> io::Result<String> {
    if file.metadata()?.len() > MAX_FILE {
        return Err(io::Error::other("too large"));
    }
    io::read_to_string(file)
}

pub struct Agent(UnixStream);

impl Agent {
    pub fn connect() -> io::Result<Self> {
        let path = std::env::var_os("SSH_AUTH_SOCK")
            .filter(|p| !p.is_empty())
            .ok_or_else(|| io::Error::other("no ssh agent: SSH_AUTH_SOCK is unset"))?;
        Ok(Self(UnixStream::connect(path)?))
    }

    pub fn keys(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let reply = self.request(&[REQUEST_IDENTITIES])?;
        let mut r = Reader(&reply);
        if r.u8() != Some(IDENTITIES_ANSWER) {
            return Err(io::Error::other("the ssh agent would not list its keys"));
        }
        let n = r.u32().ok_or_else(malformed)?;
        (0..n)
            .map(|_| {
                let key = r.string().ok_or_else(malformed)?.to_vec();
                r.string().ok_or_else(malformed)?;
                Ok(key)
            })
            .collect()
    }

    pub fn sign(&mut self, key: &[u8], data: &[u8]) -> io::Result<Vec<u8>> {
        let mut req = vec![SIGN_REQUEST];
        put_string(&mut req, key);
        put_string(&mut req, data);
        req.extend_from_slice(&0u32.to_be_bytes());
        let reply = self.request(&req)?;
        let mut r = Reader(&reply);
        if r.u8() != Some(SIGN_RESPONSE) {
            return Err(io::Error::other("the ssh agent refused to sign"));
        }
        Ok(r.string().ok_or_else(malformed)?.to_vec())
    }

    fn request(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        let mut msg = (body.len() as u32).to_be_bytes().to_vec();
        msg.extend_from_slice(body);
        self.0.write_all(&msg)?;
        let mut len = [0; 4];
        self.0.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_MESSAGE {
            return Err(malformed());
        }
        let mut reply = vec![0; len];
        self.0.read_exact(&mut reply)?;
        Ok(reply)
    }
}

fn malformed() -> io::Error {
    io::Error::other("malformed ssh agent reply")
}

/// Whether `sig`, from the agent, is `key`'s signature of `data`. Security
/// keys must also say a person touched them.
pub fn verify(key: &[u8], data: &[u8], sig: &[u8]) -> bool {
    verify_inner(key, data, sig).unwrap_or(false)
}

fn verify_inner(key: &[u8], data: &[u8], sig: &[u8]) -> Option<bool> {
    let mut k = Reader(key);
    let kind = k.string()?;
    let mut s = Reader(sig);
    if s.string()? != kind {
        return Some(false);
    }
    let rs = s.string()?;
    Some(match kind {
        b"ecdsa-sha2-nistp256" => {
            k.expect(b"nistp256")?;
            let point = k.string()?;
            k.end()?;
            s.end()?;
            ecdsa256(point, data, rs)?
        }
        b"ecdsa-sha2-nistp384" => {
            k.expect(b"nistp384")?;
            let point = k.string()?;
            k.end()?;
            s.end()?;
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()?;
            let (r, s) = scalars::<48>(rs)?;
            let sig = p384::ecdsa::Signature::from_scalars(r, s).ok()?;
            key.verify(data, &sig).is_ok()
        }
        HYBRID => {
            let key = k.string()?;
            k.end()?;
            s.end()?;
            hybrid(key, data, rs)?
        }
        b"sk-ecdsa-sha2-nistp256@openssh.com" => {
            k.expect(b"nistp256")?;
            let point = k.string()?;
            let application = k.string()?;
            k.end()?;
            let flags = s.u8()?;
            let counter = s.u32()?;
            s.end()?;
            let mut signed = Sha256::digest(application).to_vec();
            signed.push(flags);
            signed.extend_from_slice(&counter.to_be_bytes());
            signed.extend_from_slice(&Sha256::digest(data));
            flags & USER_PRESENT != 0 && ecdsa256(point, &signed, rs)?
        }
        _ => false,
    })
}

/// What both halves of an ssh-mldsa44-ed25519 signature sign, per
/// draft-ietf-lamps-pq-composite-sigs with an empty context.
pub fn composite(data: &[u8]) -> Vec<u8> {
    [
        b"CompositeAlgorithmSignatures2025",
        COMPOSITE_LABEL,
        &[0],
        &Sha512::digest(data),
    ]
    .concat()
}

fn hybrid(key: &[u8], data: &[u8], sig: &[u8]) -> Option<bool> {
    let (mldsa_key, ed_key) = key.split_at_checked(MLDSA_KEY)?;
    let (mldsa_sig, ed_sig) = sig.split_at_checked(MLDSA_SIG)?;
    let mldsa_key = ml_dsa::VerifyingKey::<MlDsa44>::decode(&mldsa_key.try_into().ok()?);
    let mldsa_sig = ml_dsa::Signature::<MlDsa44>::decode(&mldsa_sig.try_into().ok()?)?;
    let ed_key = ed25519_dalek::VerifyingKey::from_bytes(ed_key.try_into().ok()?).ok()?;
    let ed_sig = ed25519_dalek::Signature::from_bytes(ed_sig.try_into().ok()?);
    let m = composite(data);
    Some(
        mldsa_key.verify_with_context(&m, COMPOSITE_LABEL, &mldsa_sig)
            && ed_key.verify_strict(&m, &ed_sig).is_ok(),
    )
}

fn ecdsa256(point: &[u8], data: &[u8], rs: &[u8]) -> Option<bool> {
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()?;
    let (r, s) = scalars::<32>(rs)?;
    let sig = p256::ecdsa::Signature::from_scalars(r, s).ok()?;
    Some(key.verify(data, &sig).is_ok())
}

// r and s are ssh mpints: big-endian, a leading zero when the top bit is set.
fn scalars<const N: usize>(rs: &[u8]) -> Option<([u8; N], [u8; N])> {
    let mut r = Reader(rs);
    let (a, b) = (fixed::<N>(r.string()?)?, fixed::<N>(r.string()?)?);
    r.end()?;
    Some((a, b))
}

fn fixed<const N: usize>(mpint: &[u8]) -> Option<[u8; N]> {
    let digits = match mpint {
        [0, rest @ ..] => rest,
        _ => mpint,
    };
    let mut out = [0; N];
    out.get_mut(N.checked_sub(digits.len())?..)?
        .copy_from_slice(digits);
    Some(out)
}

pub fn put_string(buf: &mut Vec<u8>, s: &[u8]) {
    buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
    buf.extend_from_slice(s);
}

pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    pub fn u32(&mut self) -> Option<u32> {
        let (n, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*n))
    }

    pub fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        let (s, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(s)
    }

    pub fn expect(&mut self, want: &[u8]) -> Option<()> {
        (self.string()? == want).then_some(())
    }

    pub fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;

    fn mpint(bytes: &[u8]) -> Vec<u8> {
        let mut v = bytes.to_vec();
        while v.len() > 1 && v[0] == 0 && v[1] & 0x80 == 0 {
            v.remove(0);
        }
        if v[0] & 0x80 != 0 {
            v.insert(0, 0);
        }
        v
    }

    fn rs(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, &mpint(r));
        put_string(&mut out, &mpint(s));
        out
    }

    pub fn p256_key(seed: u8) -> (p256::ecdsa::SigningKey, Vec<u8>) {
        let sk = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
        let point = sk.verifying_key().to_encoded_point(false);
        let mut blob = Vec::new();
        put_string(&mut blob, b"ecdsa-sha2-nistp256");
        put_string(&mut blob, b"nistp256");
        put_string(&mut blob, point.as_bytes());
        (sk, blob)
    }

    pub fn p256_sign(sk: &p256::ecdsa::SigningKey, data: &[u8]) -> Vec<u8> {
        let sig: p256::ecdsa::Signature = sk.sign(data);
        let (r, s) = sig.split_bytes();
        let mut out = Vec::new();
        put_string(&mut out, b"ecdsa-sha2-nistp256");
        put_string(&mut out, &rs(&r, &s));
        out
    }

    fn sk_key(seed: u8) -> (p256::ecdsa::SigningKey, Vec<u8>) {
        let sk = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
        let point = sk.verifying_key().to_encoded_point(false);
        let mut blob = Vec::new();
        put_string(&mut blob, b"sk-ecdsa-sha2-nistp256@openssh.com");
        put_string(&mut blob, b"nistp256");
        put_string(&mut blob, point.as_bytes());
        put_string(&mut blob, b"ssh:");
        (sk, blob)
    }

    fn sk_sign(sk: &p256::ecdsa::SigningKey, data: &[u8], flags: u8) -> Vec<u8> {
        let mut signed = Sha256::digest(b"ssh:").to_vec();
        signed.push(flags);
        signed.extend_from_slice(&7u32.to_be_bytes());
        signed.extend_from_slice(&Sha256::digest(data));
        let sig: p256::ecdsa::Signature = sk.sign(&signed);
        let (r, s) = sig.split_bytes();
        let mut out = Vec::new();
        put_string(&mut out, b"sk-ecdsa-sha2-nistp256@openssh.com");
        put_string(&mut out, &rs(&r, &s));
        out.push(flags);
        out.extend_from_slice(&7u32.to_be_bytes());
        out
    }

    #[test]
    fn ecdsa_p256() {
        let (sk, key) = p256_key(1);
        let sig = p256_sign(&sk, b"data");
        assert!(verify(&key, b"data", &sig));
        assert!(!verify(&key, b"other", &sig));
        let (_, stranger) = p256_key(2);
        assert!(!verify(&stranger, b"data", &sig));
    }

    #[test]
    fn ecdsa_p384() {
        use p384::ecdsa::signature::Signer;
        let sk = p384::ecdsa::SigningKey::from_slice(&[3; 48]).unwrap();
        let point = sk.verifying_key().to_encoded_point(false);
        let mut key = Vec::new();
        put_string(&mut key, b"ecdsa-sha2-nistp384");
        put_string(&mut key, b"nistp384");
        put_string(&mut key, point.as_bytes());
        let sig: p384::ecdsa::Signature = sk.sign(b"data");
        let (r, s) = sig.split_bytes();
        let mut blob = Vec::new();
        put_string(&mut blob, b"ecdsa-sha2-nistp384");
        put_string(&mut blob, &rs(&r, &s));
        assert!(verify(&key, b"data", &blob));
        assert!(!verify(&key, b"other", &blob));
    }

    #[test]
    fn security_keys_need_a_touch() {
        let (sk, key) = sk_key(4);
        assert!(verify(&key, b"data", &sk_sign(&sk, b"data", USER_PRESENT)));
        assert!(!verify(&key, b"data", &sk_sign(&sk, b"data", 0)));
        assert!(!verify(
            &key,
            b"other",
            &sk_sign(&sk, b"data", USER_PRESENT)
        ));
    }

    // Signs with the real agent, which takes a touch: cargo test -- --ignored
    #[test]
    #[ignore]
    fn the_agent_signs_what_we_verify() {
        let mut agent = Agent::connect().unwrap();
        let key = agent.keys().unwrap().remove(0);
        let sig = agent.sign(&key, b"writ test").unwrap();
        assert!(verify(&key, b"writ test", &sig));
        assert!(!verify(&key, b"writ tset", &sig));
    }

    fn vector(name: &str) -> Vec<u8> {
        let json = include_str!("testdata/composite.json");
        let at = json.find(&format!("\"{name}\": \"")).unwrap() + name.len() + 5;
        BASE64
            .decode(&json[at..at + json[at..].find('"').unwrap()])
            .unwrap()
    }

    fn blob(kind: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, kind);
        put_string(&mut out, body);
        out
    }

    #[test]
    fn hybrid_verifies_the_draft_vector() {
        let (pk, m, s) = (vector("pk"), vector("m"), vector("s"));
        assert!(verify(&blob(HYBRID, &pk), &m, &blob(HYBRID, &s)));
        assert!(!verify(&blob(HYBRID, &pk), b"other", &blob(HYBRID, &s)));
        let mut half = s.clone();
        half[MLDSA_SIG + 1] ^= 1;
        assert!(!verify(&blob(HYBRID, &pk), &m, &blob(HYBRID, &half)));
        let with_context = vector("sWithContext");
        assert!(!verify(
            &blob(HYBRID, &pk),
            &m,
            &blob(HYBRID, &with_context)
        ));
    }

    // ssh-keygen -t mldsa44-ed25519, then -Y sign: the key, what was signed,
    // and the signature, as OpenSSH 10.6 put them on the wire.
    #[test]
    fn hybrid_verifies_openssh() {
        let lines: Vec<_> = include_str!("testdata/openssh.txt")
            .lines()
            .map(|l| BASE64.decode(l).unwrap())
            .collect();
        let [key, data, sig] = &lines[..] else {
            panic!()
        };
        assert!(verify(key, data, sig));
        assert!(!verify(key, b"other", sig));
    }

    #[test]
    fn hybrid_keys_grow_from_their_seeds() {
        let (pk, sk) = (vector("pk"), vector("sk"));
        use ml_dsa::Keypair;
        let mldsa = ml_dsa::SigningKey::<MlDsa44>::from_seed(&sk[..32].try_into().unwrap());
        let ed = ed25519_dalek::SigningKey::from_bytes(sk[32..].try_into().unwrap());
        let grown = [
            mldsa.verifying_key().encode().as_slice(),
            ed.verifying_key().as_bytes(),
        ]
        .concat();
        assert_eq!(grown, pk);
    }

    #[test]
    fn trailing_bytes_fail() {
        let (sk, key) = p256_key(5);
        let mut sig = p256_sign(&sk, b"data");
        sig.push(0);
        assert!(!verify(&key, b"data", &sig));
    }
}
