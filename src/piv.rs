//! A YubiKey's PIV applet over PC/SC: a slot's public key, the PIN, and a
//! signature. Every call runs inside one transaction, so nothing else on the
//! card can interleave.

use pcsc::{Context, MAX_BUFFER_SIZE, Protocols, Scope, ShareMode, Transaction};

pub const P384: u8 = 0x14;
pub const ED25519: u8 = 0xE0;
pub const AUTHENTICATION: u8 = 0x9A;
pub const SIGNATURE: u8 = 0x9C;

const AID: &[u8] = &[0xA0, 0x00, 0x00, 0x03, 0x08];
const SELECT: u8 = 0xA4;
const VERIFY: u8 = 0x20;
const AUTHENTICATE: u8 = 0x87;
const GET_METADATA: u8 = 0xF7;
const GET_RESPONSE: u8 = 0xC0;
const PIN: u8 = 0x80;
const OK: u16 = 0x9000;
const NO_KEY: u16 = 0x6A88;
const NO_TOUCH: u16 = 0x6982;
const NO_ANSWER: u16 = 0x6F00;

pub struct Piv<'a>(&'a Transaction<'a>);

/// Runs `f` against the first reader whose card answers to the PIV applet.
pub fn session<T>(f: impl FnOnce(&Piv) -> Result<T, String>) -> Result<T, String> {
    let ctx = Context::establish(Scope::User).map_err(|e| format!("pcsc: {e}"))?;
    let readers = ctx.list_readers_owned().unwrap_or_default();
    for reader in readers {
        let Ok(mut card) = ctx.connect(&reader, ShareMode::Shared, Protocols::ANY) else {
            continue;
        };
        let tx = card.transaction().map_err(|e| format!("pcsc: {e}"))?;
        let piv = Piv(&tx);
        if piv.apdu(SELECT, 0x04, 0x00, AID).is_ok() {
            return f(&piv);
        }
    }
    Err("no YubiKey with a PIV applet".into())
}

impl Piv<'_> {
    /// The slot's public key, if it holds one of this algorithm: the SEC1
    /// point of an EC key, or the 32 bytes of an Ed25519 one.
    pub fn public(&self, slot: u8, algorithm: u8) -> Result<Option<Vec<u8>>, String> {
        let meta = match self.apdu(GET_METADATA, 0x00, slot, &[]) {
            Err(NO_KEY) => return Ok(None),
            r => r.map_err(|sw| format!("slot {slot:02x}: metadata failed, {sw:04x}"))?,
        };
        if tlv(&meta, 0x01) != Some(&[algorithm][..]) {
            return Ok(None);
        }
        let key = tlv(&meta, 0x04).and_then(|k| tlv(k, 0x86));
        Ok(Some(key.ok_or("malformed slot metadata")?.to_vec()))
    }

    /// Opens the PIN-guarded slots with `pin`, but only while every try is
    /// left: a wrong PIN can cost one try, and never a second.
    pub fn unlock(&self, pin: &[u8]) -> Result<(), String> {
        if self.apdu(VERIFY, 0x00, PIN, &[]).is_ok() {
            return Ok(());
        }
        let meta = self
            .apdu(GET_METADATA, 0x00, PIN, &[])
            .map_err(|sw| format!("PIN metadata failed, {sw:04x}"))?;
        let Some(&[total, left]) = tlv(&meta, 0x06) else {
            return Err("malformed PIN metadata".into());
        };
        if left != total {
            return Err(format!(
                "the PIN has {left} of {total} tries left; enter it once by hand to restore them"
            ));
        }
        if pin.is_empty() || pin.len() > 8 {
            return Err("the PIN must be 1 to 8 bytes".into());
        }
        let mut padded = [0xFF; 8];
        padded[..pin.len()].copy_from_slice(pin);
        self.apdu(VERIFY, 0x00, PIN, &padded)
            .map(drop)
            .map_err(|sw| format!("the PIN was refused, {sw:04x}"))
    }

    /// The slot's signature over `message`: a digest for EC, the message
    /// itself for Ed25519. The card waits here for its touch.
    pub fn sign(&self, slot: u8, algorithm: u8, message: &[u8]) -> Result<Vec<u8>, String> {
        let mut challenge = vec![0x82, 0x00];
        put_tlv(&mut challenge, 0x81, message);
        let mut body = Vec::new();
        put_tlv(&mut body, 0x7C, &challenge);
        let reply = self
            .apdu(AUTHENTICATE, algorithm, slot, &body)
            .map_err(|sw| match sw {
                NO_TOUCH => format!("slot {slot:02x}: no touch"),
                sw => format!("slot {slot:02x}: signing failed, {sw:04x}"),
            })?;
        let sig = tlv(&reply, 0x7C).and_then(|r| tlv(r, 0x82));
        Ok(sig.ok_or("malformed signature from the card")?.to_vec())
    }

    fn apdu(&self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Result<Vec<u8>, u16> {
        let mut rest = data;
        while rest.len() > 255 {
            let (chunk, tail) = rest.split_at(255);
            match self.transmit(&command(0x10, ins, p1, p2, chunk))? {
                (_, OK) => rest = tail,
                (_, sw) => return Err(sw),
            }
        }
        let (mut out, mut sw) = self.transmit(&command(0x00, ins, p1, p2, rest))?;
        while sw >> 8 == 0x61 {
            let (more, next) = self.transmit(&command(0x00, GET_RESPONSE, 0, 0, &[]))?;
            out.extend_from_slice(&more);
            sw = next;
        }
        match sw {
            OK => Ok(out),
            sw => Err(sw),
        }
    }

    fn transmit(&self, apdu: &[u8]) -> Result<(Vec<u8>, u16), u16> {
        let mut buf = [0; MAX_BUFFER_SIZE];
        let reply = self.0.transmit(apdu, &mut buf).map_err(|_| NO_ANSWER)?;
        let (body, sw) = reply.split_last_chunk::<2>().ok_or(NO_ANSWER)?;
        Ok((body.to_vec(), u16::from_be_bytes(*sw)))
    }
}

fn command(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    let mut apdu = vec![cla, ins, p1, p2, data.len() as u8];
    apdu.extend_from_slice(data);
    apdu
}

fn put_tlv(buf: &mut Vec<u8>, tag: u8, value: &[u8]) {
    buf.push(tag);
    match value.len() {
        n @ 0..0x80 => buf.push(n as u8),
        n @ 0x80..0x100 => buf.extend_from_slice(&[0x81, n as u8]),
        n => buf.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
    }
    buf.extend_from_slice(value);
}

/// The value of the first `tag` among the BER-TLVs of `data`.
fn tlv(mut data: &[u8], tag: u8) -> Option<&[u8]> {
    loop {
        let (&t, rest) = data.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = match first {
            0x81 => (*rest.first()? as usize, &rest[1..]),
            0x82 => (
                u16::from_be_bytes(*rest.first_chunk()?) as usize,
                &rest[2..],
            ),
            n if n < 0x80 => (n as usize, rest),
            _ => return None,
        };
        let (value, rest) = rest.split_at_checked(len)?;
        if t == tag {
            return Some(value);
        }
        data = rest;
    }
}
