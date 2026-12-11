//! Root for a few hours on a touch. `grant` has the ssh agent sign a lease
//! with a key listed in SIGNERS; polkit runs `grant check` and lets the
//! lease's owner act as root while it holds. A lease holds for one boot, and
//! never longer than HOURS from when it is checked.

use std::fs;
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use crate::ssh::{self, Agent};

const DIR: &str = "/run/grant";
const LEASE: &str = "/run/grant/lease";
const SIGNERS: &str = "/etc/writ/signers";
const HOURS: u64 = 4;
const CONTEXT: &[u8] = b"writ-grant\0";
const MAX_FILE: u64 = 1 << 16;

pub fn main(args: &[String]) -> Result<(), String> {
    match args {
        [] => grant().map(|()| eprintln!("root for {HOURS}h")),
        [cmd] if cmd == "check" => valid().then_some(()).ok_or_else(String::new),
        [cmd] if cmd == "off" => match fs::remove_file(LEASE) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        },
        _ => Err("usage: grant [check | off]".into()),
    }
}

/// Whether a lease holds now, for the agent to skip asking.
pub fn valid() -> bool {
    let (Ok(lease), Ok(signers), Some(boot)) = (read(LEASE), read(SIGNERS), boot()) else {
        return false;
    };
    holds(&lease, &signers, &boot, now())
}

/// Has the agent sign a new lease, which takes a touch.
pub fn grant() -> Result<(), String> {
    let signers = read(SIGNERS).map_err(|e| format!("{SIGNERS}: {e}"))?;
    let allowed = keys(&signers);
    let mut agent = Agent::connect().map_err(|e| e.to_string())?;
    let key = agent
        .keys()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|k| allowed.contains(k))
        .ok_or("no key in the ssh agent may grant root")?;
    let boot = boot().ok_or("no boot id")?;
    let terms = format!("{boot} {}", now() + HOURS * 3600);
    let sig = agent
        .sign(&key, &signed(&terms))
        .map_err(|e| e.to_string())?;
    let lease = format!(
        "{terms}\n{}\n{}\n",
        BASE64.encode(&key),
        BASE64.encode(&sig)
    );
    let next = format!("{DIR}/.lease");
    let mut file = fs::File::create(&next).map_err(|e| format!("{next}: {e}"))?;
    file.write_all(lease.as_bytes())
        .and_then(|()| fs::rename(&next, LEASE))
        .map_err(|e| format!("{LEASE}: {e}"))
}

fn holds(lease: &str, signers: &str, boot: &str, now: u64) -> bool {
    let mut lines = lease.lines();
    let (Some(terms), Some(key), Some(sig), None) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return false;
    };
    let mut fields = terms.split(' ');
    let (Some(lease_boot), Some(until), None) = (fields.next(), fields.next(), fields.next())
    else {
        return false;
    };
    let Ok(until) = until.parse::<u64>() else {
        return false;
    };
    let (Ok(key), Ok(sig)) = (BASE64.decode(key), BASE64.decode(sig)) else {
        return false;
    };
    lease_boot == boot
        && now < until
        && until <= now + HOURS * 3600
        && keys(signers).contains(&key)
        && ssh::verify(&key, &signed(terms), &sig)
}

fn signed(terms: &str) -> Vec<u8> {
    [CONTEXT, terms.as_bytes()].concat()
}

// Lines of an authorized_keys file, without options: type, key, comment.
fn keys(signers: &str) -> Vec<Vec<u8>> {
    signers
        .lines()
        .filter_map(|line| BASE64.decode(line.split_whitespace().nth(1)?).ok())
        .collect()
}

fn read(path: &str) -> io::Result<String> {
    let file = fs::File::open(path)?;
    if file.metadata()?.len() > MAX_FILE {
        return Err(io::Error::other("too large"));
    }
    io::read_to_string(file)
}

fn boot() -> Option<String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(id.trim().to_owned())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::tests::{p256_key, p256_sign};

    const BOOT: &str = "ba769584-85b8-45c9-9686-3017691565be";
    const NOW: u64 = 1_800_000_000;

    fn setup(until: u64, boot: &str) -> (String, String) {
        let (sk, key) = p256_key(9);
        let terms = format!("{boot} {until}");
        let sig = p256_sign(&sk, &signed(&terms));
        let lease = format!("{terms}\n{}\n{}\n", BASE64.encode(&key), BASE64.encode(&sig));
        let signers = format!("ecdsa-sha2-nistp256 {} test\n", BASE64.encode(&key));
        (lease, signers)
    }

    #[test]
    fn a_fresh_lease_holds() {
        let (lease, signers) = setup(NOW + 3600, BOOT);
        assert!(holds(&lease, &signers, BOOT, NOW));
    }

    #[test]
    fn a_lease_ends() {
        let (lease, signers) = setup(NOW + 3600, BOOT);
        assert!(!holds(&lease, &signers, BOOT, NOW + 3600));
    }

    #[test]
    fn a_lease_dies_with_its_boot() {
        let (lease, signers) = setup(NOW + 3600, BOOT);
        assert!(!holds(&lease, &signers, "another-boot", NOW));
    }

    #[test]
    fn a_lease_cannot_run_past_the_window() {
        let (lease, signers) = setup(NOW + HOURS * 3600 + 1, BOOT);
        assert!(!holds(&lease, &signers, BOOT, NOW));
    }

    #[test]
    fn edited_terms_fail() {
        let (lease, signers) = setup(NOW + 3600, BOOT);
        let edited = lease.replacen(&(NOW + 3600).to_string(), &(NOW + 60).to_string(), 1);
        assert!(!holds(&edited, &signers, BOOT, NOW));
    }

    #[test]
    fn only_listed_keys_grant() {
        let (lease, _) = setup(NOW + 3600, BOOT);
        let (_, stranger) = p256_key(10);
        let signers = format!("ecdsa-sha2-nistp256 {}\n", BASE64.encode(&stranger));
        assert!(!holds(&lease, &signers, BOOT, NOW));
    }

    #[test]
    fn extra_lines_fail() {
        let (lease, signers) = setup(NOW + 3600, BOOT);
        assert!(!holds(&format!("{lease}more\n"), &signers, BOOT, NOW));
    }
}
