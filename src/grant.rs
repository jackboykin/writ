//! Root on a touch, asked for by hand. The ssh agent signs a lease with a
//! key in SIGNERS, and polkit runs `grant --check PID` before it would ask:
//!
//!   grant COMMAND...   for COMMAND alone, which runs as this very process
//!   grant 30m          for any of your processes, a while, at most 4h
//!
//! Every lease ends with the boot.

use std::fs;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use crate::ssh::{self, SIGNERS, keys, read};

const DIR: &str = "/run/grant";
const LONGEST: u64 = 4 * 3600;
const ONCE: u64 = 60;
const CONTEXT: &[u8] = b"writ-grant\0";

pub fn main(args: &[String]) -> Result<(), String> {
    match args {
        [flag] if flag == "--off" => match fs::remove_file(path(None)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        },
        [flag, pid] if flag == "--check" => match pid.parse().is_ok_and(valid) {
            true => Ok(()),
            false => Err(String::new()),
        },
        [time] if let Some(secs) = seconds(time) => {
            if secs > LONGEST {
                return Err(format!("at most {}h", LONGEST / 3600));
            }
            sign(secs, None)?;
            eprintln!("root for {time}");
            Ok(())
        }
        [command, rest @ ..] if !command.starts_with('-') => {
            let me = Process::of(std::process::id()).ok_or("cannot read this process")?;
            sweep();
            sign(ONCE, Some(me))?;
            Err(Command::new(command).args(rest).exec().to_string())
        }
        _ => Err("usage: grant COMMAND... | TIME | --off".into()),
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct Process {
    pid: u32,
    start: u64,
}

impl Process {
    fn of(pid: u32) -> Option<Self> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The name, field 2, may hold spaces and parentheses. Field 22 is
        // when the process started.
        let after = &stat[stat.rfind(')')? + 2..];
        let start = after.split(' ').nth(19)?.parse().ok()?;
        Some(Self { pid, start })
    }
}

fn path(holder: Option<Process>) -> String {
    match holder {
        None => format!("{DIR}/lease"),
        Some(p) => format!("{DIR}/{}", p.pid),
    }
}

fn seconds(time: &str) -> Option<u64> {
    let (n, unit) = time.split_at_checked(time.len().checked_sub(1)?)?;
    let scale = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return None,
    };
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse::<u64>().ok()?.checked_mul(scale)
}

fn valid(pid: u32) -> bool {
    let (Ok(signers), Ok(boot), Some(subject)) = (read(SIGNERS), boot(), Process::of(pid)) else {
        return false;
    };
    [None, Some(subject)]
        .into_iter()
        .filter_map(|holder| read(&path(holder)).ok())
        .any(|text| holds(&text, &signers, &boot, now(), subject))
}

fn sign(secs: u64, holder: Option<Process>) -> Result<(), String> {
    let mut terms = format!("{} {}", boot()?, now() + secs);
    if let Some(p) = holder {
        terms += &format!(" {} {}", p.pid, p.start);
    }
    let (key, sig) = ssh::sign(&signed(&terms))?;
    let text = format!(
        "{terms}\n{}\n{}\n",
        BASE64.encode(&key),
        BASE64.encode(&sig)
    );
    let path = path(holder);
    let next = format!("{path}.next");
    let mut file = fs::File::create(&next).map_err(|e| format!("{next}: {e}"))?;
    file.write_all(text.as_bytes())
        .and_then(|()| fs::rename(&next, &path))
        .map_err(|e| format!("{path}: {e}"))
}

fn sweep() {
    let Ok(dir) = fs::read_dir(DIR) else { return };
    for entry in dir.flatten() {
        let pid = entry.file_name().to_str().and_then(|n| n.parse().ok());
        if pid.is_some_and(|pid| Process::of(pid).is_none()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn holds(text: &str, signers: &str, boot: &str, now: u64, subject: Process) -> bool {
    let mut lines = text.lines();
    let (Some(terms), Some(key), Some(sig), None) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return false;
    };
    let mine = [subject.pid.to_string(), subject.start.to_string()];
    let (lease_boot, until, longest) = match terms.split(' ').collect::<Vec<_>>()[..] {
        [b, u] => (b, u, LONGEST),
        [b, u, pid, start] if [pid, start] == mine => (b, u, ONCE),
        _ => return false,
    };
    let (Ok(until), Ok(key), Ok(sig)) =
        (until.parse::<u64>(), BASE64.decode(key), BASE64.decode(sig))
    else {
        return false;
    };
    lease_boot == boot
        && now < until
        && until <= now + longest
        && keys(signers).contains(&key)
        && ssh::verify(&key, &signed(terms), &sig)
}

fn signed(terms: &str) -> Vec<u8> {
    [CONTEXT, terms.as_bytes()].concat()
}

fn boot() -> Result<String, String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|e| e.to_string())?;
    Ok(id.trim().to_owned())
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

    const ME: Process = Process {
        pid: 4242,
        start: 777,
    };

    fn setup(until: u64, boot: &str) -> (String, String) {
        lease(&format!("{boot} {until}"))
    }

    fn lease(terms: &str) -> (String, String) {
        let (sk, key) = p256_key(9);
        let sig = p256_sign(&sk, &signed(terms));
        let lease = format!(
            "{terms}\n{}\n{}\n",
            BASE64.encode(&key),
            BASE64.encode(&sig)
        );
        let signers = format!("ecdsa-sha2-nistp256 {} test\n", BASE64.encode(&key));
        (lease, signers)
    }

    #[test]
    fn a_fresh_lease_holds() {
        let (lease, signers) = setup(NOW + 3600, BOOT);
        assert!(holds(&lease, &signers, BOOT, NOW, ME));
    }

    #[test]
    fn a_lease_ends() {
        let (lease, signers) = setup(NOW + 3600, BOOT);
        assert!(!holds(&lease, &signers, BOOT, NOW + 3600, ME));
    }

    #[test]
    fn a_lease_dies_with_its_boot() {
        let (lease, signers) = setup(NOW + 3600, BOOT);
        assert!(!holds(&lease, &signers, "another-boot", NOW, ME));
    }

    #[test]
    fn a_lease_cannot_run_past_the_window() {
        let (lease, signers) = setup(NOW + LONGEST + 1, BOOT);
        assert!(!holds(&lease, &signers, BOOT, NOW, ME));
    }

    #[test]
    fn edited_terms_fail() {
        let (lease, signers) = setup(NOW + 3600, BOOT);
        let edited = lease.replacen(&(NOW + 3600).to_string(), &(NOW + 60).to_string(), 1);
        assert!(!holds(&edited, &signers, BOOT, NOW, ME));
    }

    #[test]
    fn only_listed_keys_grant() {
        let (lease, _) = setup(NOW + 3600, BOOT);
        let (_, stranger) = p256_key(10);
        let signers = format!("ecdsa-sha2-nistp256 {}\n", BASE64.encode(&stranger));
        assert!(!holds(&lease, &signers, BOOT, NOW, ME));
    }

    #[test]
    fn extra_lines_fail() {
        let (lease, signers) = setup(NOW + 3600, BOOT);
        assert!(!holds(&format!("{lease}more\n"), &signers, BOOT, NOW, ME));
    }

    #[test]
    fn a_command_holds_alone() {
        let (lease, signers) = lease(&format!("{BOOT} {} 4242 777", NOW + 30));
        assert!(holds(&lease, &signers, BOOT, NOW, ME));
        let reused = Process {
            pid: 4242,
            start: 778,
        };
        assert!(!holds(&lease, &signers, BOOT, NOW, reused));
        let other = Process {
            pid: 4243,
            start: 777,
        };
        assert!(!holds(&lease, &signers, BOOT, NOW, other));
    }

    #[test]
    fn a_command_lease_is_short() {
        let (lease, signers) = lease(&format!("{BOOT} {} 4242 777", NOW + ONCE + 1));
        assert!(!holds(&lease, &signers, BOOT, NOW, ME));
    }

    #[test]
    fn this_process_reads_itself() {
        let me = Process::of(std::process::id()).unwrap();
        assert_eq!(Process::of(me.pid), Some(me));
    }

    #[test]
    fn times_read_plainly() {
        assert_eq!(seconds("90s"), Some(90));
        assert_eq!(seconds("30m"), Some(1800));
        assert_eq!(seconds("4h"), Some(14400));
        assert_eq!(seconds("h"), None);
        assert_eq!(seconds("4"), None);
        assert_eq!(seconds("-4h"), None);
        assert_eq!(seconds("run0"), None);
        assert_eq!(seconds("4é"), None);
    }
}
