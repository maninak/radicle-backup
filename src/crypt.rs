//! Encryption of the archive, and where the passphrase for it comes from.

use std::cell::RefCell;
#[cfg(feature = "cli")]
use std::collections::BTreeMap;
use std::io::{self, Read, Seek, Write};
#[cfg(feature = "cli")]
use std::path::Path;
use std::path::PathBuf;
use std::str::FromStr;
#[cfg(feature = "cli")]
use std::sync::{Arc, Mutex};

use age::secrecy::{ExposeSecret as _, SecretBox, SecretString};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Environment variable holding the archive passphrase, for cron jobs that cannot be asked.
pub const ARCHIVE_PASSPHRASE_ENV: &str = "RAD_BACKUP_PASSPHRASE";
/// Environment variable `rad` itself reads for the key passphrase, honoured so that a
/// scheduled run needs no terminal.
pub const KEY_PASSPHRASE_ENV: &str = "RAD_PASSPHRASE";
/// Environment variable holding the passphrase that unlocks a `--identity` key file.
///
/// This variable stays apart from `ARCHIVE_PASSPHRASE_ENV`, because swapping the two fails
/// silently. A timer that verifies its own recipient-encrypted archives needs both.
pub const IDENTITY_PASSPHRASE_ENV: &str = "RAD_BACKUP_IDENTITY_PASSPHRASE";

/// How an archive is protected.
#[derive(Clone)]
pub enum Encryption {
    /// A passphrase only a person holds. The default.
    Passphrase(Zeroizing<String>),
    /// age recipients: `age1...` keys, or `ssh-ed25519 AAAA...` public keys, so an archive can
    /// be encrypted to another machine or to a friend holding escrow.
    Recipients(Vec<String>),
    /// No encryption. Only ever chosen explicitly, because an archive holds the identity's
    /// private key.
    Plaintext,
}

impl Encryption {
    pub fn is_encrypted(&self) -> bool {
        !matches!(self, Self::Plaintext)
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Passphrase(_) => "passphrase",
            Self::Recipients(_) => "recipients",
            Self::Plaintext => "none",
        }
    }
}

/// Prints only the mode label. A derived `Debug` would print the passphrase `Zeroizing` wraps
/// into any log, panic message or `dbg!` that formats an `Encryption`.
impl std::fmt::Debug for Encryption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Encryption::{}", self.label())
    }
}

/// The writing half of the container, owning the layer on the output so that finishing is
/// one call whatever the encryption mode.
pub enum Sink<'a> {
    Plaintext(Box<dyn Write + 'a>),
    Encrypted(Box<age::stream::StreamWriter<Box<dyn Write + 'a>>>),
}

impl<'a> Sink<'a> {
    /// Opens the encryption layer over `output`.
    ///
    /// `work_factor` pins a passphrase archive's scrypt work factor. `None` takes age's timing
    /// of this machine, capped at 20 and, in the CLI on Linux, at what half the free memory holds, which
    /// is what `rad-backup` writes. A pin suits a writer whose archives must open on slower
    /// devices, such as a browser.
    pub fn new(
        output: Box<dyn Write + 'a>,
        encryption: &Encryption,
        work_factor: Option<u8>,
    ) -> Result<Self> {
        let encryptor = match (encryption, work_factor) {
            (Encryption::Plaintext, None) => return Ok(Self::Plaintext(output)),
            // age's `with_user_passphrase` is this same recipient at age's timed work factor,
            // so the factor is the only part of the header the choice changes
            (Encryption::Passphrase(passphrase), work_factor) => {
                let work_factor = match work_factor {
                    Some(pinned) => pinned,
                    None => fitted_work_factor()?,
                };
                let recipient = pinned_recipient(passphrase, work_factor)?;
                age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))?
            }
            (Encryption::Recipients(specs), None) => {
                let recipients = parse_recipients(specs)?;
                let recipient_refs: Vec<&dyn age::Recipient> =
                    recipients.iter().map(std::convert::AsRef::as_ref).collect();
                age::Encryptor::with_recipients(recipient_refs.into_iter())?
            }
            // Refused rather than ignored, because the caller believes it chose how hard the
            // archive is to open
            (Encryption::Plaintext | Encryption::Recipients(_), Some(_)) => {
                return Err(Error::refused(
                    "a scrypt work factor was given for an archive that has no passphrase",
                    "give a work factor only with a passphrase",
                ));
            }
        };
        // This error is pathless, because `output` may be any sink and the failure is age
        // setting up its own stream
        Ok(Self::Encrypted(Box::new(
            encryptor.wrap_output(output).map_err(Error::PathlessIo)?,
        )))
    }

    /// Closes the encryption layer. Every writing path must end here, because a sink dropped
    /// without it leaves a truncated archive that does not decrypt.
    pub fn finish(self) -> Result<()> {
        match self {
            Self::Plaintext(mut output) => output.flush().map_err(Error::PathlessIo),
            Self::Encrypted(writer) => {
                let mut output = writer.finish().map_err(Error::PathlessIo)?;
                output.flush().map_err(Error::PathlessIo)
            }
        }
    }
}

/// A passphrase recipient with its scrypt work factor pinned.
///
/// age panics on a factor of 0 or of 64 and above, so those are refused here instead.
fn pinned_recipient(
    passphrase: &Zeroizing<String>,
    work_factor: u8,
) -> Result<age::scrypt::Recipient> {
    if !(1..64).contains(&work_factor) {
        return Err(Error::refused(
            format!("{work_factor} is not a scrypt work factor age can write"),
            "give a work factor from 1 to 63",
        ));
    }
    let mut recipient = age::scrypt::Recipient::new(SecretString::from(passphrase.to_string()));
    recipient.set_work_factor(work_factor);
    Ok(recipient)
}

impl Write for Sink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plaintext(w) => w.write(buf),
            Self::Encrypted(w) => w.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plaintext(w) => w.flush(),
            Self::Encrypted(w) => w.flush(),
        }
    }
}

/// The private keys offered for an archive encrypted to a recipient, and what unlocks one that
/// is itself passphrase-protected.
///
/// A passphrase-protected ssh key is the common case. Without the unlocking half, an archive
/// written with `--recipient <ssh pubkey>` cannot be opened by the holder of the right key.
#[derive(Clone, Default)]
pub struct Identities {
    /// The key files named by `--identity`, in the order they were given.
    pub files: Vec<PathBuf>,
    /// A file holding the passphrase for those keys, for a run with nobody at the terminal.
    pub passphrase_file: Option<PathBuf>,
    /// Whether there is anybody to prompt. When false, a locked key fails at once, so a timer
    /// never blocks on a question nobody answers.
    pub is_interactive: bool,
}

/// The scrypt work factor `rad backup move` encrypts a passphrase archive at, whatever this
/// machine's speed: about 256 MiB and a second. The archive's whole journey is to another
/// machine, and 18 is what Grove opens on any device, a phone included.
pub const MOVE_WORK_FACTOR: u8 = 18;

/// The highest scrypt work factor this tool raises age's limit to, about 4 GiB of memory.
/// age's own documentation calls values above 22 a denial-of-service risk
const MAX_SCRYPT_WORK_FACTOR: u8 = 22;

/// The highest scrypt work factor written without a pin, 1 GiB of memory. age's scrypt cannot
/// allocate the 2 GiB of factor 21 on wasm32, so a browser could not open such an archive.
const MAX_WRITTEN_WORK_FACTOR: u8 = 20;

/// The lowest work factor free memory pushes a written archive down to, 64 MiB.
const MIN_FITTED_WORK_FACTOR: u8 = 16;

/// The work factor written when age's probed `target` is outside what age can produce, 256 MiB.
const FALLBACK_WORK_FACTOR: u8 = 18;

/// The bytes scrypt allocates at a work factor, `128 * r * 2^work_factor` with age's r of 8.
pub(crate) fn scrypt_memory(work_factor: u8) -> u64 {
    1024u64 << work_factor
}

/// The work factor a passphrase archive is written at without a pin: age's `timed` one, at
/// most [`MAX_WRITTEN_WORK_FACTOR`], and at most what half of `free_memory` bytes holds, though
/// never below [`MIN_FITTED_WORK_FACTOR`] for memory's sake. Unknown free memory sets no limit.
/// The `bool` is whether free memory lowered the factor.
fn written_work_factor(timed: u8, free_memory: Option<u64>) -> (u8, bool) {
    let work_factor = timed.min(MAX_WRITTEN_WORK_FACTOR);
    let Some(free) = free_memory else {
        return (work_factor, false);
    };
    let fits = (MIN_FITTED_WORK_FACTOR..=MAX_WRITTEN_WORK_FACTOR)
        .rev()
        .find(|&candidate| scrypt_memory(candidate) <= free / 2)
        .unwrap_or(MIN_FITTED_WORK_FACTOR);
    if fits < work_factor {
        (fits, true)
    } else {
        (work_factor, false)
    }
}

/// age's own one-second work factor for this machine, the one `with_user_passphrase` writes.
///
/// age keeps its timing private, and reports it only beside a refusal, so this offers a
/// well-formed stanza at work factor 1 to an identity that accepts no work at all.
fn timed_work_factor() -> Result<u8> {
    use age::Identity as _;

    let mut probe = age::scrypt::Identity::new(SecretString::from(String::new()));
    probe.set_max_work_factor(0);
    let stanza = age_core::format::Stanza {
        tag: "scrypt".to_string(),
        // 22 base64 characters are age's 16-byte salt
        args: vec!["A".repeat(22), "1".to_string()],
        body: vec![0; age_core::format::FILE_KEY_BYTES + 16],
    };
    match probe.unwrap_stanza(&stanza) {
        Some(Err(age::DecryptError::ExcessiveWork { target, .. })) => {
            // age guarantees nothing about `target`, and its timing loop starts at 10 and only
            // rises. A value outside what a work factor can be means an age change altered what
            // it reports, and trusting it could write a weak archive without a word, so write
            // the fallback and say so. Only the CLI can say it, so a library build falls back
            // silently, to the same 18 age itself writes where it cannot time the machine.
            if (10..=63).contains(&target) {
                Ok(target)
            } else {
                #[cfg(feature = "cli")]
                crate::term::warn_without_a_term(&format!(
                    "age reported a scrypt work factor of {target} for this machine, which it \
                     never should, so {} MiB of memory is the starting point instead",
                    scrypt_memory(FALLBACK_WORK_FACTOR) >> 20
                ));
                Ok(FALLBACK_WORK_FACTOR)
            }
        }
        other => {
            let answer = match other {
                Some(Err(error)) => format!("{error:?}"),
                Some(Ok(_)) => "a file key".to_string(),
                None => "nothing".to_string(),
            };
            Err(Error::Age(format!(
                "age did not report its timing of this machine's scrypt work, and answered \
                 {answer} to a work factor of 1"
            )))
        }
    }
}

/// [`written_work_factor`] for this machine, saying on stderr when free memory lowered it.
#[cfg(feature = "cli")]
fn fitted_work_factor() -> Result<u8> {
    let timed = timed_work_factor()?;
    let free = free_memory();
    let (work_factor, lowered) = written_work_factor(timed, free.map(|free| free.bytes));
    if let (true, Some(free)) = (lowered, free) {
        let used = scrypt_memory(work_factor) >> 20;
        let full = scrypt_memory(timed.min(MAX_WRITTEN_WORK_FACTOR)) >> 20;
        crate::term::warn_without_a_term(&format!(
            "{free}, so the passphrase is stretched with {used} MiB of memory instead of \
             {full} MiB, which makes it easier to guess. {} and run again for the full \
             {full} MiB",
            free.way_to_more()
        ));
    }
    Ok(work_factor)
}

/// [`written_work_factor`] for this machine. A library build reads no memory figure.
#[cfg(not(feature = "cli"))]
fn fitted_work_factor() -> Result<u8> {
    Ok(written_work_factor(timed_work_factor()?, None).0)
}

/// Memory this process can still allocate without swapping, and what holds it there.
#[cfg(feature = "cli")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FreeMemory {
    bytes: u64,
    bound: MemoryBound,
}

/// What sets [`FreeMemory`]: the machine's own free memory, or a memory limit on this process,
/// such as a container's or a systemd service's `MemoryMax`, which leaves less.
#[cfg(feature = "cli")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MemoryBound {
    Machine,
    Limit,
}

#[cfg(feature = "cli")]
impl FreeMemory {
    /// What frees the memory this figure is bound by, because closing programs does not lift a
    /// limit on the service they run beside.
    fn way_to_more(self) -> &'static str {
        match self.bound {
            MemoryBound::Machine => "Close something",
            MemoryBound::Limit => "Raise the memory limit",
        }
    }
}

#[cfg(feature = "cli")]
impl std::fmt::Display for FreeMemory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mib = self.bytes >> 20;
        match self.bound {
            MemoryBound::Machine => write!(f, "this machine has {mib} MiB of memory free"),
            MemoryBound::Limit => {
                write!(f, "the memory limit on this process leaves {mib} MiB free")
            }
        }
    }
}

/// The tighter of the machine's free memory and the room under a memory limit. Either alone
/// when the other is unknown, and the machine on a tie, because its message is then as true.
#[cfg(feature = "cli")]
fn tightest(machine: Option<u64>, limit: Option<u64>) -> Option<FreeMemory> {
    let machine = machine.map(|bytes| FreeMemory {
        bytes,
        bound: MemoryBound::Machine,
    });
    let limit = limit.map(|bytes| FreeMemory {
        bytes,
        bound: MemoryBound::Limit,
    });
    match (machine, limit) {
        (Some(machine), Some(limit)) if limit.bytes < machine.bytes => Some(limit),
        (machine, limit) => machine.or(limit),
    }
}

/// This process's free memory: `MemAvailable`, what the machine can allocate without swapping,
/// lowered to the room under the tightest cgroup memory limit it runs in, because `/proc/meminfo`
/// shows the whole machine and the kernel kills a process at its cgroup's limit. Swap is not
/// counted, because zram swap reports free space that is not real memory. A figure that cannot
/// be read is left out, said once on stderr. `None` when neither can be read.
#[cfg(all(feature = "cli", target_os = "linux"))]
fn free_memory() -> Option<FreeMemory> {
    static MACHINE_ANNOUNCED: std::sync::Once = std::sync::Once::new();
    static LIMIT_ANNOUNCED: std::sync::Once = std::sync::Once::new();

    let machine = match std::fs::read_to_string("/proc/meminfo") {
        Ok(meminfo) => parse_free_memory(&meminfo)
            .ok_or_else(|| "/proc/meminfo has no readable MemAvailable line".to_string()),
        Err(e) => Err(format!("/proc/meminfo could not be read: {e}")),
    };
    let machine = machine
        .inspect_err(|reason| {
            MACHINE_ANNOUNCED.call_once(|| {
                crate::term::warn_without_a_term(&format!(
                    "{reason}, so scrypt's memory is not checked against this machine's free \
                     memory"
                ));
            });
        })
        .ok();
    let limit = read_cgroup_room()
        .inspect_err(|reason| {
            LIMIT_ANNOUNCED.call_once(|| {
                crate::term::warn_without_a_term(&format!(
                    "{reason}, so scrypt's memory is not checked against a memory limit on \
                     this process, such as a container's"
                ));
            });
        })
        .ok()
        .flatten();
    tightest(machine, limit)
}

/// Free memory is unknown outside Linux, where no `/proc/meminfo` exists to read.
#[cfg(all(feature = "cli", not(target_os = "linux")))]
fn free_memory() -> Option<FreeMemory> {
    tightest(None, None)
}

/// Reads `/proc/meminfo`, whose figures the kernel writes in KiB. `None` without
/// `MemAvailable`.
#[cfg(all(feature = "cli", target_os = "linux"))]
fn parse_free_memory(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable")?.strip_prefix(':'))?;
    let kib = line.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()?;
    kib.checked_mul(1024)
}

/// Where the cgroup tree is mounted, on systemd and in a container with its own namespace. A v1
/// system mounts its memory hierarchy at `memory` beneath it.
#[cfg(all(feature = "cli", target_os = "linux"))]
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The room under the tightest cgroup memory limit on this process, v2 or v1. `Ok(None)` when no
/// limit is set. The reason, when something cannot be read.
///
/// Blind spot: a sandbox that gives the process its own cgroup namespace but the host's `/sys`
/// reads the host's root, which has no limit, and a limit set above a namespace's root is never
/// visible inside it. lxcfs covers the second by shrinking `/proc/meminfo` itself.
#[cfg(all(feature = "cli", target_os = "linux"))]
fn read_cgroup_room() -> std::result::Result<Option<u64>, String> {
    let membership = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("/proc/self/cgroup could not be read: {e}"))?;
    let root = Path::new(CGROUP_ROOT);
    if root.join("cgroup.controllers").is_file() {
        let own = cgroup_v2_path(&membership).ok_or_else(|| {
            "this process's cgroup is outside the cgroup tree it can see".to_string()
        })?;
        return read_cgroup_v2_room(root, own);
    }
    let memory = root.join("memory");
    if memory.is_dir() {
        let own = cgroup_v1_memory_path(&membership).ok_or_else(|| {
            "this process's memory cgroup is outside the cgroup tree it can see".to_string()
        })?;
        return read_cgroup_v1_room(&memory, own);
    }
    // A kernel with the memory controller off, such as one booted with `cgroup_disable=memory`,
    // mounts no memory hierarchy, and no memory limit can apply to anything on it
    let controllers = std::fs::read_to_string("/proc/cgroups")
        .map_err(|e| format!("/proc/cgroups could not be read: {e}"))?;
    if memory_controller_enabled(&controllers) {
        Err(format!(
            "the memory controller is on but {CGROUP_ROOT} has no memory hierarchy mounted"
        ))
    } else {
        Ok(None)
    }
}

/// Whether `/proc/cgroups` lists the memory controller as enabled, its last column.
#[cfg(all(feature = "cli", target_os = "linux"))]
fn memory_controller_enabled(controllers: &str) -> bool {
    controllers.lines().any(|line| {
        let mut fields = line.split_whitespace();
        fields.next() == Some("memory") && fields.next_back() == Some("1")
    })
}

/// The tightest cgroup v2 room from this process's own cgroup up to the root, because a parent's
/// limit binds every cgroup beneath it.
#[cfg(all(feature = "cli", target_os = "linux"))]
fn read_cgroup_v2_room(root: &Path, own: &Path) -> std::result::Result<Option<u64>, String> {
    let mut dir = root.join(own);
    let mut tightest_room: Option<u64> = None;
    loop {
        let read = |name: &str| {
            std::fs::read_to_string(dir.join(name))
                .map_err(|e| format!("{} could not be read: {e}", dir.join(name).display()))
        };
        // The host's root cgroup has no limit files, and a level has none while the memory
        // controller is off there, so no limit can apply at it. A container's own namespace
        // root does have them, so the root is read too
        if !dir.join("memory.max").exists() {
            if !dir.is_dir() {
                return Err(format!(
                    "this process's cgroup {} is missing",
                    dir.display()
                ));
            }
        } else {
            let room = parse_cgroup_room(
                &read("memory.max")?,
                &read("memory.high")?,
                &read("memory.current")?,
                &read("memory.stat")?,
            )
            .ok_or_else(|| format!("the memory limit files in {} do not parse", dir.display()))?;
            if let CgroupRoom::Bytes(room) = room {
                tightest_room = Some(tightest_room.map_or(room, |tightest| tightest.min(room)));
            }
        }
        if dir == root || !dir.pop() {
            return Ok(tightest_room);
        }
    }
}

/// The cgroup v1 room, from one directory, because v1's `hierarchical_memory_limit` is already
/// the tightest limit over every ancestor. A container without its own cgroup namespace sees its
/// cgroup mounted at the hierarchy's root, under the host's path for it, so the root stands in
/// when that path is not there.
#[cfg(all(feature = "cli", target_os = "linux"))]
fn read_cgroup_v1_room(memory: &Path, own: &Path) -> std::result::Result<Option<u64>, String> {
    let own = memory.join(own);
    let dir = if own.is_dir() {
        own
    } else {
        memory.to_path_buf()
    };
    let read = |name: &str| {
        std::fs::read_to_string(dir.join(name))
            .map_err(|e| format!("{} could not be read: {e}", dir.join(name).display()))
    };
    let room = parse_cgroup_v1_room(&read("memory.usage_in_bytes")?, &read("memory.stat")?)
        .ok_or_else(|| format!("the memory limit files in {} do not parse", dir.display()))?;
    Ok(match room {
        CgroupRoom::Unlimited => None,
        CgroupRoom::Bytes(room) => Some(room),
    })
}

/// A checked cgroup path from one `/proc/self/cgroup` line's last field, relative to the root it
/// is mounted at. `None` for a path that is not absolute or could climb out of the tree, which is
/// how the kernel shows a cgroup outside the namespace's root.
#[cfg(all(feature = "cli", target_os = "linux"))]
fn checked_cgroup_path(path: &str) -> Option<&Path> {
    let path = Path::new(path);
    let mut components = path.components();
    (components.next() == Some(std::path::Component::RootDir)
        && components.all(|component| matches!(component, std::path::Component::Normal(_))))
    .then(|| {
        path.strip_prefix("/")
            .expect("the path starts at the root, checked above")
    })
}

/// This process's cgroup v2 path from `/proc/self/cgroup`, relative to [`CGROUP_ROOT`]. `None`
/// without a v2 line, or for a path that could climb out of the tree.
#[cfg(all(feature = "cli", target_os = "linux"))]
fn cgroup_v2_path(membership: &str) -> Option<&Path> {
    checked_cgroup_path(
        membership
            .lines()
            .find_map(|line| line.strip_prefix("0::"))?,
    )
}

/// This process's cgroup v1 memory path from `/proc/self/cgroup`, the line whose controllers
/// include `memory`, relative to that hierarchy's mount. `None` as for [`cgroup_v2_path`].
#[cfg(all(feature = "cli", target_os = "linux"))]
fn cgroup_v1_memory_path(membership: &str) -> Option<&Path> {
    checked_cgroup_path(membership.lines().find_map(|line| {
        let mut fields = line.splitn(3, ':');
        let _hierarchy = fields.next()?;
        let controllers = fields.next()?;
        let path = fields.next()?;
        controllers
            .split(',')
            .any(|c| c == "memory")
            .then_some(path)
    })?)
}

/// The room left under one cgroup level's memory limit.
#[cfg(all(feature = "cli", target_os = "linux"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CgroupRoom {
    Unlimited,
    Bytes(u64),
}

/// The bytes of file cache in a `memory.stat`, active and inactive, under v2's names or v1's
/// hierarchical `total_` ones. `None` without both.
#[cfg(all(feature = "cli", target_os = "linux"))]
fn file_cache(stat: &str, prefix: &str) -> Option<u64> {
    let field = |name: &str| {
        stat.lines().find_map(|line| {
            line.strip_prefix(&format!("{prefix}{name} "))?
                .trim()
                .parse::<u64>()
                .ok()
        })
    };
    field("active_file")?.checked_add(field("inactive_file")?)
}

/// One cgroup v2 level's room from its `memory.max`, `memory.high`, `memory.current` and
/// `memory.stat`: the lower limit, less what is in use and cannot be reclaimed. `memory.high`
/// counts, because past it the kernel stalls the process in reclaim. File cache, active or
/// inactive, does not count as in use, because the kernel reclaims it before it kills anything,
/// the same pages `MemAvailable` counts as free. `None` when a file does not parse.
#[cfg(all(feature = "cli", target_os = "linux"))]
fn parse_cgroup_room(max: &str, high: &str, current: &str, stat: &str) -> Option<CgroupRoom> {
    let limit = |figure: &str| match figure.trim() {
        "max" => Some(None),
        bytes => bytes.parse::<u64>().ok().map(Some),
    };
    let Some(limit) = limit(max)?.into_iter().chain(limit(high)?).min() else {
        return Some(CgroupRoom::Unlimited);
    };
    let current = current.trim().parse::<u64>().ok()?;
    let cache = file_cache(stat, "")?;
    Some(CgroupRoom::Bytes(
        limit.saturating_sub(current.saturating_sub(cache)),
    ))
}

/// A v1 cgroup's room from its `memory.usage_in_bytes` and `memory.stat`, whose
/// `hierarchical_memory_limit` is the tightest over its ancestors, less what cannot be reclaimed
/// as in [`parse_cgroup_room`]. A limit set on an ancestor is measured against this cgroup's
/// usage only, so a sibling's use is missed. v1 writes no limit as a page-rounded `i64::MAX`, so a limit no
/// machine could hold counts as none. `None` when a figure does not parse.
#[cfg(all(feature = "cli", target_os = "linux"))]
fn parse_cgroup_v1_room(usage: &str, stat: &str) -> Option<CgroupRoom> {
    let limit = stat
        .lines()
        .find_map(|line| line.strip_prefix("hierarchical_memory_limit "))?
        .trim()
        .parse::<u64>()
        .ok()?;
    if limit >= 1 << 62 {
        return Some(CgroupRoom::Unlimited);
    }
    let usage = usage.trim().parse::<u64>().ok()?;
    let cache = file_cache(stat, "total_")?;
    Some(CgroupRoom::Bytes(
        limit.saturating_sub(usage.saturating_sub(cache)),
    ))
}

/// Wraps a reader so that it yields plaintext, whatever the archive was encrypted with.
///
/// `max_work_factor` is the highest scrypt work factor a passphrase archive may ask for.
/// age refuses above it before scrypt allocates, as [`Error::ExcessiveWork`]. `None` accepts
/// what this machine can afford, up to about 4 GiB of memory, which is what `rad-backup` does.
/// On wasm32 pass `Some`, because `None` lets an archive ask for those 4 GiB whatever a tab can
/// spare, and age cannot time a worker to know better.
pub fn decrypting_reader<'a, R: Read + Seek + 'a>(
    mut input: R,
    archive_passphrase: Option<&Zeroizing<String>>,
    identities: &Identities,
    max_work_factor: Option<u8>,
) -> Result<Box<dyn Read + 'a>> {
    let work = scrypt_work(&mut input)?;
    input
        .rewind()
        .map_err(|e| Error::Age(format!("the archive could not be reread: {e}")))?;
    let decryptor =
        age::Decryptor::new_buffered(io::BufReader::new(input)).map_err(header_failure)?;

    if decryptor.is_scrypt() {
        let passphrase = archive_passphrase.ok_or_else(|| {
            // The remedy names the CLI's own ways in only where there is a CLI to use them
            #[cfg(feature = "cli")]
            let remedy = format!(
                "run again and type the passphrase, pass --passphrase-file <path>, or set \
                 {ARCHIVE_PASSPHRASE_ENV}"
            );
            #[cfg(not(feature = "cli"))]
            let remedy = "give the passphrase the archive was written with";
            Error::refused(
                "this archive is protected by a passphrase, and none was given",
                remedy,
            )
        })?;
        let mut identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_string()));
        // age refuses past four steps above this machine's one-second target, so an archive from
        // a much faster machine would not open here. The limit is set even below that, because
        // the probe times its own target, which can come out one step higher. A caller's own
        // ceiling replaces the raise, because a browser knows its memory and age cannot.
        if let Some(max) = max_work_factor {
            identity.set_max_work_factor(max);
        } else if let Some(work) = work
            && work.required <= MAX_SCRYPT_WORK_FACTOR
        {
            let required = work.required;
            // Only warned, because a restore is never blocked on an estimate. Swap is not
            // counted, because zram swap reports free space that is not real memory, and an
            // allocation past free memory can abort the process with no message.
            #[cfg(feature = "cli")]
            if let Some(free) = free_memory()
                && scrypt_memory(required) > free.bytes
            {
                crate::term::warn_without_a_term(&format!(
                    "checking the passphrase needs {} MiB and {free} without swap, so it may \
                     take minutes or fail. If it does, {} or open the archive on a machine with \
                     more free memory",
                    scrypt_memory(required) >> 20,
                    free.way_to_more().to_lowercase()
                ));
            }
            identity.set_max_work_factor(required);
            // Announced, because nothing else is printed while scrypt runs. Only the CLI has a
            // terminal to announce it on
            #[cfg(feature = "cli")]
            if required > work.target.saturating_add(4) {
                crate::term::warn_without_a_term(&format!(
                    "this machine is slower than the one that wrote the archive. Checking the \
                     passphrase takes about {} and {} MiB of memory",
                    rough_duration(1u64 << (required - work.target)),
                    1u64 << (required - 10)
                ));
            }
        }
        let reader = decryptor
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .map_err(passphrase_failure)?;
        return Ok(Box::new(AuthenticatingReader(reader)));
    }

    // Only the CLI takes key files, so a build without it answers from its own stub below
    #[cfg(feature = "cli")]
    if identities.files.is_empty() {
        return Err(Error::refused(
            "this archive is encrypted to a public key, not to a passphrase",
            "pass --identity <file> with the matching age or ssh private key",
        ));
    }
    open_with_key_files(decryptor, identities)
}

/// Opens a recipient archive with the `--identity` key files.
#[cfg(feature = "cli")]
fn open_with_key_files<'a, R: Read + 'a>(
    decryptor: age::Decryptor<io::BufReader<R>>,
    identities: &Identities,
) -> Result<Box<dyn Read + 'a>> {
    let offered = OfferedKeys::read(identities)?;
    let identity_refs: Vec<&dyn age::Identity> = offered
        .identities
        .iter()
        .map(std::convert::AsRef::as_ref)
        .collect();
    // The blanket conversion reads `NoMatchingKeys` as a wrong passphrase, which is false on
    // this path, because no archive passphrase was asked for
    let reader = decryptor
        .decrypt(identity_refs.into_iter())
        .map_err(|failure| offered.explain(failure))?;
    Ok(Box::new(AuthenticatingReader(reader)))
}

/// Refuses a recipient archive, because its key files are read from disk and a build without
/// the `cli` feature reads no disk.
#[cfg(not(feature = "cli"))]
fn open_with_key_files<'a, R: Read + 'a>(
    _: age::Decryptor<io::BufReader<R>>,
    _: &Identities,
) -> Result<Box<dyn Read + 'a>> {
    Err(not_a_passphrase_archive())
}

/// Says why a passphrase did not unwrap the file key.
///
/// Unwrapping the file key is where a passphrase can be wrong. Payload errors arrive later, as
/// io errors. `ExcessiveWork` comes before the passphrase is tried, so reporting it as a wrong
/// passphrase tells the user a good backup is lost.
fn passphrase_failure(failure: age::DecryptError) -> Error {
    match failure {
        // Exit 1, because a retry on this machine meets the same limit
        age::DecryptError::ExcessiveWork { required, .. } => Error::ExcessiveWork { required },
        age::DecryptError::InvalidHeader => damaged_header(),
        _ => Error::WrongPassphrase,
    }
}

fn not_a_passphrase_archive() -> Error {
    Error::refused(
        "this archive is encrypted to a public key, not to a passphrase",
        "open it with the private key it was encrypted to",
    )
}

/// The key age encrypts an archive's payload with, as the passphrase unwraps it from the
/// header.
///
/// Holding it lets a second reader decrypt the payload without running scrypt, whose memory
/// (1 GiB at work factor 20) is then not held while the archive is read.
///
/// The key lives on the heap, as age keeps its own, because a key held inline is copied by
/// every move and only its last place is wiped on drop.
pub struct FileKey(SecretBox<[u8; age_core::format::FILE_KEY_BYTES]>);

impl FileKey {
    /// Copies the key into a heap buffer that is wiped on drop. `bytes` stays the caller's to
    /// wipe.
    pub fn from_bytes(bytes: &[u8; age_core::format::FILE_KEY_BYTES]) -> Self {
        Self(SecretBox::init_with_mut(
            |key: &mut [u8; age_core::format::FILE_KEY_BYTES]| key.copy_from_slice(bytes),
        ))
    }

    /// Borrows the key. A copy taken from this reference is the caller's to wipe, for example
    /// by holding it in a `Zeroizing` buffer.
    pub fn as_bytes(&self) -> &[u8; age_core::format::FILE_KEY_BYTES] {
        self.0.expose_secret()
    }

    fn to_age(&self) -> age_core::format::FileKey {
        age_core::format::FileKey::init_with_mut(|key| key.copy_from_slice(self.0.expose_secret()))
    }
}

/// Prints no key bytes, because a derived `Debug` would put the key in any log or panic message
/// that formats a result holding one.
impl std::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FileKey(..)")
    }
}

/// Unwraps the file key of a passphrase archive, reading only its header.
///
/// The errors are the passphrase path's of [`decrypting_reader`]: [`Error::ExcessiveWork`]
/// above `max_work_factor` before scrypt runs, [`Error::PathlessIo`] with the reader's own
/// kind when `input` fails to read, a damaged header, a wrong passphrase.
pub fn unwrap_file_key<R: Read>(
    input: R,
    passphrase: &Zeroizing<String>,
    max_work_factor: u8,
) -> Result<FileKey> {
    let decryptor =
        age::Decryptor::new_buffered(io::BufReader::new(input)).map_err(header_failure)?;
    if !decryptor.is_scrypt() {
        return Err(not_a_passphrase_archive());
    }
    let mut scrypt = age::scrypt::Identity::new(SecretString::from(passphrase.to_string()));
    scrypt.set_max_work_factor(max_work_factor);
    let keeper = KeyKeeper {
        scrypt,
        kept: RefCell::new(None),
    };
    // Opening derives the payload key, which checks the header's MAC with the unwrapped key,
    // so a key handed back is one that opens this header. No payload byte is read.
    decryptor
        .decrypt(std::iter::once(&keeper as &dyn age::Identity))
        .map_err(passphrase_failure)?;
    keeper.kept.into_inner().ok_or_else(|| {
        Error::Age("age opened the archive without unwrapping its passphrase stanza".to_string())
    })
}

/// Opens a passphrase archive with a file key [`unwrap_file_key`] took from it, running none of
/// the archive's scrypt work. The payload is authenticated as [`decrypting_reader`]
/// authenticates it. A key from another archive, or from this one before it changed, is
/// [`Error::StaleFileKey`].
pub fn reader_with_file_key<'a, R: Read + 'a>(
    input: R,
    key: &FileKey,
) -> Result<Box<dyn Read + 'a>> {
    let decryptor =
        age::Decryptor::new_buffered(io::BufReader::new(input)).map_err(header_failure)?;
    if !decryptor.is_scrypt() {
        return Err(not_a_passphrase_archive());
    }
    let mut format = age::scrypt::Identity::new(SecretString::from(String::new()));
    format.set_max_work_factor(0);
    let known = KnownKey { key, format };
    let reader = decryptor
        .decrypt(std::iter::once(&known as &dyn age::Identity))
        .map_err(|failure| match failure {
            age::DecryptError::InvalidHeader => damaged_header(),
            _ => Error::StaleFileKey,
        })?;
    Ok(Box::new(AuthenticatingReader(reader)))
}

/// age's passphrase identity, keeping a copy of the file key it unwraps.
struct KeyKeeper {
    scrypt: age::scrypt::Identity,
    kept: RefCell<Option<FileKey>>,
}

impl age::Identity for KeyKeeper {
    fn unwrap_stanza(
        &self,
        stanza: &age_core::format::Stanza,
    ) -> Option<std::result::Result<age_core::format::FileKey, age::DecryptError>> {
        let unwrapped = self.scrypt.unwrap_stanza(stanza)?;
        Some(unwrapped.inspect(|key| {
            *self.kept.borrow_mut() = Some(FileKey::from_bytes(key.expose_secret()));
        }))
    }
}

/// Answers a passphrase stanza with a file key already unwrapped from it.
///
/// `format` is age's own passphrase identity accepting no work. It checks the stanza's shape
/// (two arguments, a 16-byte base64 salt, a canonical decimal work factor, a 32-byte body) and
/// refuses a malformed one as `InvalidHeader` before any work, so this refuses exactly what age
/// refuses. Past those checks it would try the passphrase, which it refuses as `ExcessiveWork`
/// for any factor a writer can produce. age checks that a passphrase stanza is the header's
/// only one before any identity is asked, and checks the header's MAC with the key returned
/// here, so a wrong key is still refused.
struct KnownKey<'k> {
    key: &'k FileKey,
    format: age::scrypt::Identity,
}

impl age::Identity for KnownKey<'_> {
    fn unwrap_stanza(
        &self,
        stanza: &age_core::format::Stanza,
    ) -> Option<std::result::Result<age_core::format::FileKey, age::DecryptError>> {
        match self.format.unwrap_stanza(stanza)? {
            Err(age::DecryptError::InvalidHeader) => Some(Err(age::DecryptError::InvalidHeader)),
            // Every well-formed stanza arrives here as `ExcessiveWork`, since age reads a work
            // factor of 0 as malformed and any other is above the ceiling of 0. The arm takes
            // any outcome so that no scrypt result could ever stand in for the key
            _ => Some(Ok(self.key.to_age())),
        }
    }
}

// `looks_encrypted` has already seen the age magic, so an unparseable header is damage.
// age's own parse error names internals nobody can act on
fn damaged_header() -> Error {
    Error::Age("the archive's encryption header is damaged".to_string())
}

/// A header age could not read. A file that fails to read is not a damaged archive, so its io
/// error keeps its kind for the caller to tell the two apart. A header cut short is damage.
fn header_failure(error: age::DecryptError) -> Error {
    match error {
        age::DecryptError::Io(e) if e.kind() != io::ErrorKind::UnexpectedEof => {
            Error::PathlessIo(e)
        }
        _ => damaged_header(),
    }
}

/// The scrypt work factor a passphrase archive asks for, and this machine's one-second one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Work {
    pub required: u8,
    /// age's estimate of this machine's one-second factor, from one scrypt at work factor 10.
    /// 18 where age cannot time itself, as in a browser.
    pub target: u8,
}

/// Reads the work factor from the header without running the archive's scrypt, by offering a
/// passphrase identity that accepts no work at all. `None` for an archive encrypted to a key,
/// and [`Error::Age`] for a passphrase stanza age cannot read.
pub fn scrypt_work(input: &mut impl Read) -> Result<Option<Work>> {
    let decryptor =
        age::Decryptor::new_buffered(io::BufReader::new(input)).map_err(header_failure)?;
    if !decryptor.is_scrypt() {
        return Ok(None);
    }
    let mut probe = age::scrypt::Identity::new(SecretString::from(String::new()));
    probe.set_max_work_factor(0);
    match decryptor.decrypt(std::iter::once(&probe as &dyn age::Identity)) {
        Err(age::DecryptError::ExcessiveWork { required, target }) => {
            Ok(Some(Work { required, target }))
        }
        // A well-formed stanza always asks for more work than none, so any other answer means
        // age could not read it
        _ => Err(damaged_header()),
    }
}

#[cfg(feature = "cli")]
fn rough_duration(seconds: u64) -> String {
    if seconds < 120 {
        format!("{seconds} seconds")
    } else {
        format!("{} minutes", seconds / 60)
    }
}

/// A reader that says what a failure in the encrypted payload means.
///
/// age reports a chunk that fails authentication as a bare "decryption error", which reads as
/// a wrong secret. The secret is already proven right once the payload is read, so the bytes
/// changed after they were written.
struct AuthenticatingReader<R>(R);

impl<R: Read> Read for AuthenticatingReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer).map_err(|e| {
            // A file that fails to read is not damage, so its error passes through as it is
            if !matches!(
                e.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ) {
                return e;
            }
            io::Error::new(
                e.kind(),
                format!("{e}. The archive is damaged or was changed after it was written"),
            )
        })
    }
}

/// The bytes every age file begins with.
const AGE_MAGIC: &[u8] = b"age-encryption.org/";
/// The bytes every zstd frame begins with.
const ZSTD_MAGIC: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];

/// How many leading bytes [`envelope`] needs to decide.
pub const ENVELOPE_PROBE_BYTES: usize = AGE_MAGIC.len();

/// What the outermost layer of an archive is, read from its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Envelope {
    /// An age header, so the archive is encrypted.
    Encrypted,
    /// A zstd frame, so the archive was written with `--plaintext`.
    Plaintext,
    /// Neither, or too few bytes to tell.
    Unknown,
}

/// Tells an age header from a zstd stream by the first [`ENVELOPE_PROBE_BYTES`] bytes. A
/// reader decides to decrypt by this, never by the file name.
pub fn envelope(head: &[u8]) -> Envelope {
    if head.starts_with(AGE_MAGIC) {
        Envelope::Encrypted
    } else if head.starts_with(ZSTD_MAGIC) {
        Envelope::Plaintext
    } else {
        Envelope::Unknown
    }
}

/// Whether a file begins with an age header.
#[cfg(feature = "cli")]
pub fn looks_encrypted(path: &Path) -> Result<bool> {
    use std::io::Read as _;

    let mut file = std::fs::File::open(path).map_err(|e| Error::io(path, e))?;
    let mut head = [0u8; AGE_MAGIC.len()];
    match file.read_exact(&mut head) {
        Ok(()) => Ok(envelope(&head) == Envelope::Encrypted),
        // A file shorter than the magic is not encrypted. Any other failure is a file this
        // function could not read, and calling it unencrypted makes `doctor` claim anyone can
        // read it.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(Error::io(path, e)),
    }
}

/// Whether opening this archive asks for a passphrase, read from the archive's own header.
///
/// Every age file starts with the same magic, so `looks_encrypted` cannot tell a passphrase
/// archive from a recipient one, and whether `--identity` was passed cannot either. A prompt
/// for a recipient archive blocks an unattended restore that has nobody to answer it.
#[cfg(feature = "cli")]
pub fn needs_passphrase(path: &Path) -> Result<bool> {
    if !looks_encrypted(path)? {
        return Ok(false);
    }
    let file = std::fs::File::open(path).map_err(|e| Error::io(path, e))?;
    match age::Decryptor::new_buffered(io::BufReader::new(file)).map_err(header_failure) {
        Ok(decryptor) => Ok(decryptor.is_scrypt()),
        // A file that failed to read says nothing about which key opens it
        Err(Error::PathlessIo(e)) => Err(Error::io(path, e)),
        // No passphrase opens an unparseable header, and the open that follows reports it
        Err(_) => Ok(false),
    }
}

/// What a passphrase is being read for, which decides whether it is asked for twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Locking something new. Asked for twice, because a typo here locks the identity away for
    /// good.
    Sealing,
    /// Opening something that already exists. Asked for once, because a typo just fails.
    Opening,
}

/// Which secret a passphrase protects.
///
/// Confusing two secrets fails quietly, because a scheduled run reads the wrong environment
/// variable, finds nothing, and asks a person who is not there. Each variant owns its
/// variable, its file flag and its remedy for an empty passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protects {
    /// The archive, when it is locked with a passphrase.
    Archive,
    /// A private key given with `--identity`, which is what opens an archive encrypted to a
    /// recipient.
    IdentityKey,
    /// The Radicle secret key in the home, under `rad`'s own variable.
    RadicleKey,
}

impl Protects {
    /// Every secret this tool may hold, for scrubbing from child-process environments.
    ///
    /// Never replace this walk with an array. A short array keeps every test green while a new
    /// secret leaks into every child process. `after` is a `match` with no wildcard, so a new
    /// variant stops the build until its arm is written.
    pub fn all() -> impl Iterator<Item = Self> {
        std::iter::successors(Some(Self::Archive), |current| current.after())
    }

    /// The next secret in the walk, or `None` at the end of it.
    ///
    /// A new variant is a compile error here, and its arm decides whether child processes get
    /// the new secret scrubbed.
    fn after(self) -> Option<Self> {
        match self {
            Self::Archive => Some(Self::IdentityKey),
            Self::IdentityKey => Some(Self::RadicleKey),
            Self::RadicleKey => None,
        }
    }

    /// The environment variable a run with nobody at the terminal sets.
    pub fn env(self) -> &'static str {
        match self {
            Self::Archive => ARCHIVE_PASSPHRASE_ENV,
            Self::IdentityKey => IDENTITY_PASSPHRASE_ENV,
            Self::RadicleKey => KEY_PASSPHRASE_ENV,
        }
    }

    /// The flag naming a file that holds this passphrase, if any.
    ///
    /// The Radicle key has none, because `words` asks for that passphrase to choose a new one,
    /// and a file holding an existing secret would give the restored key someone else's.
    #[cfg(feature = "cli")]
    fn passphrase_file_flag(self) -> Option<&'static str> {
        match self {
            Self::Archive => Some("--passphrase-file"),
            Self::IdentityKey => Some("--identity-passphrase-file"),
            Self::RadicleKey => None,
        }
    }

    /// Which passphrase this is, in the words a refusal uses.
    #[cfg(feature = "cli")]
    fn named(self) -> &'static str {
        match self {
            Self::Archive => "the archive passphrase",
            Self::IdentityKey => "the passphrase for the --identity key",
            Self::RadicleKey => "the passphrase for your Radicle key",
        }
    }

    /// What to do about an empty passphrase. `--plaintext` is offered only when an archive is
    /// being encrypted, because the flag turns off the archive's encryption and nothing else.
    #[cfg(feature = "cli")]
    fn remedy_for_empty(self, purpose: Purpose) -> &'static str {
        match (self, purpose) {
            (Self::Archive, Purpose::Sealing) => {
                "use a passphrase that is not empty, or pass --plaintext to create an archive \
                 without encryption"
            }
            (Self::Archive, Purpose::Opening) => "give the passphrase the archive was created with",
            (Self::IdentityKey, _) => "give the passphrase that unlocks the --identity key",
            (Self::RadicleKey, Purpose::Sealing) => {
                "choose a passphrase that is not empty. It protects your key on disk"
            }
            (Self::RadicleKey, Purpose::Opening) => "give the passphrase for this Radicle key",
        }
    }
}

#[cfg(feature = "cli")]
/// Reads a passphrase from the environment, a file, or the person at the terminal.
pub fn read_passphrase(
    protects: Protects,
    file: Option<&Path>,
    prompt: &str,
    purpose: Purpose,
    is_interactive: bool,
) -> Result<Zeroizing<String>> {
    let variable = protects.env();
    let remedy = protects.remedy_for_empty(purpose);
    if let Some(given) = read_given_passphrase(protects, file, remedy)? {
        return Ok(given);
    }
    if !is_interactive {
        let file_instead = match protects.passphrase_file_flag() {
            Some(flag) => format!(", or pass {flag} <path>"),
            None => String::new(),
        };
        return Err(Error::refused(
            format!(
                "{} is needed, but there is no terminal to ask for it",
                protects.named()
            ),
            format!("set {variable}{file_instead}"),
        ));
    }

    let first = refuse_if_empty(
        Zeroizing::new(rpassword::prompt_password(prompt).map_err(Error::PathlessIo)?),
        "nothing was typed",
        remedy,
    )?;
    if purpose == Purpose::Sealing {
        let again = Zeroizing::new(
            rpassword::prompt_password("Repeat passphrase: ").map_err(Error::PathlessIo)?,
        );
        if *first != *again {
            return Err(Error::refused(
                "the two passphrases do not match",
                "run the command again and type the same passphrase twice",
            ));
        }
    }
    Ok(first)
}

/// The Radicle key's passphrase from the environment. An empty value, or one that is not UTF-8,
/// is none, as it is to `rad`, which would go on to ask for it.
#[cfg(feature = "cli")]
pub fn key_passphrase_from_env() -> Option<Zeroizing<String>> {
    std::env::var(KEY_PASSPHRASE_ENV)
        .ok()
        .map(Zeroizing::new)
        .filter(|given| !given.is_empty())
}

/// The passphrase from the file, else from the environment, else `None` for a prompt to ask.
#[cfg(feature = "cli")]
fn read_given_passphrase(
    protects: Protects,
    file: Option<&Path>,
    remedy: &str,
) -> Result<Option<Zeroizing<String>>> {
    if let Some(path) = file {
        // The read is zeroized before the trim, because the untrimmed copy holds it too
        let untrimmed =
            Zeroizing::new(std::fs::read_to_string(path).map_err(|e| Error::io(path, e))?);
        let trimmed = Zeroizing::new(untrimmed.trim_end_matches(['\n', '\r']).to_string());
        return refuse_if_empty(trimmed, &format!("{} is empty", path.display()), remedy).map(Some);
    }
    let variable = protects.env();
    if protects == Protects::RadicleKey {
        return Ok(key_passphrase_from_env());
    }
    if let Ok(value) = std::env::var(variable) {
        // `std::env::var` answers Ok("") for a set but empty variable, as the EnvironmentFile
        // line `RAD_BACKUP_PASSPHRASE=` gives. Unchecked, age encrypts to the empty string.
        return refuse_if_empty(
            Zeroizing::new(value),
            &format!("{variable} is empty"),
            remedy,
        )
        .map(Some);
    }
    Ok(None)
}

/// Where a move code came from, so a line about a wrong one names the thing to fix.
#[cfg(feature = "cli")]
pub enum MoveCodeFrom {
    Typed,
    Variable,
    File(PathBuf),
}

/// Reads the move code an archive was encrypted with, from the passphrase file, the environment,
/// or the person at the terminal.
///
/// The prompt shows what is typed, unlike a passphrase prompt, because the code was printed in
/// clear on the machine the identity moved from, and 41 characters typed blind go wrong. The
/// file and the variable are the archive passphrase's, because the code is that passphrase.
#[cfg(feature = "cli")]
pub fn read_move_code(
    file: Option<&Path>,
    prompt: &str,
    is_interactive: bool,
) -> Result<(Zeroizing<String>, MoveCodeFrom)> {
    const REMEDY: &str = "give the move code `rad backup move --code` showed";
    // The file wins over the variable, so the remedy for an empty one names the one read
    let given_remedy = match file {
        Some(path) => format!(
            "put the code `rad backup move --code` showed in {}",
            path.display()
        ),
        None => format!(
            "unset {ARCHIVE_PASSPHRASE_ENV} to be asked for the code, or set it to the code \
             `rad backup move --code` showed"
        ),
    };
    if let Some(given) = read_given_passphrase(Protects::Archive, file, &given_remedy)? {
        let from = match file {
            Some(path) => MoveCodeFrom::File(path.to_path_buf()),
            None => MoveCodeFrom::Variable,
        };
        return Ok((given, from));
    }
    if !is_interactive {
        return Err(Error::refused(
            "this archive opens with a move code, and there is no terminal to ask for it",
            format!(
                "set {ARCHIVE_PASSPHRASE_ENV} to the code, or pass --passphrase-file with a file \
                 that holds it"
            ),
        ));
    }
    let typed = refuse_if_empty(prompt_in_clear(prompt)?, "nothing was typed", REMEDY)?;
    Ok((typed, MoveCodeFrom::Typed))
}

/// Asks for a line and shows it as it is typed.
///
/// The line ends up in a buffer sized once and never regrown, so no copy of it is left behind
/// unwiped. A line longer than the buffer is cut, and a code that long fails its check anyway.
#[cfg(feature = "cli")]
fn prompt_in_clear(prompt: &str) -> Result<Zeroizing<String>> {
    use std::io::BufRead as _;

    const LONGEST: usize = 1024;
    let mut stderr = io::stderr();
    write!(stderr, "{prompt}")
        .and_then(|()| stderr.flush())
        .map_err(Error::PathlessIo)?;
    let mut line = Zeroizing::new(Vec::with_capacity(LONGEST));
    io::stdin()
        .lock()
        .take(LONGEST as u64)
        .read_until(b'\n', &mut line)
        .map_err(Error::PathlessIo)?;
    while line
        .last()
        .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
    {
        line.pop();
    }
    // `take` hands the buffer over without copying it, and `from_utf8` keeps that allocation
    match String::from_utf8(std::mem::take(&mut *line)) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(e) => {
            drop(Zeroizing::new(e.into_bytes()));
            Err(Error::refused(
                "what was typed is not text this terminal could read",
                "type the code with the letters A to Z",
            ))
        }
    }
}

/// Refuses an empty passphrase whichever source it came from.
///
/// age accepts an empty passphrase, and the file it writes reports as encrypted everywhere
/// and opens for anyone who presses Enter.
#[cfg(feature = "cli")]
fn refuse_if_empty(
    passphrase: Zeroizing<String>,
    because: &str,
    remedy: &str,
) -> Result<Zeroizing<String>> {
    if passphrase.is_empty() {
        return Err(Error::refused(
            format!("{because}. The passphrase cannot be empty"),
            remedy,
        ));
    }
    Ok(passphrase)
}

/// Refuses a list with a public key that no archive can be encrypted to.
pub fn check_recipients(specs: &[String]) -> Result<()> {
    parse_recipients(specs).map(drop)
}

// age 0.13 deprecates its classic x25519 and ssh recipients for its post-quantum `pq` ones.
// An archive sealed to a `pq` recipient opens only with age 0.13 or newer, so 0.5.0 and older
// `age` installs could not read it. Revisit, and seal to `pq`, when archives no longer need to
// open in 0.5.0 or in Go age older than 1.3.
#[allow(deprecated)]
fn parse_recipients(specs: &[String]) -> Result<Vec<Box<dyn age::Recipient>>> {
    let mut recipients: Vec<Box<dyn age::Recipient>> = Vec::with_capacity(specs.len());
    for spec in specs {
        let given = spec.trim();
        // Bech32 allows a key in all capitals and refuses only mixed case. age 0.13 takes
        // lowercase only, and a `schedule` set up with `AGE1...` would stop backing up.
        let lowered;
        let spec = if given.starts_with("AGE1") && !given.bytes().any(|b| b.is_ascii_lowercase()) {
            lowered = given.to_ascii_lowercase();
            lowered.as_str()
        } else {
            given
        };
        if let Ok(recipient) = age::x25519::Recipient::from_str(spec) {
            recipients.push(Box::new(recipient));
            continue;
        }
        if let Ok(recipient) = age::ssh::Recipient::from_str(spec) {
            recipients.push(Box::new(recipient));
            continue;
        }
        return Err(Error::refused(
            format!("`{given}` is not a public key an archive can be encrypted to"),
            "pass an age public key (age1...) or an ssh public key (ssh-ed25519 AAAA...)",
        ));
    }
    Ok(recipients)
}

/// The key file text with each age secret key written all in lowercase put in capitals.
///
/// Bech32 allows either single case and refuses only mixed case, which age 0.13 still does.
/// age 0.13 parses capitals only, and 0.5.0 opened archives with a lowercase key. The copy is
/// sized up front and a case change keeps its length, so it never grows and leaves no unwiped
/// partial copy of the key behind.
#[cfg(feature = "cli")]
fn age_keys_in_capitals(text: &str) -> Zeroizing<String> {
    let mut keys = Zeroizing::new(String::with_capacity(text.len()));
    for line in text.split_inclusive('\n') {
        let key = line.trim();
        if key.starts_with("age-secret-key-1") && !key.bytes().any(|b| b.is_ascii_uppercase()) {
            keys.extend(line.chars().map(|c| c.to_ascii_uppercase()));
        } else {
            keys.push_str(line);
        }
    }
    keys
}

/// The `--identity` key files as age wants them, with a record of what unlocking each did.
///
/// age answers `NoMatchingKeys` both for a key that is not a recipient and for one that stayed
/// locked. The record tells the two apart, so the holder of the right key is not told it is
/// the wrong one in the middle of a recovery.
#[cfg(feature = "cli")]
struct OfferedKeys {
    identities: Vec<Box<dyn age::Identity>>,
    /// The key file behind each entry of `identities`, in the same order age tries them.
    offered: Vec<PathBuf>,
    passphrases: KeyPassphrases,
    /// Key files age was handed nothing for, each with why. One unusable key must not end a
    /// recovery, because `for k in ~/.ssh/id_*` passes an ecdsa key beside the ed25519 one.
    skipped: Vec<String>,
}

/// Whether a line of a key file starts with `prefix`, in any case.
#[cfg(feature = "cli")]
fn holds_an_age_line(text: &str, prefix: &str) -> bool {
    text.lines().any(|line| {
        line.trim_start_matches('\u{feff}')
            .trim_start()
            .get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    })
}

#[cfg(feature = "cli")]
impl OfferedKeys {
    fn read(identities: &Identities) -> Result<Self> {
        let passphrases = KeyPassphrases::default();
        let mut parsed: Vec<Box<dyn age::Identity>> = Vec::with_capacity(identities.files.len());
        let mut offered = Vec::with_capacity(identities.files.len());
        let mut skipped = Vec::new();
        for path in &identities.files {
            // The buffer holds a private key, so it is wiped at the end of this iteration
            let read =
                Zeroizing::new(std::fs::read_to_string(path).map_err(|e| Error::io(path, e))?);
            let text = age_keys_in_capitals(&read);
            if let Ok(identity) = age::x25519::Identity::from_str(text.trim()) {
                parsed.push(Box::new(identity));
                offered.push(path.clone());
                continue;
            }
            // `age-keygen` writes its key under `#` comment lines, and a file may hold several
            let age_error = match age::IdentityFile::from_buffer(text.as_bytes()) {
                Ok(file) => {
                    if let Ok(keys) = file.into_identities()
                        && !keys.is_empty()
                    {
                        for key in keys {
                            parsed.push(key);
                            offered.push(path.clone());
                        }
                        continue;
                    }
                    None
                }
                Err(e) => Some(e),
            };
            // The file name lets every message about this key say which file to go and find.
            // ssh goes first, as in age's own CLI, so an age line after an ssh key hides nothing
            let key = match age::ssh::Identity::from_buffer(
                text.as_bytes(),
                Some(path.display().to_string()),
            ) {
                Ok(key) => key,
                // rad-backup is built without age's plugin support, so such a key is one this
                // run cannot use, and the other keys may still open the archive
                Err(_) if holds_an_age_line(&text, "AGE-PLUGIN-") => {
                    skipped.push(format!(
                        "{} is an age plugin key (such as age-plugin-yubikey), which rad-backup \
                         cannot use",
                        path.display()
                    ));
                    continue;
                }
                // A file that is neither, but holds an age key line, was meant as an age key,
                // so age's reason helps where "invalid SSH identity" would not
                Err(e) => {
                    return Err(match &age_error {
                        Some(age_error) if holds_an_age_line(&text, "AGE-SECRET-KEY-") => {
                            Error::Age(format!("{}: {age_error}", path.display()))
                        }
                        _ => Error::Age(format!("{}: {e}", path.display())),
                    });
                }
            };
            if let age::ssh::Identity::Unsupported(kind) = &key {
                skipped.push(format!("{} is {}", path.display(), WhyUnsupported(kind)));
                continue;
            }
            parsed.push(Box::new(key.with_callbacks(KeyPassphraseSource {
                key_file: path.clone(),
                passphrase_file: identities.passphrase_file.clone(),
                is_interactive: identities.is_interactive,
                asked: passphrases.clone(),
            })));
            offered.push(path.clone());
        }
        // The run stops here only when no key is left to try, because then it cannot succeed.
        // With one usable key left, the skipped ones become a footnote.
        if parsed.is_empty() && !skipped.is_empty() {
            return Err(Error::refused(
                format!(
                    "none of the --identity keys can be used. {}",
                    skipped.join(". ")
                ),
                "pass --identity with an ssh-ed25519 or ssh-rsa key, or an age key from age-keygen",
            ));
        }
        Ok(Self {
            identities: parsed,
            offered,
            passphrases,
            skipped,
        })
    }

    /// Says why the archive did not open, in terms of what each key file did.
    fn explain(&self, failure: age::DecryptError) -> Error {
        let footnote = match self.skipped.is_empty() {
            true => String::new(),
            false => format!(". Skipped: {}", self.skipped.join(". ")),
        };
        match failure {
            // age returns this for a wrong passphrase and also for a right one over a key type
            // it cannot use (an encrypted ecdsa or `sk-ssh-*` key passes `read` as merely
            // encrypted). age stops at the first failing key, so later keys were never tried.
            age::DecryptError::KeyDecryptionFailed => {
                let culprit = self.passphrases.last_answered();
                let named = culprit
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| "one of the --identity keys".to_string());
                let untried = self.after(culprit.as_deref());
                let rest = match untried.is_empty() {
                    true => String::new(),
                    false => format!(
                        ". age stops at the first key it cannot use, so these keys were not \
                         tried: {untried}"
                    ),
                };
                Error::KeyNotUsable {
                    what: format!(
                        "could not unlock {named} with the passphrase given. Either the \
                         passphrase is wrong, or age cannot use this type of key{rest}{footnote}"
                    ),
                    remedy: "check the passphrase. Or pass --identity with only the key the \
                             archive was encrypted to"
                        .to_string(),
                }
            }
            age::DecryptError::NoMatchingKeys if !self.passphrases.locked().is_empty() => {
                Error::KeysStayedLocked {
                    what: format!(
                        "the archive could not be tried with a key that stayed locked: \
                         {}{footnote}",
                        self.passphrases.locked()
                    ),
                    remedy: format!(
                        "pass --identity-passphrase-file <path> or set \
                         {IDENTITY_PASSPHRASE_ENV}. Or run the command in a terminal to type \
                         the passphrase"
                    ),
                }
            }
            age::DecryptError::NoMatchingKeys => Error::refused(
                format!("none of the --identity keys opens this archive{footnote}"),
                "pass --identity with the private key the archive was encrypted to",
            ),
            // Every remaining variant means the ciphertext did not authenticate. The blanket
            // conversion hedges on an archive passphrase, which this path never asked for.
            other => Error::Age(format!(
                "{other}. The archive is damaged or was changed after it was written"
            )),
        }
    }

    /// The key files after `culprit` in the order age was given them, which age never reached.
    fn after(&self, culprit: Option<&Path>) -> String {
        let Some(culprit) = culprit else {
            return String::new();
        };
        let mut files = self
            .offered
            .iter()
            .skip_while(|path| path.as_path() != culprit)
            .skip(1)
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>();
        // A file holding several age keys is offered once per key
        files.dedup();
        files.join(", ")
    }
}

/// Why age will not read a key file, as one clause for a one-line refusal.
///
/// age's own explanation is a multi-line block that names `rage`, a tool the reader did not
/// run.
#[cfg(feature = "cli")]
struct WhyUnsupported<'a>(&'a age::ssh::UnsupportedKey);

#[cfg(feature = "cli")]
impl std::fmt::Display for WhyUnsupported<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            age::ssh::UnsupportedKey::EncryptedPem => write!(
                f,
                "an encrypted PEM key, which age cannot read. Run `ssh-keygen -p -m RFC4716` \
                 on it to convert it"
            ),
            age::ssh::UnsupportedKey::EncryptedSsh(cipher) => write!(
                f,
                "encrypted with {cipher}, which age cannot read. Run `ssh-keygen -p` on it to \
                 re-encrypt it"
            ),
            age::ssh::UnsupportedKey::Hardware(kind) => {
                write!(f, "a {kind} key on a hardware token, which age cannot use")
            }
            age::ssh::UnsupportedKey::Type(kind) => {
                write!(
                    f,
                    "a {kind} key. age can only use ssh-ed25519 and ssh-rsa keys"
                )
            }
        }
    }
}

/// What asking for each key file's passphrase produced, shared by every key's callbacks.
///
/// A remembered answer means an archive with several stanzas asks a person once. A remembered
/// refusal lets `OfferedKeys::explain` name the key that stayed locked.
#[cfg(feature = "cli")]
#[derive(Clone, Default)]
struct KeyPassphrases(Arc<Mutex<Answers>>);

/// What has been asked so far, and of whom last.
#[cfg(feature = "cli")]
#[derive(Default)]
struct Answers {
    by_key: BTreeMap<PathBuf, Asked>,
    /// The key file most recently given a passphrase. age tries keys in order and gives up at
    /// the first that fails, so this is the key age was working on when it stopped.
    last_answered: Option<PathBuf>,
}

/// What came back when one key file's passphrase was asked for.
#[cfg(feature = "cli")]
enum Asked {
    Given(Zeroizing<String>),
    /// Nothing to ask, nobody to ask, or nothing typed. Carries the reason, so the run says
    /// which of those it was.
    Refused(String),
}

#[cfg(feature = "cli")]
impl KeyPassphrases {
    /// Locks the answers, taking them back from a poisoned lock.
    ///
    /// A poisoned lock means a panic while a passphrase was read. The data behind it is a
    /// cache and a log, so a refusal would only add a second failure with less information.
    fn entries(&self) -> std::sync::MutexGuard<'_, Answers> {
        self.0.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    /// The key files that were asked for a passphrase and did not get one, each with why.
    /// Empty when every key asked was answered.
    fn locked(&self) -> String {
        self.named(|asked| match asked {
            Asked::Refused(why) => Some(format!(" ({why})")),
            Asked::Given(_) => None,
        })
    }

    /// The key file a passphrase was most recently supplied for, which is the one that failed.
    ///
    /// age tries keys in order and stops at the first that errors, so every earlier key
    /// unlocked fine and must not be named as the fault.
    fn last_answered(&self) -> Option<PathBuf> {
        self.entries().last_answered.clone()
    }

    fn named(&self, describe: impl Fn(&Asked) -> Option<String>) -> String {
        self.entries()
            .by_key
            .iter()
            .filter_map(|(path, asked)| {
                describe(asked).map(|suffix| format!("{}{suffix}", path.display()))
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Supplies the passphrase that unlocks one `--identity` key file, when age asks for it.
///
/// age asks lazily, once it holds an encrypted key and a stanza that key might open, so an
/// unencrypted key or a plaintext archive never prompts.
#[cfg(feature = "cli")]
#[derive(Clone)]
struct KeyPassphraseSource {
    key_file: PathBuf,
    passphrase_file: Option<PathBuf>,
    is_interactive: bool,
    asked: KeyPassphrases,
}

#[cfg(feature = "cli")]
impl age::Callbacks for KeyPassphraseSource {
    /// Prints age's message to stderr. The message bypasses `Term`, because age sends it to
    /// ask a person to touch a hardware key, and `--quiet` must not drop that.
    fn display_message(&self, message: &str) {
        eprintln!("{message}");
    }

    /// Answers `None`, which age documents as "no confirmation UI". A default "yes" would
    /// answer a question nobody was shown.
    fn confirm(&self, _message: &str, _yes: &str, _no: Option<&str>) -> Option<bool> {
        None
    }

    /// Answers `None`. Only plugins ask for non-private input, and this tool needs none.
    fn request_public_string(&self, _description: &str) -> Option<String> {
        None
    }

    fn request_passphrase(&self, _description: &str) -> Option<SecretString> {
        let mut asked = self.asked.entries();
        if let Some(previous) = asked.by_key.get(&self.key_file) {
            return match previous {
                Asked::Given(passphrase) => Some(SecretString::from(passphrase.to_string())),
                Asked::Refused(_) => None,
            };
        }
        // The prompt says it wants the key's passphrase, because the person may have just been
        // asked for the archive's. age's own description names only the file.
        let answer = read_passphrase(
            Protects::IdentityKey,
            self.passphrase_file.as_deref(),
            &format!("Passphrase for the key {}: ", self.key_file.display()),
            Purpose::Opening,
            self.is_interactive,
        );
        let (remembered, given) = match answer {
            Ok(passphrase) => {
                let secret = SecretString::from(passphrase.to_string());
                (Asked::Given(passphrase), Some(secret))
            }
            Err(why) => (Asked::Refused(why.one_line()), None),
        };
        // age stops at the first key that fails, so the last key answered is the one to name
        if matches!(remembered, Asked::Given(_)) {
            asked.last_answered = Some(self.key_file.clone());
        }
        asked.by_key.insert(self.key_file.clone(), remembered);
        given
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Unreadable;

    impl Read for Unreadable {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the drive went away",
            ))
        }
    }

    /// A browser reading the user's file tells a failed read from damage by the error's kind.
    #[test]
    fn a_header_that_failed_to_read_is_not_reported_as_damaged() {
        let unreadable = scrypt_work(&mut Unreadable);
        assert!(
            matches!(&unreadable, Err(Error::PathlessIo(e)) if e.kind() == io::ErrorKind::PermissionDenied),
            "{unreadable:?}"
        );
        let cut_short = scrypt_work(&mut &b"age-encryption.org/v1\n-> scrypt"[..]);
        assert!(matches!(cut_short, Err(Error::Age(_))), "{cut_short:?}");
    }

    /// `doctor` renders "not encrypted" as readable by anyone, so that claim must never come
    /// from a failed read.
    #[cfg(feature = "cli")]
    #[test]
    fn a_file_that_could_not_be_read_is_not_reported_as_unencrypted() {
        let dir = std::env::temp_dir().join(format!("rad-backup-looks-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch directory is creatable");

        let short = dir.join("short");
        std::fs::write(&short, b"age").expect("scratch file is writable");
        assert!(
            !looks_encrypted(&short).expect("a file shorter than the magic is an answer"),
            "a three-byte file is not an age file"
        );

        // Linux opens a directory and fails on the read, which is the shape this guards
        let refused = looks_encrypted(&dir);
        assert!(refused.is_err(), "{refused:?}");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_written_work_factor_is_the_lowest_of_speed_the_cap_and_half_the_free_memory() {
        const MIB: u64 = 1 << 20;
        // (timed, free memory, expected)
        let cases = [
            (20, Some(800 * MIB), (18, true)),
            (21, Some(1024 * MIB), (19, true)),
            (17, Some(16 * 1024 * MIB), (17, false)),
            (20, Some(64 * MIB), (16, true)),
            (14, Some(64 * MIB), (14, false)),
            (18, Some(512 * MIB), (18, false)),
            (21, None, (20, false)),
            (19, None, (19, false)),
        ];
        for (timed, free, expected) in cases {
            assert_eq!(
                written_work_factor(timed, free),
                expected,
                "timed {timed}, free {free:?}"
            );
        }
    }

    #[cfg(all(feature = "cli", target_os = "linux"))]
    #[test]
    fn free_memory_is_read_from_mem_available_in_kib() {
        // The kernel pads each figure to a column
        let line = |name: &str, kib: u64| format!("{:<16}{kib:>8} kB\n", format!("{name}:"));
        let meminfo = [
            line("MemTotal", 1_004_500),
            line("MemFree", 120_000),
            line("MemAvailable", 786_432),
            line("SwapTotal", 2_097_148),
            line("SwapFree", 2_000_000),
        ]
        .concat();
        assert_eq!(parse_free_memory(&meminfo), Some(786_432 * 1024));
        assert_eq!(parse_free_memory(&line("MemTotal", 1_004_500)), None);
    }

    #[cfg(all(feature = "cli", target_os = "linux"))]
    #[test]
    fn a_process_cgroup_is_read_from_its_own_line_and_never_climbs_out() {
        let v2 = "0::/system.slice/radicle-backup.service\n";
        assert_eq!(
            cgroup_v2_path(v2),
            Some(Path::new("system.slice/radicle-backup.service"))
        );
        // A hybrid system lists its v1 hierarchies beside the v2 line
        let hybrid = "12:cpuacct,memory:/user.slice\n1:name=systemd:/user.slice\n0::/\n";
        assert_eq!(cgroup_v2_path(hybrid), Some(Path::new("")));
        assert_eq!(cgroup_v1_memory_path(hybrid), Some(Path::new("user.slice")));
        assert_eq!(cgroup_v1_memory_path("4:memsw:/a\n0::/b\n"), None);
        assert_eq!(cgroup_v2_path("4:memory:/docker/abc\n"), None);
        // The kernel shows a cgroup outside the namespace's root as a climb
        assert_eq!(cgroup_v2_path("0::/../../etc\n"), None);
        assert_eq!(cgroup_v1_memory_path("4:memory:/../x\n"), None);
        assert_eq!(cgroup_v2_path("0::relative\n"), None);
        let controllers = |memory: &str| {
            format!(
                "#subsys_name\thierarchy\tnum_cgroups\tenabled\ncpu\t2\t90\t1\nmemory\t{memory}\n"
            )
        };
        assert!(memory_controller_enabled(&controllers("0\t103\t1")));
        assert!(!memory_controller_enabled(&controllers("0\t1\t0")));
        assert!(!memory_controller_enabled(
            "#subsys_name\thierarchy\tnum_cgroups\tenabled\n"
        ));
    }

    #[cfg(all(feature = "cli", target_os = "linux"))]
    #[test]
    fn room_under_a_cgroup_limit_is_the_lower_limit_less_what_cannot_be_reclaimed() {
        const MIB: u64 = 1 << 20;
        let unlimited = || "max\n".to_string();
        let mib = |n: u64| format!("{}\n", n * MIB);
        let stat = |prefix: &str, active: u64, inactive: u64| {
            format!(
                "{prefix}anon 1000\n{prefix}active_file {}\n{prefix}inactive_file {}\n",
                active * MIB,
                inactive * MIB
            )
        };
        // (max, high, current, active and inactive file cache in MiB, expected)
        let cases = [
            (
                unlimited(),
                unlimited(),
                mib(50),
                (0, 0),
                Some(CgroupRoom::Unlimited),
            ),
            (
                mib(300),
                unlimited(),
                mib(100),
                (0, 0),
                Some(CgroupRoom::Bytes(200 * MIB)),
            ),
            (
                unlimited(),
                mib(300),
                mib(100),
                (0, 0),
                Some(CgroupRoom::Bytes(200 * MIB)),
            ),
            (
                mib(300),
                mib(250),
                mib(100),
                (0, 0),
                Some(CgroupRoom::Bytes(150 * MIB)),
            ),
            (
                mib(300),
                unlimited(),
                mib(290),
                (100, 140),
                Some(CgroupRoom::Bytes(250 * MIB)),
            ),
            (
                mib(300),
                unlimited(),
                mib(310),
                (0, 0),
                Some(CgroupRoom::Bytes(0)),
            ),
            ("lots\n".to_string(), unlimited(), mib(1), (0, 0), None),
        ];
        for (max, high, current, (active, inactive), expected) in cases {
            assert_eq!(
                parse_cgroup_room(&max, &high, &current, &stat("", active, inactive)),
                expected,
                "max {max:?}, high {high:?}, current {current:?}, cache {active} + {inactive}"
            );
        }
        assert_eq!(
            parse_cgroup_room(&mib(300), "max", &mib(1), "anon 1\n"),
            None
        );

        // v1 states the limit already resolved over every ancestor, and no limit as i64::MAX
        let v1 = |limit: u64, active, inactive| {
            format!(
                "hierarchical_memory_limit {limit}\n{}",
                stat("total_", active, inactive)
            )
        };
        assert_eq!(
            parse_cgroup_v1_room(&mib(290), &v1(300 * MIB, 100, 140)),
            Some(CgroupRoom::Bytes(250 * MIB))
        );
        assert_eq!(
            parse_cgroup_v1_room(&mib(290), &v1(9_223_372_036_854_771_712, 0, 0)),
            Some(CgroupRoom::Unlimited)
        );
        // The cgroup's own, non-hierarchical figures are not the ones that count
        assert_eq!(parse_cgroup_v1_room(&mib(1), &stat("", 0, 0)), None);
    }

    #[cfg(all(feature = "cli", target_os = "linux"))]
    #[test]
    fn the_cgroup_walk_takes_the_tightest_limit_from_its_own_level_up_to_the_root() {
        const MIB: u64 = 1 << 20;
        let scratch = crate::key::tests::TestScratch::create("crypt-cgroup-walk");
        let root = scratch.path_of("cgroups");
        // One level's limit files, with nothing in use but `current` and no file cache
        let level = |path: &str, max: &str, current: u64| {
            let dir = root.join(path);
            std::fs::create_dir_all(&dir).expect("the scratch tree is creatable");
            for (name, body) in [
                ("memory.max", max.to_string()),
                ("memory.high", "max".to_string()),
                ("memory.current", (current * MIB).to_string()),
                (
                    "memory.stat",
                    "active_file 0\ninactive_file 0\n".to_string(),
                ),
            ] {
                std::fs::write(dir.join(name), body).expect("the scratch tree is writable");
            }
        };
        let mib = |n: u64| (n * MIB).to_string();
        let own = Path::new("system.slice/job");
        // The service has no limit and its slice leaves 150 MiB, so the parent decides
        level("system.slice/job", "max", 10);
        level("system.slice", &mib(200), 50);
        level("", &mib(900), 100);
        assert_eq!(read_cgroup_v2_room(&root, own), Ok(Some(150 * MIB)));
        // The root's own limit counts, as a container's namespace root holds the container's
        level("", &mib(100), 40);
        assert_eq!(read_cgroup_v2_room(&root, own), Ok(Some(60 * MIB)));
        // A limit on the process's own level binds when it is the tightest
        level("system.slice/job", &mib(30), 10);
        assert_eq!(read_cgroup_v2_room(&root, own), Ok(Some(20 * MIB)));
        // A cgroup the tree does not hold is an error, never a guess of no limit
        assert!(read_cgroup_v2_room(&root, Path::new("gone/away")).is_err());
    }

    #[cfg(feature = "cli")]
    #[test]
    fn free_memory_is_the_tighter_of_the_machine_and_its_memory_limit() {
        let free = |bytes, bound| Some(FreeMemory { bytes, bound });
        // (machine, limit, expected)
        let cases = [
            (Some(800), Some(300), free(300, MemoryBound::Limit)),
            (Some(300), Some(800), free(300, MemoryBound::Machine)),
            (Some(300), Some(300), free(300, MemoryBound::Machine)),
            (Some(300), None, free(300, MemoryBound::Machine)),
            (None, Some(300), free(300, MemoryBound::Limit)),
            (None, None, None),
        ];
        for (machine, limit, expected) in cases {
            assert_eq!(tightest(machine, limit), expected, "{machine:?}, {limit:?}");
        }
    }

    #[test]
    fn an_archive_round_trips_through_a_passphrase() {
        let passphrase = Zeroizing::new("a passphrase with spaces".to_string());
        let plaintext = b"the 32 bytes that matter, pretend";

        let mut buffer = Vec::new();
        let mut sink = Sink::new(
            Box::new(io::Cursor::new(&mut buffer)),
            &Encryption::Passphrase(passphrase.clone()),
            None,
        )
        .expect("sink is buildable");
        sink.write_all(plaintext).expect("plaintext is writable");
        sink.finish().expect("sink finishes");

        assert!(buffer.starts_with(b"age-encryption.org/"));

        let mut reader = decrypting_reader(
            io::Cursor::new(&buffer),
            Some(&passphrase),
            &Identities::default(),
            None,
        )
        .expect("reader opens");
        let mut round_tripped = Vec::new();
        reader
            .read_to_end(&mut round_tripped)
            .expect("ciphertext is readable");
        assert_eq!(round_tripped, plaintext);
    }

    #[test]
    fn the_wrong_passphrase_is_reported_as_a_wrong_passphrase() {
        let mut buffer = Vec::new();
        let mut sink = Sink::new(
            Box::new(io::Cursor::new(&mut buffer)),
            &Encryption::Passphrase(Zeroizing::new("right".to_string())),
            None,
        )
        .expect("sink is buildable");
        sink.write_all(b"secret").expect("plaintext is writable");
        sink.finish().expect("sink finishes");

        let wrong = Zeroizing::new("wrong".to_string());
        let opened = decrypting_reader(
            io::Cursor::new(&buffer),
            Some(&wrong),
            &Identities::default(),
            None,
        );
        assert!(matches!(opened, Err(Error::WrongPassphrase)));
    }

    #[test]
    fn an_archive_asking_for_more_work_than_is_safe_is_refused_before_scrypt_runs() {
        let passphrase = Zeroizing::new("right".to_string());
        let mut buffer = Vec::new();
        let mut sink = Sink::new(
            Box::new(io::Cursor::new(&mut buffer)),
            &Encryption::Passphrase(passphrase.clone()),
            Some(10),
        )
        .expect("sink is buildable");
        sink.write_all(b"secret").expect("plaintext is writable");
        sink.finish().expect("sink finishes");
        let header_end = buffer
            .windows(4)
            .position(|w| w == b"\n---")
            .expect("an age header ends in a MAC line");
        let header = std::str::from_utf8(&buffer[..header_end]).expect("an age header is text");
        let stanza = header
            .lines()
            .find(|line| line.starts_with("-> scrypt "))
            .expect("a passphrase archive has a scrypt stanza");
        let (salt, _) = stanza
            .rsplit_once(' ')
            .expect("the stanza ends in its work factor");
        let crafted = header.replacen(stanza, &format!("{salt} 40"), 1);
        let mut tampered = crafted.into_bytes();
        tampered.extend_from_slice(&buffer[header_end..]);

        // Work factor 40 is 128 TiB of scrypt memory, so any of these that ran scrypt would
        // fail some other way or never return
        for max_work_factor in [None, Some(20)] {
            let opened = decrypting_reader(
                io::Cursor::new(&tampered),
                Some(&passphrase),
                &Identities::default(),
                max_work_factor,
            );
            assert!(
                matches!(opened, Err(Error::ExcessiveWork { required: 40 })),
                "a good archive is neither damaged nor locked by a wrong passphrase"
            );
        }
        assert!(matches!(
            unwrap_file_key(io::Cursor::new(&tampered), &passphrase, 20),
            Err(Error::ExcessiveWork { required: 40 })
        ));
    }

    #[test]
    fn a_pinned_work_factor_is_the_one_the_header_asks_for_and_a_ceiling_below_it_refuses() {
        let passphrase = Zeroizing::new("right".to_string());
        let mut buffer = Vec::new();
        let mut sink = Sink::new(
            Box::new(io::Cursor::new(&mut buffer)),
            &Encryption::Passphrase(passphrase.clone()),
            // Far below the one-second factor age times on any machine, which a busy machine
            // can bring down to 12, so a pin that was ignored cannot pass
            Some(2),
        )
        .expect("sink is buildable");
        sink.write_all(b"secret").expect("plaintext is writable");
        sink.finish().expect("sink finishes");

        let work = scrypt_work(&mut io::Cursor::new(&buffer))
            .expect("the header reads")
            .expect("a passphrase archive asks for work");
        assert_eq!(work.required, 2);

        // A damaged stanza must not read as an archive encrypted to a key
        let header_end = buffer
            .windows(4)
            .position(|w| w == b"\n---")
            .expect("the header ends");
        let header = String::from_utf8(buffer[..header_end].to_vec()).expect("the header is text");
        let salt = header
            .lines()
            .find_map(|line| line.strip_prefix("-> scrypt "))
            .and_then(|args| args.split(' ').next())
            .expect("the stanza has a salt");
        let damaged = [
            header.replacen(salt, &salt[..salt.len() - 2], 1).as_bytes(),
            &buffer[header_end..],
        ]
        .concat();
        let refused = scrypt_work(&mut io::Cursor::new(&damaged));
        assert!(matches!(refused, Err(Error::Age(_))), "{refused:?}");

        // The caller's ceiling is the one applied, not age's calibrated default
        assert!(matches!(
            decrypting_reader(
                io::Cursor::new(&buffer),
                Some(&passphrase),
                &Identities::default(),
                Some(1),
            ),
            Err(Error::ExcessiveWork { required: 2 })
        ));
        assert!(matches!(
            unwrap_file_key(io::Cursor::new(&buffer), &passphrase, 1),
            Err(Error::ExcessiveWork { required: 2 })
        ));
    }

    #[test]
    fn a_damaged_payload_is_reported_as_damage_and_not_as_a_wrong_passphrase() {
        let passphrase = Zeroizing::new("right".to_string());
        let mut buffer = Vec::new();
        let mut sink = Sink::new(
            Box::new(io::Cursor::new(&mut buffer)),
            &Encryption::Passphrase(passphrase.clone()),
            None,
        )
        .expect("sink is buildable");
        sink.write_all(&[7u8; 4096]).expect("plaintext is writable");
        sink.finish().expect("sink finishes");

        // The last byte is inside the payload, well past the header the passphrase unwraps
        let last = buffer.len() - 1;
        buffer[last] ^= 0xff;

        let mut reader = decrypting_reader(
            io::Cursor::new(&buffer),
            Some(&passphrase),
            &Identities::default(),
            None,
        )
        .expect("the header still opens, because the passphrase is right");
        let mut read_back = Vec::new();
        let failure = reader
            .read_to_end(&mut read_back)
            .expect_err("a flipped byte cannot authenticate");
        assert!(failure.to_string().contains("damaged"), "{failure}");
    }

    #[cfg(feature = "cli")]
    use crate::key::tests::TestScratch;

    /// The refusal for a key that is not a recipient, which the other failures must not say.
    #[cfg(feature = "cli")]
    const NO_KEY_OPENS_IT: &str = "none of the --identity keys opens this archive";

    #[cfg(feature = "cli")]
    fn scratch_path(scratch: &TestScratch, name: &str) -> PathBuf {
        scratch.path_of(&format!("{name}.age"))
    }

    /// Owner-only, because an archive holds the secret its key unlocks, and `File::create`
    /// follows a symlink planted under the name.
    #[cfg(feature = "cli")]
    fn written_archive(scratch: &TestScratch, name: &str, encryption: &Encryption) -> PathBuf {
        let path = scratch_path(scratch, name);
        let file = crate::perms::create_private_file(&path).expect("scratch file is creatable");
        let mut sink = Sink::new(Box::new(file), encryption, None).expect("sink is buildable");
        sink.write_all(b"secret").expect("plaintext is writable");
        sink.finish().expect("sink finishes");
        path
    }

    /// A throwaway ed25519 key file and the `ssh-ed25519 AAAA...` line naming its public half.
    ///
    /// The key goes through `key::openssh_from_seed`, the path a key restored from words
    /// takes, so the fixture matches real keys. Two `seed` values give unrelated identities.
    #[cfg(feature = "cli")]
    fn ssh_key_file(
        scratch: &TestScratch,
        name: &str,
        seed: u8,
        passphrase: Option<&str>,
    ) -> (PathBuf, String) {
        let seed = Zeroizing::new([seed; 32]);
        let openssh = crate::key::openssh_from_seed(
            &seed,
            passphrase.map(|p| Zeroizing::new(p.to_string())).as_ref(),
        )
        .expect("a key is buildable from a seed");
        let recipient = crate::key::identity_from_seed(&seed)
            .and_then(|identity| identity.to_openssh())
            .expect("the public half is renderable");
        let path = scratch_path(scratch, name);
        let mut file = crate::perms::create_private_file(&path).expect("scratch key is creatable");
        file.write_all(openssh.as_bytes())
            .expect("scratch key is writable");
        (path, recipient)
    }

    /// Owner-only, because `/tmp` is shared and SECURITY.md requires passphrase files to be
    /// private.
    #[cfg(feature = "cli")]
    fn passphrase_file(scratch: &TestScratch, name: &str, passphrase: &str) -> PathBuf {
        let path = scratch_path(scratch, name);
        let mut file = crate::perms::create_private_file(&path).expect("scratch file is creatable");
        file.write_all(passphrase.as_bytes())
            .expect("scratch passphrase file is writable");
        path
    }

    /// Opens a recipient-encrypted archive the way `--identity` does, with no terminal, which
    /// is how a timer meets every case below.
    #[cfg(feature = "cli")]
    fn opened_with(
        archive: &Path,
        key_files: &[PathBuf],
        passphrase_file: Option<&Path>,
    ) -> Result<Vec<u8>> {
        let file = std::fs::File::open(archive).map_err(|e| Error::io(archive, e))?;
        let mut reader = decrypting_reader(
            file,
            None,
            &Identities {
                files: key_files.to_vec(),
                passphrase_file: passphrase_file.map(Path::to_path_buf),
                is_interactive: false,
            },
            None,
        )?;
        let mut plaintext = Vec::new();
        reader
            .read_to_end(&mut plaintext)
            .map_err(Error::PathlessIo)?;
        Ok(plaintext)
    }

    #[cfg(feature = "cli")]
    #[test]
    fn a_passphrase_protected_key_opens_the_archive_it_is_a_recipient_of() {
        let scratch = TestScratch::create("crypt-locked");
        let (key, recipient) = ssh_key_file(&scratch, "locked-key", 7, Some("hunter2"));
        let archive = written_archive(&scratch, "locked", &Encryption::Recipients(vec![recipient]));
        let unlocks = passphrase_file(&scratch, "locked-pass", "hunter2\n");

        let plaintext = opened_with(&archive, std::slice::from_ref(&key), Some(&unlocks))
            .expect("the right key with the right passphrase opens the archive");

        assert_eq!(plaintext, b"secret");
    }

    /// `age-keygen` writes its key under two comment lines, and that file is what a user keeps
    #[cfg(feature = "cli")]
    #[test]
    #[allow(deprecated)] // a classic age key, the kind `--recipient` takes
    fn a_key_file_as_age_keygen_writes_it_opens_the_archive_it_is_a_recipient_of() {
        use age::secrecy::ExposeSecret;
        let scratch = TestScratch::create("crypt-age-keygen");
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public().to_string();
        let archive = written_archive(
            &scratch,
            "age-keygen",
            &Encryption::Recipients(vec![recipient.clone()]),
        );
        let key = scratch_path(&scratch, "age-keygen-key");
        let mut file = crate::perms::create_private_file(&key).expect("scratch file is creatable");
        write!(
            file,
            "# created: 2026-11-19T12:00:00Z\n# public key: {recipient}\n{}\n",
            identity.to_string().expose_secret()
        )
        .expect("scratch key file is writable");

        let plaintext =
            opened_with(&archive, &[key], None).expect("the age key file opens the archive");

        assert_eq!(plaintext, b"secret");
    }

    /// An age or age plugin line after an ssh key must not hide the ssh key, which age tries first
    #[cfg(feature = "cli")]
    #[test]
    #[allow(deprecated)] // a classic age key, the kind `--identity` takes
    fn an_ssh_key_file_with_an_age_line_after_it_still_opens_the_archive() {
        use age::secrecy::ExposeSecret;
        let scratch = TestScratch::create("crypt-ssh-then-age");
        let (key, recipient) = ssh_key_file(&scratch, "ssh-key-with-age-line", 21, None);
        let archive = written_archive(
            &scratch,
            "ssh-then-age",
            &Encryption::Recipients(vec![recipient]),
        );
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&key)
            .expect("scratch key is writable");
        let age_key = age::x25519::Identity::generate();
        writeln!(file, "{}", age_key.to_string().expose_secret()).expect("scratch key is writable");
        writeln!(file, "AGE-PLUGIN-YUBIKEY-1QQQQQQQQQQ").expect("scratch key is writable");

        let plaintext = opened_with(&archive, &[key], None).expect("the ssh key opens the archive");

        assert_eq!(plaintext, b"secret");
    }

    /// Bech32 allows a key in all capitals, which a key read off a QR code or a printout can
    /// be, and a `schedule` set up with one before age 0.13 must keep backing up
    #[cfg(feature = "cli")]
    #[test]
    #[allow(deprecated)] // a classic age key, the kind `--recipient` takes
    fn a_recipient_in_capitals_encrypts_to_the_same_key_as_its_lowercase_form() {
        use age::secrecy::ExposeSecret;
        let scratch = TestScratch::create("crypt-capitals");
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public().to_string().to_uppercase();
        let archive = written_archive(
            &scratch,
            "capitals",
            &Encryption::Recipients(vec![recipient]),
        );
        let key = scratch_path(&scratch, "capitals-key");
        let mut file = crate::perms::create_private_file(&key).expect("scratch file is creatable");
        writeln!(file, "{}", identity.to_string().expose_secret())
            .expect("scratch key file is writable");

        let plaintext = opened_with(&archive, &[key], None).expect("the lowercase key opens it");

        assert_eq!(plaintext, b"secret");
    }

    /// Bech32 allows a key in all lowercase too, and 0.5.0 opened archives with one, so a
    /// restore must not stop at the user's own key
    #[cfg(feature = "cli")]
    #[test]
    #[allow(deprecated)] // a classic age key, the kind `--recipient` takes
    fn a_secret_key_in_lowercase_opens_the_archive_its_key_is_a_recipient_of() {
        use age::secrecy::ExposeSecret;
        let scratch = TestScratch::create("crypt-lowercase");
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public().to_string();
        let archive = written_archive(
            &scratch,
            "lowercase",
            &Encryption::Recipients(vec![recipient.clone()]),
        );
        let secret = identity.to_string().expose_secret().to_lowercase();
        let bare = scratch_path(&scratch, "lowercase-bare");
        let keygen = scratch_path(&scratch, "lowercase-keygen");
        for (path, text) in [
            (&bare, format!("{secret}\n")),
            (&keygen, format!("# public key: {recipient}\n{secret}\n")),
        ] {
            let mut file =
                crate::perms::create_private_file(path).expect("scratch file is creatable");
            write!(file, "{text}").expect("scratch key file is writable");
        }

        for key in [bare, keygen] {
            let plaintext = opened_with(&archive, std::slice::from_ref(&key), None)
                .expect("the lowercase key opens the archive");
            assert_eq!(plaintext, b"secret");
        }
    }

    /// An empty passphrase file is a mistake. After `touch pass`, a scheduled restore would
    /// otherwise hand age an empty string and report the key as the wrong one.
    #[cfg(feature = "cli")]
    #[test]
    fn an_empty_identity_passphrase_file_is_refused_rather_than_offered_to_age() {
        let scratch = TestScratch::create("crypt-empty-pass");
        let (key, recipient) = ssh_key_file(&scratch, "empty-pass-key", 13, Some("hunter2"));
        let archive = written_archive(
            &scratch,
            "empty-pass",
            &Encryption::Recipients(vec![recipient]),
        );
        let empty = passphrase_file(&scratch, "empty-pass-file", "");

        let failure = opened_with(&archive, std::slice::from_ref(&key), Some(&empty))
            .expect_err("an empty passphrase unlocks nothing");

        let said = failure.one_line();
        assert!(said.contains("stayed locked"), "{said}");
        assert!(said.contains("is empty"), "{said}");
    }

    #[cfg(feature = "cli")]
    #[test]
    fn a_wrong_passphrase_for_the_key_is_reported_as_that_and_not_as_a_key_that_does_not_match() {
        let scratch = TestScratch::create("crypt-wrong-pass");
        let (key, recipient) = ssh_key_file(&scratch, "wrong-pass-key", 8, Some("hunter2"));
        let archive = written_archive(
            &scratch,
            "wrong-pass",
            &Encryption::Recipients(vec![recipient]),
        );
        let unlocks = passphrase_file(&scratch, "wrong-pass-file", "not hunter2");

        let failure = opened_with(&archive, std::slice::from_ref(&key), Some(&unlocks))
            .expect_err("a wrong key passphrase cannot open the archive");

        let said = failure.one_line();
        assert!(said.contains(&key.display().to_string()), "{said}");
        assert!(matches!(failure, Error::KeyNotUsable { .. }), "{said}");
        // age itself reports a non-recipient here, which sends the holder of the right key
        // looking for another
        assert!(!said.contains(NO_KEY_OPENS_IT), "{said}");
    }

    /// age stops at the first key it cannot use, so exactly one key is the failure, and a key
    /// that unlocked must not be named beside it.
    #[cfg(feature = "cli")]
    #[test]
    fn a_key_that_unlocked_is_not_named_beside_the_one_that_did_not() {
        let scratch = TestScratch::create("crypt-two");
        // One passphrase file, right for the first key and wrong for the second, as when two
        // locked keys share one --identity-passphrase-file
        let (first, _) = ssh_key_file(&scratch, "two-first", 14, Some("hunter2"));
        let (second, recipient) = ssh_key_file(&scratch, "two-second", 15, Some("different"));
        let archive = written_archive(&scratch, "two", &Encryption::Recipients(vec![recipient]));
        let unlocks = passphrase_file(&scratch, "two-pass", "hunter2");

        let failure = opened_with(&archive, &[first.clone(), second.clone()], Some(&unlocks))
            .expect_err("the recipient key's passphrase was not the one given");

        let said = failure.one_line();
        assert!(said.contains(&second.display().to_string()), "{said}");
        assert!(!said.contains(&first.display().to_string()), "{said}");
    }

    #[cfg(feature = "cli")]
    #[test]
    fn a_key_that_stayed_locked_is_named_instead_of_being_called_the_wrong_key() {
        let scratch = TestScratch::create("crypt-no-pass");
        let (key, recipient) = ssh_key_file(&scratch, "no-pass-key", 9, Some("hunter2"));
        let archive = written_archive(
            &scratch,
            "no-pass",
            &Encryption::Recipients(vec![recipient]),
        );

        // No passphrase file, no variable and nobody to prompt, which is how a timer runs
        let failure = opened_with(&archive, std::slice::from_ref(&key), None)
            .expect_err("a key nothing can unlock opens nothing");

        let said = failure.one_line();
        assert!(said.contains("stayed locked"), "{said}");
        assert!(said.contains(&key.display().to_string()), "{said}");
        assert!(said.contains(IDENTITY_PASSPHRASE_ENV), "{said}");
        assert!(!said.contains(NO_KEY_OPENS_IT), "{said}");
    }

    #[cfg(feature = "cli")]
    #[test]
    fn an_unrelated_key_is_still_reported_as_a_key_the_archive_was_not_encrypted_to() {
        let scratch = TestScratch::create("crypt-unrelated");
        let (_, recipient) = ssh_key_file(&scratch, "unrelated-recipient", 10, None);
        let (other, _) = ssh_key_file(&scratch, "unrelated-key", 11, None);
        let archive = written_archive(
            &scratch,
            "unrelated",
            &Encryption::Recipients(vec![recipient]),
        );

        let failure = opened_with(&archive, std::slice::from_ref(&other), None)
            .expect_err("a key that is not a recipient opens nothing");

        let said = failure.one_line();
        assert!(said.contains(NO_KEY_OPENS_IT), "{said}");
        assert!(!said.contains("stayed locked"), "{said}");
    }

    /// An encrypted key in the PEM format `ssh-keygen` wrote before OpenSSH 7.8, which age
    /// recognises and cannot use. The body is filler, because nothing decodes that far.
    #[cfg(feature = "cli")]
    const LEGACY_PEM_KEY: &str = "-----BEGIN RSA PRIVATE KEY-----\n\
         Proc-Type: 4,ENCRYPTED\n\
         DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\
         \n\
         QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2\n\
         -----END RSA PRIVATE KEY-----\n";

    /// Owner-only although the body is filler, because a key-shaped test file at the umask
    /// default is the pattern a real key gets copied from.
    #[cfg(feature = "cli")]
    fn legacy_key_file(scratch: &TestScratch, name: &str) -> PathBuf {
        let path = scratch_path(scratch, name);
        let mut file = crate::perms::create_private_file(&path).expect("scratch key is creatable");
        file.write_all(LEGACY_PEM_KEY.as_bytes())
            .expect("scratch key is writable");
        path
    }

    #[cfg(feature = "cli")]
    #[test]
    fn a_key_age_cannot_use_is_named_as_that_rather_than_as_the_wrong_key() {
        let scratch = TestScratch::create("crypt-unsupported");
        let (_, recipient) = ssh_key_file(&scratch, "unsupported-recipient", 12, None);
        let archive = written_archive(
            &scratch,
            "unsupported",
            &Encryption::Recipients(vec![recipient]),
        );
        let key = legacy_key_file(&scratch, "unsupported-key");

        let failure = opened_with(&archive, std::slice::from_ref(&key), None)
            .expect_err("a key age cannot use opens nothing");

        let said = failure.one_line();
        assert!(said.contains(&key.display().to_string()), "{said}");
        assert!(!said.contains(NO_KEY_OPENS_IT), "{said}");
        // age's own message is a multi-line block recommending `rage`, a program the reader
        // did not run
        assert!(!said.contains("rage"), "{said}");
    }

    /// `for k in ~/.ssh/id_*` passes `id_ecdsa` beside `id_ed25519`, so one unusable key must
    /// not stop a recovery that the key beside it can finish.
    #[cfg(feature = "cli")]
    #[test]
    fn a_key_age_cannot_use_does_not_stop_the_key_beside_it_from_opening_the_archive() {
        let scratch = TestScratch::create("crypt-mixed");
        let (good, recipient) = ssh_key_file(&scratch, "mixed-good", 16, None);
        let archive = written_archive(&scratch, "mixed", &Encryption::Recipients(vec![recipient]));
        let legacy = legacy_key_file(&scratch, "mixed-legacy");

        // Unusable key first, so it is not merely being reached after the archive is open
        let plaintext = opened_with(&archive, &[legacy.clone(), good.clone()], None)
            .expect("a key age cannot read is not a reason to abandon the one that works");
        assert_eq!(plaintext, b"secret");
    }

    /// With no usable key at all, the run stops with the reason. "No key matched" would send
    /// someone to look for a key they already hold.
    #[cfg(feature = "cli")]
    #[test]
    fn a_run_with_no_usable_key_at_all_says_so_instead_of_reporting_no_match() {
        let scratch = TestScratch::create("crypt-none-usable");
        let (_, recipient) = ssh_key_file(&scratch, "none-usable-recipient", 17, None);
        let archive = written_archive(
            &scratch,
            "none-usable",
            &Encryption::Recipients(vec![recipient]),
        );
        let legacy = legacy_key_file(&scratch, "none-usable-legacy");

        let failure = opened_with(&archive, std::slice::from_ref(&legacy), None)
            .expect_err("nothing usable was offered");

        let said = failure.one_line();
        assert!(said.contains("can be used"), "{said}");
        assert!(!said.contains(NO_KEY_OPENS_IT), "{said}");
        assert!(said.contains(&legacy.display().to_string()), "{said}");
    }

    #[cfg(feature = "cli")]
    #[test]
    #[allow(deprecated)] // a classic age key, the kind `--recipient` takes
    fn only_a_passphrase_archive_is_the_one_that_asks_for_a_passphrase() {
        let scratch = TestScratch::create("crypt-needs-passphrase");
        let passphrase = written_archive(
            &scratch,
            "passphrase",
            &Encryption::Passphrase(Zeroizing::new("open sesame".to_string())),
        );
        assert!(needs_passphrase(&passphrase).expect("header is readable"));

        // A recipient archive opens with its private key, so an escrow-key restore with no
        // terminal has no passphrase prompt to answer
        let recipient = age::x25519::Identity::generate().to_public().to_string();
        let keyed = written_archive(
            &scratch,
            "recipient",
            &Encryption::Recipients(vec![recipient]),
        );
        assert!(!needs_passphrase(&keyed).expect("header is readable"));

        // A plaintext archive holds its secret in the clear and has nothing to unlock
        let plain = written_archive(&scratch, "plain", &Encryption::Plaintext);
        assert!(!needs_passphrase(&plain).expect("header is readable"));
    }

    #[test]
    fn a_passphrase_cannot_reach_a_log_through_a_debug_format() {
        let encryption = Encryption::Passphrase(Zeroizing::new("hunter2".to_string()));
        let rendered = format!("{encryption:?}");
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert!(rendered.contains("passphrase"), "{rendered}");
    }

    #[test]
    fn a_plaintext_sink_writes_exactly_what_it_was_given() {
        let mut buffer = Vec::new();
        let mut sink = Sink::new(
            Box::new(io::Cursor::new(&mut buffer)),
            &Encryption::Plaintext,
            None,
        )
        .expect("sink is buildable");
        sink.write_all(b"no secrets here").expect("writable");
        sink.finish().expect("sink finishes");
        assert_eq!(buffer, b"no secrets here");
    }
}
