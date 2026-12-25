//! Restores a home by unpacking into staging and installing only what checks out.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::cli::{self, Restore};
use crate::cmd::{Ctx, Scratch, rad_command};
use crate::container::Reader;
use crate::crypt;
use crate::db::Policies;
use crate::error::{EXIT_CHECKS_FAILED, Error, Result};
use crate::exec::Answer;
use crate::git::{self, Git};
use crate::home::{Home, is_a_link};
use crate::key::{Identity, SecretKey};
use crate::leftover::{self, Leftover};
use crate::manifest::{Manifest, RepoRecord};
use crate::network::{self, Copy, Fetched, Place, Question, Standing};
use crate::perms::{copy_doc, copy_secret, set_dir_owner_only};
use crate::rad::{Cached, PolicyCommand, Rad};
use crate::state;
use crate::term::{self, Mark, with_rad_home};
use zeroize::Zeroizing;

/// Asks whether to restore through a link at one of the home's own directories, and returns
/// each one with where it led when the user answered.
///
/// Every writer follows such a link, so `keys` aimed elsewhere takes the private key and
/// `storage` takes every repository. `--yes` consents, which a second-disk layout needs. A
/// run with nobody to ask refuses. `--force` never covers writing outside the home.
fn settle_directories_that_point_elsewhere(ctx: &Ctx) -> Result<Vec<Settled>> {
    let elsewhere = ctx.home.directories_that_point_elsewhere();
    if elsewhere.is_empty() {
        return Ok(Vec::new());
    }
    let mut settled = Vec::with_capacity(elsewhere.len());
    for name in &elsewhere {
        let here = ctx.home.path().join(name);
        let there = std::fs::read_link(&here);
        let where_to = match &there {
            Ok(there) => there.display().to_string(),
            Err(e) => format!("a place that could not be read ({e})"),
        };
        ctx.term
            .warn(&format!("{} is a symlink to {where_to}", here.display()));
        settled.push(Settled {
            name,
            leads_to: there.ok(),
        });
    }
    ctx.term.detail(&format!(
        "anything restored through a symlink ends up where it leads, not in {}",
        ctx.home.path().display()
    ));
    if ctx.term.confirm("restore through them anyway?")? {
        return Ok(settled);
    }
    // Only a run with nobody to ask is told to pass --yes, never a user who answered `n`
    let (links, them) = match elsewhere.len() {
        1 => ("is a symlink", "it"),
        _ => ("are symlinks", "them"),
    };
    let (why, remedy) = match ctx.term.is_interactive() {
        true => (
            format!("You chose not to restore through {them}."),
            format!("move {them} aside, or restore into a different --home"),
        ),
        false => (
            format!("rad-backup could not ask whether to restore through {them}."),
            format!("pass --yes to restore through {them}, or move {them} aside"),
        ),
    };
    Err(Error::refused(
        format!(
            "{} in {} {links} to somewhere else. {why}",
            term::shortlist(&elsewhere),
            ctx.home.path().display(),
        ),
        remedy,
    ))
}

/// One of the home's own directories that leads elsewhere, and where it led at consent.
///
/// `leads_to` is `None` for a link that could not be resolved, which matches no later reading
/// and so is always refused.
struct Settled {
    name: &'static str,
    leads_to: Option<std::path::PathBuf>,
}

/// Refuses a link at one of the home's own directories that does not lead where it did when
/// the user consented.
///
/// Unpacking takes minutes, and a link swapped mid-run is a question nobody answered, so
/// `--yes` does not cover it. `ci/pins.sh` pins both call sites, since no test can do it.
fn refuse_a_link_that_appeared_mid_restore(home: &Home, settled: &[Settled]) -> Result<()> {
    let elsewhere: Vec<&'static str> = home
        .directories_that_point_elsewhere()
        .into_iter()
        .filter(|name| {
            let leads_to = std::fs::read_link(home.path().join(name)).ok();
            !settled
                .iter()
                .any(|was| was.name == *name && was.leads_to.is_some() && was.leads_to == leads_to)
        })
        .collect();
    if elsewhere.is_empty() {
        return Ok(());
    }
    Err(Error::refused(
        format!(
            "{} in {} changed while the restore was running",
            term::shortlist(&elsewhere),
            home.path().display()
        ),
        "something else is writing to the home you are restoring into. Find out what, then \
         restore again",
    ))
}

/// Refuses a home whose key is a link to a file that is not there, such as one on a detached
/// disk. The key may still exist, and a restore would put a file in place of the link.
fn refuse_a_key_link_that_leads_nowhere(home: &Home) -> Result<()> {
    let key = home.secret_key();
    let Ok(target) = std::fs::read_link(&key) else {
        return Ok(());
    };
    match std::fs::metadata(&key) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::refused(
            format!(
                "{} is a link to {}, which is not there",
                key.display(),
                target.display()
            ),
            "attach the disk it is on, or move the link aside, then restore again",
        )),
        _ => Ok(()),
    }
}

/// Refuses a home, or a keys folder, where other accounts could open the key. Asked before
/// anything is unpacked or made, because a restore would otherwise stop only when it is about
/// to install the key.
fn refuse_a_home_open_to_others(home: &Home) -> Result<()> {
    // `keys` can be a link to another disk
    for named in [home.path(), &home.keys_dir()] {
        let whole = std::path::absolute(named).map_err(|e| Error::io(named, e))?;
        let there = whole.ancestors().find(|above| above.is_dir());
        if there.is_some_and(crate::perms::is_open_to_others) {
            return Err(Error::refused(
                format!(
                    "{} is on a network share or on a disk that keeps no rights, such as a USB \
                     stick with FAT or exFAT, so other accounts could open your key there",
                    named.display()
                ),
                "restore to a folder on a local NTFS disk with --home <path>",
            ));
        }
    }
    Ok(())
}

pub fn run(ctx: &Ctx, args: &Restore) -> Result<std::process::ExitCode> {
    refuse_a_key_link_that_leads_nowhere(&ctx.home)?;
    // The links are settled before the `--words` branch, which also writes a key into `keys`
    let settled = settle_directories_that_point_elsewhere(ctx)?;
    refuse_a_home_open_to_others(&ctx.home)?;
    if args.words {
        return crate::cmd::words::restore(ctx, args.alias.as_deref())
            .map(|()| std::process::ExitCode::SUCCESS);
    }

    let Some(archive) = &args.archive else {
        return Err(Error::refused(
            "no archive was named",
            "give a path to one, or pass --words to restore from a recovery sheet",
        ));
    };
    let home = &ctx.home;
    let term = &ctx.term;

    // A home whose key `move` retired holds no identity yet still holds every repository, and
    // a restore rewinds all of their refs with a `--force` fetch
    if !args.force {
        if home.holds_identity()? {
            return Err(Error::refused(
                format!("{} already holds an identity", home.path().display()),
                "move it aside, restore into a different --home, or pass --force to restore over \
                 it, which keeps a key that is the same as the archive's",
            ));
        }
        let occupied = home.what_a_restore_would_overwrite();
        if !occupied.is_empty() {
            return Err(Error::refused(
                format!(
                    "{} already holds {}, which a restore would overwrite",
                    home.path().display(),
                    occupied.join(", ")
                ),
                "restore into a different --home, or pass --force to overwrite what is there",
            ));
        }
    }
    // Only a node proven stopped passes. An unreachable socket may still belong to a running
    // node, and installing under one corrupts the home.
    let state = home.probe_node_state();
    if !state.is_stopped() {
        return Err(match state.doubt() {
            Some(doubt) => Error::refused(
                format!(
                    "cannot tell whether a node is running for {}: {doubt}",
                    home.path().display()
                ),
                "make sure no node is running, then restore again",
            ),
            None => match home.borrowed_socket() {
                Some(socket) => Error::refused(
                    format!(
                        "a node is running on {}, the socket RAD_SOCKET points to",
                        socket.display()
                    ),
                    "stop that node, or unset RAD_SOCKET if it belongs to another home. Then \
                     restore again",
                ),
                None => Error::refused(
                    format!("the node for {} is running", home.path().display()),
                    format!(
                        "run `{}`, then restore again\n\
                         a running node can damage your Radicle data during a restore",
                        rad_command(ctx, "node stop")
                    ),
                ),
            },
        });
    }

    // Read now, while the archive is certainly present. After a multi-gigabyte unpack the file
    // may have moved, and a wrong "unencrypted" in the record makes `doctor` fail the archive.
    let encrypted = crypt::looks_encrypted(archive)?;
    let passphrase = crate::cmd::read_archive_passphrase(ctx, archive)?;

    // Staging sits beside the home by default, so the filesystem that has to hold the
    // restored data is the one proven to have room for it before anything is installed
    let parent = crate::cmd::beside_the_home(ctx.global.temp_dir.as_deref(), home.path())?;
    std::fs::create_dir_all(&parent).map_err(|e| Error::io(&parent, e))?;
    refuse_a_leftover_node(ctx, &parent)?;
    let scratch = crate::cmd::create_for_the_key(&parent, ctx.global.temp_dir.is_some())?;
    let staging = scratch.path_of("home");

    term.step(&format!("unpacking {}", archive.display()));
    let scan =
        Reader::open(archive, passphrase.as_ref(), &ctx.identities())?.unpack(archive, &staging)?;

    let problems = scan.mismatches();
    if !problems.is_empty() {
        for problem in &problems {
            term.fail(problem);
        }
        return Err(Error::refused(
            "the files in this archive do not match its own record of them. Nothing was installed",
            "check the file transferred completely, or restore an older archive",
        ));
    }
    let manifest = scan.manifest;
    prove_identity(&staging, &manifest)?;
    term.ok(&format!(
        "the archive holds {} ({})",
        manifest.identity.alias.as_deref().unwrap_or("unnamed"),
        manifest.identity.did
    ));

    // Checked before a byte is written, because exit 4 promises that nothing was written. From
    // inside `replay_policies` it would exit 4 over a home already rewritten.
    if args.replay_policies && !Rad::new(ctx.home.path()).is_available() {
        return Err(Error::refused(
            "--replay-policies needs rad on PATH",
            "install rad, or drop the flag and let the database be copied instead",
        ));
    }

    // Grove writes its policies to `policies.json` alone, so with no database to copy they are
    // replayed unasked, over whatever policies the home has. The home's database is replaced
    // only when the flag asked for that and there is something to replay.
    let archived_policies = read_policies_json(&staging);
    let lists_policies = !matches!(archived_policies, Ok(None));
    let only_in_json = !staging.join("node/policies.db").is_file() && lists_policies;
    let replays = args.replay_policies || only_in_json;
    let is_replayable = matches!(archived_policies, Ok(Some(_))) && !replays;
    let policies = match &archived_policies {
        Ok(Some(_)) if args.replay_policies => PolicySource::Replay,
        // An archive that lists no policies has none to restore, so the home keeps its own
        Ok(None) if staging.join("policies.json").is_file() && ctx.home.policies_db().is_file() => {
            PolicySource::Home
        }
        _ => PolicySource::Copy,
    };
    // The network is asked before anything is installed. An interrupted restore then leaves the
    // home as it was, and `--force` can still compare the copies the home already holds.
    let wanted = match args.no_sync {
        true => NetworkCheck::Declined,
        false => NetworkCheck::Wanted,
    };
    let plans = plan_repositories(ctx, &scratch, &staging, &manifest, wanted)?;
    // Looked at again, because the comparison can take minutes and another restore can have
    // filled the home meanwhile
    if !args.force && (home.holds_identity()? || !home.what_a_restore_would_overwrite().is_empty())
    {
        return Err(Error::refused(
            format!(
                "{} was empty when this restore began and is not any more. This restore installed \
                 nothing",
                home.path().display()
            ),
            "if another restore is running, let it finish. Otherwise restore into a different --home",
        ));
    }
    let listed = archived_policies.as_ref().ok().and_then(Option::as_ref);
    let settings_kept = install(ctx, &staging, &settled, policies, listed)?;
    let mut restored = restore_repositories(ctx, &manifest, &settled, &plans)?;
    restored.settings_kept = settings_kept;
    // Recorded at once, so a run stopped after this still leaves the record of a home that is
    // already restored
    remember(ctx, &manifest, &restored.repos, archive, encrypted);

    let policies_lost = match archived_policies {
        _ if !replays => PoliciesLost::These(Vec::new()),
        Ok(listed) => PoliciesLost::These(replay_policies(ctx, &manifest, listed)),
        // Reported, never propagated, because an error here would skip the report below
        Err(e) => {
            ctx.term.warn(&format!(
                "the archived policies.json could not be read: {e}"
            ));
            match only_in_json {
                true => PoliciesLost::Unknown,
                false => {
                    ctx.term
                        .detail("the archive's policy database was copied instead");
                    PoliciesLost::These(Vec::new())
                }
            }
        }
    };
    if replays {
        // Recorded again, even after a failed replay, because the first record ran before the
        // replay wrote any policy
        remember(ctx, &manifest, &restored.repos, archive, encrypted);
    }

    let reported = report(
        ctx,
        args,
        &manifest,
        &restored,
        &plans,
        &policies_lost,
        is_replayable,
    );
    // After the report, because it is slow, and a run stopped during it has already said what
    // to check. It runs even when the report could not be printed.
    rebuild_caches(ctx, &restored.repos, plans.fetched.passphrase.clone());
    let reported = reported?;
    if let (Some(first), false) = (reported.before_start, ctx.global.json) {
        say_how_to_start(ctx, first);
    }
    Ok(reported.exit)
}

/// Something to do before the node starts, and the command for it when no earlier line has it.
struct Step {
    what: &'static str,
    command: Option<String>,
}

/// What is left to do once the report is printed.
struct Reported {
    exit: std::process::ExitCode,
    /// What the user still has to do before the node starts, in order. `None`
    /// when the node must not start yet.
    before_start: Option<Vec<Step>>,
}

/// The last lines of a restore whose node can start, once the steps in `first` are done.
fn say_how_to_start(ctx: &Ctx, first: Vec<Step>) {
    ctx.term.blank();
    for step in &first {
        ctx.term.detail(step.what);
        if let Some(command) = &step.command {
            ctx.term.command(command);
        }
    }
    ctx.term.detail(match first.is_empty() {
        true => "to start your node, run:",
        false => "then, to start your node, run:",
    });
    ctx.term.command(&rad_command(ctx, "node start"));
}

/// Clears what killed runs left, and refuses while a node from one still runs with the key.
///
/// `rad node stop` on the user's home cannot reach that node, and two nodes on one key split
/// its history.
fn refuse_a_leftover_node(ctx: &Ctx, parent: &Path) -> Result<()> {
    for left in leftover::sweep(parent) {
        match left {
            Leftover::Unknown(folder) => {
                ctx.term.warn(&format!(
                    "{} may be left from a run that was stopped, and may hold your key",
                    folder.display()
                ));
                ctx.term
                    .detail("if no other rad-backup is running, delete that folder");
            }
            Leftover::Node(folder) => {
                let home = network::home_in(&folder);
                return Err(Error::refused(
                    format!(
                        "a node from another restore is running in {}",
                        home.path().display()
                    ),
                    format!(
                        "if that restore is no longer running, stop its node with `{}`, then \
                         restore again",
                        with_rad_home(home.path(), "rad node stop")
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Records the archive this home came from.
///
/// Without the record, a machine that has only ever restored fails `doctor`'s backup check and
/// gives `diff` nothing to compare against.
fn remember(
    ctx: &Ctx,
    manifest: &Manifest,
    restored: &[RepoRecord],
    archive: &Path,
    is_encrypted: bool,
) {
    let mut record = state::Record::from_manifest(
        manifest,
        Some(archive),
        &manifest.identity.node_id,
        is_encrypted,
    );
    // The archive describes public repositories it did not include. Recording those as present
    // makes the next `diff` report them as newly missing.
    let present: BTreeSet<String> = restored.iter().map(|repo| repo.rid.clone()).collect();
    record.sigrefs.retain(|rid, _| present.contains(rid));
    record.carried.clone_from(&present);
    record.described = present;
    // The counts come from the installed database, because the manifest's policy summary rides
    // in every tier and `policies.db` only in tiers above `identity`. A database that will not
    // open leaves the manifest's numbers, which is not worth failing a finished restore over.
    if let Ok(installed) = crate::db::read_policies(&ctx.home.policies_db()) {
        record.seeded = installed.seeded().count();
        record.followed = installed.followed().count();
        record.policies = Some(state::PolicySets::of(&installed));
    }
    // `doctor` reads this to warn that another machine may still run this identity. By the
    // time `doctor` runs, the archive and its source machine are gone.
    record.restored = Some(state::Restored {
        source_retires_key: manifest.source.retires_key,
        source_node_was_running: manifest.node.was_running,
        source_node_state_was_guessed: manifest.node.why_running_is_unknown.is_some(),
    });
    if let Err(e) = state::write(&record) {
        ctx.term.warn(&format!(
            "the restore could not be recorded: {e}. `doctor` and `diff` will not know which \
             archive this home came from"
        ));
    }
}

/// Refuses a key that is not the one the manifest names, or whose halves are not a pair.
fn prove_identity(staging: &Path, manifest: &Manifest) -> Result<()> {
    let identity = Identity::read(staging.join("keys/radicle.pub"))?;
    describes_this_key(
        &identity.did(),
        &manifest.identity.did,
        &manifest.identity.node_id,
    )?;
    let secret = SecretKey::read(staging.join("keys/radicle"))?;
    if secret.identity()?.did() != manifest.identity.did {
        return Err(Error::refused(
            "the archived private and public keys are not a pair",
            "this archive is inconsistent; do not install it",
        ));
    }
    Ok(())
}

/// Refuses a manifest whose DID or node id is not the key the archive includes.
///
/// The node id picks the namespace the signed-refs comparison reads. One that disagrees makes
/// every repository "nothing to compare", and the restore exits 0 having compared nothing.
fn describes_this_key(did: &str, claimed_did: &str, claimed_node_id: &str) -> Result<()> {
    if did != claimed_did {
        return Err(Error::refused(
            format!(
                "the key in the archive is {did}, but the archive's record says {}",
                term::visible(claimed_did)
            ),
            "this archive is inconsistent; do not install it",
        ));
    }
    if did.strip_prefix("did:key:") != Some(claimed_node_id) {
        return Err(Error::refused(
            format!(
                "the key in the archive is {did}, but the archive's record names its node \
                 {}",
                term::visible(claimed_node_id)
            ),
            "this archive is inconsistent; do not install it",
        ));
    }
    Ok(())
}

/// What a restore does with the private key the home already has.
enum KeyHere {
    Absent,
    /// It is the archive's identity and stays as it is, because the user may have changed its
    /// passphrase since the backup
    Kept,
    /// Not the archive's, as far as anything shows. `None` when it could not be read.
    Displaced(Option<Identity>),
}

/// Tells whose key the home has, and asks before one that is not the archive's is replaced.
///
/// The private key file answers, never the public one beside it, because the two can be from
/// different pairs. One that cannot be read is treated as a different key.
fn settle_the_key_already_here(ctx: &Ctx, staging: &Path) -> Result<KeyHere> {
    let existing = ctx.home.secret_key();
    // Asked again, because the disk can go while the archive unpacks
    refuse_a_key_link_that_leads_nowhere(&ctx.home)?;
    // Not `exists`, which answers `false` for a file that may not be looked at
    match std::fs::metadata(&existing) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(KeyHere::Absent),
        Err(e) => return Err(Error::io(&existing, e)),
    }
    let here = SecretKey::read(&existing).and_then(|key| key.identity());
    let incoming = Identity::read(staging.join("keys/radicle.pub"))?.did();
    match &here {
        Ok(here) if here.did() == incoming => return Ok(KeyHere::Kept),
        Ok(here) => ctx.term.warn(&format!(
            "{} holds {}, and this archive holds {incoming}",
            ctx.home.path().display(),
            here.did()
        )),
        Err(_) => ctx.term.warn(&format!(
            "{} holds a key that could not be read, so it may not be the one in this archive",
            ctx.home.path().display()
        )),
    }
    if !ctx
        .term
        .confirm("Restore over the key that is already there?")?
    {
        return Err(Error::refused(
            "the home holds a key this archive does not account for",
            "restore into a different --home, or pass --yes if replacing it is the intent",
        ));
    }
    Ok(KeyHere::Displaced(here.ok()))
}

/// Leaves the home's own key in place, readable by its owner alone, and says so when its file is
/// not the archive's.
fn keep_the_key_already_here(ctx: &Ctx, staging: &Path) -> Result<()> {
    let read = |path: &Path| {
        std::fs::read(path)
            .map(Zeroizing::new)
            .map_err(|e| Error::io(path, e))
    };
    let existing = ctx.home.secret_key();
    // The mode of a file behind a link is up to whoever put the link there
    if !existing.is_symlink()
        && let Err(e) = crate::perms::set_file_owner_only(&existing)
    {
        ctx.term.warn(&format!(
            "the key could not be made readable by you alone: {e}"
        ));
    }
    if *read(&existing)? == *read(&staging.join("keys/radicle"))? {
        return Ok(());
    }
    if !SecretKey::read(&existing)?.protection().is_encrypted() {
        ctx.term
            .step("kept the key already in this home, which has no passphrase");
        return Ok(());
    }
    // A warning, because nothing here tells a passphrase the user knows from a forgotten one or a
    // damaged file
    ctx.term.warn(
        "kept the key already in this home, so its passphrase is the one it had before this restore",
    );
    ctx.term.detail(&format!(
        "if that passphrase does not open it, {}",
        how_to_install_the_archives_key(ctx)
    ));
    Ok(())
}

/// What a user does who cannot open the key a restore kept in the home.
fn how_to_install_the_archives_key(ctx: &Ctx) -> String {
    format!(
        "move {} out of the home and restore again with --force",
        ctx.home.secret_key().display()
    )
}

/// Moves a private key that is not the archive's aside, and leaves a note beside it saying what
/// it is. `here` is its identity, when it could be read.
fn retire_the_displaced_key(ctx: &Ctx, here: Option<&Identity>) -> Result<()> {
    let existing = ctx.home.secret_key();
    let to = crate::cmd::migrate::retired_path(&ctx.home.keys_dir());
    std::fs::rename(&existing, &to).map_err(|e| Error::io(&existing, e))?;
    // Said before anything else can fail, and under `--quiet` too
    ctx.term
        .warn(&format!("kept the replaced key as {}", to.display()));
    // The public half goes with it. Without it the retired file is a private key nobody can
    // identify, and `install` overwrites keys/radicle.pub moments later. The half of another key
    // stays behind, because under the retired name it would vouch for the wrong one.
    let public = ctx.home.public_key();
    let is_its_half = here
        .is_none_or(|here| Identity::read(&public).is_ok_and(|beside| beside.did() == here.did()));
    let mut kept = None;
    if public.exists() && is_its_half {
        // `.pub` is appended, never set with `with_extension`, which turns `radicle.retired`
        // into `radicle.pub` and `radicle.retired.2` into the first retirement's public half
        let mut public_to = to.as_os_str().to_os_string();
        public_to.push(".pub");
        let public_to = std::path::PathBuf::from(public_to);
        match std::fs::rename(&public, &public_to) {
            Ok(()) => kept = Some(public_to),
            Err(error) => ctx.term.warn(&format!(
                "{}: the public half of the displaced key could not be kept ({error})",
                public.display()
            )),
        }
    }
    // Only a warning, because an error here would leave the home without a key
    if let Err(e) = write_displaced_note(
        ctx,
        &to,
        here.map(Identity::did).as_deref(),
        kept.as_deref(),
    ) {
        ctx.term.warn(&format!(
            "no note in the keys directory says what that key is: {e}"
        ));
    }
    Ok(())
}

/// Appends a note to `keys/DISPLACED.txt` saying what the displaced key beside it is.
fn write_displaced_note(
    ctx: &Ctx,
    retired: &Path,
    former_did: Option<&str>,
    public: Option<&Path>,
) -> Result<()> {
    let name = retired
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    // The public half is named only when it exists, because a missing file sends the reader
    // hunting, and `ssh-keygen -y` re-derives it from the private key anyway
    let half = match (public.and_then(Path::file_name), former_did) {
        (Some(name), Some(_)) => format!(", and its public half as {}", name.to_string_lossy()),
        (Some(name), None) => format!(
            ", and the public key file that was with it as {}",
            name.to_string_lossy()
        ),
        (None, _) => String::new(),
    };
    let (it_was, it_works) = match former_did {
        Some(did) => (did, "It still works. Put it back only"),
        None => (
            "a key this tool could not read, so it may be damaged",
            "If it still works, put it back only",
        ),
    };
    let note = format!(
        "A restore on {} replaced the key in {}.\n\
         \n\
         The key that used to be at keys/radicle is now beside this note as {name}{half}.\n\
         It was {it_was}.\n\
         \n\
         {it_works} into a home of its own, and never start a node with\n\
         it while another machine is running one under the same peer id.\n",
        crate::cmd::rfc3339_stamp(jiff::Timestamp::now()),
        ctx.home.path().display(),
    );
    let path = ctx.home.keys_dir().join("DISPLACED.txt");
    // The note appends, because `retired_path` never reuses a freed name. A second
    // displacement leaves `radicle.retired` and `radicle.retired.2`, each with its paragraph.
    let existing = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(Error::io(&path, e)),
    };
    crate::perms::write_atomically(
        &path,
        appended(&existing, &note).as_bytes(),
        crate::perms::MODE_DOC,
    )
}

/// Joins notes oldest first, with a blank line between them.
fn appended(existing: &str, note: &str) -> String {
    if existing.is_empty() {
        return note.to_string();
    }
    // Every note ends in a newline, so one more makes the blank line
    format!("{existing}\n{note}")
}

/// How the seeding and follow policies reach the restored home.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PolicySource {
    Copy,
    /// Left for `replay_policies`, because a database the installed Radicle cannot read would
    /// also break the `rad` commands that replay it
    Replay,
    /// The home keeps the ones it has
    Home,
}

/// Moves the identity, the config and the databases into place, and returns the files it kept of
/// those it replaced. `listed` is what the archive's `policies.json` holds.
fn install(
    ctx: &Ctx,
    staging: &Path,
    settled: &[Settled],
    policies: PolicySource,
    listed: Option<&Policies>,
) -> Result<Vec<PathBuf>> {
    let home = &ctx.home;
    // Asked before the checks below, because a question can wait for long
    let key_here = settle_the_key_already_here(ctx, staging)?;
    // Asked again after the unpack, which takes long enough for a node to start. A node
    // writing to the home while its databases are copied over corrupts both.
    refuse_a_link_that_appeared_mid_restore(home, settled)?;
    let state = home.probe_node_state();
    if !state.is_stopped() {
        return Err(match state.doubt() {
            Some(doubt) => Error::refused(
                format!(
                    "cannot tell whether a node started for {} while the archive was \
                     unpacking: {doubt}",
                    home.path().display()
                ),
                "make sure no node is running, then restore again. Nothing has been written yet",
            ),
            None => match home.borrowed_socket() {
                Some(socket) => Error::refused(
                    format!(
                        "a node started on {} while the archive was unpacking. RAD_SOCKET \
                         points to that socket",
                        socket.display()
                    ),
                    "stop that node, or unset RAD_SOCKET if it belongs to another home. Then \
                     restore again\n\
                     nothing has been written yet",
                ),
                None => Error::refused(
                    format!(
                        "the node for {} started while the archive was unpacking",
                        home.path().display()
                    ),
                    format!(
                        "run `{}` and restore again. Nothing has been written yet",
                        rad_command(ctx, "node stop")
                    ),
                ),
            },
        });
    }
    for directory in [home.path().to_path_buf(), home.keys_dir(), home.node_dir()] {
        std::fs::create_dir_all(&directory).map_err(|e| Error::io(&directory, e))?;
    }
    set_dir_owner_only(home.path())?;
    let kept = keep_settings(home, staging, policies, listed).map_err(|e| {
        Error::refused(
            format!(
                "the settings already in {} could not be kept aside: {}. This restore installed \
                 nothing",
                home.path().display(),
                e.one_line()
            ),
            "fix that and restore again, or restore into a different --home",
        )
    })?;

    say_what_was_kept(&ctx.term, &kept);

    // The old key moves only now, because a failure above promises that nothing was installed
    match key_here {
        KeyHere::Kept => keep_the_key_already_here(ctx, staging)?,
        KeyHere::Displaced(here) => {
            retire_the_displaced_key(ctx, here.as_ref())?;
            copy_secret(&staging.join("keys/radicle"), &home.secret_key())?;
        }
        KeyHere::Absent => copy_secret(&staging.join("keys/radicle"), &home.secret_key())?,
    }
    copy_doc(&staging.join("keys/radicle.pub"), &home.public_key())?;
    copy_doc(&staging.join("config.json"), &home.config())?;
    match policies {
        PolicySource::Copy => {
            install_database(&staging.join("node/policies.db"), &home.policies_db())?;
        }
        PolicySource::Home => {}
        // A database left by the home `--force` overwrites would merge its policies into the
        // replayed ones
        PolicySource::Replay => {
            let db = home.policies_db();
            remove_sidecars(&db)?;
            remove_if_present(&db)?;
        }
    }
    install_database(
        &staging.join("node/notifications.db"),
        &home.notifications_db(),
    )?;
    install_database(&staging.join("node/node.db"), &home.node_db())?;

    ctx.term.ok(&format!(
        "installed the identity into {}",
        home.path().display()
    ));
    Ok(kept)
}

/// Names the kept settings before they are replaced, so a run that stops later has named them.
fn say_what_was_kept(term: &term::Term, kept: &[PathBuf]) {
    if kept.is_empty() {
        return;
    }
    term.warn(&format!(
        "{} of this home differed from the archive's. The old {} kept here:",
        term::count(kept.len(), "settings file", "settings files"),
        match kept.len() {
            1 => "one is",
            _ => "ones are",
        }
    ));
    for path in kept {
        term.item(&path.display().to_string());
    }
}

/// Copies the home's config and policies into [`KEPT_DIR`] where the restore puts others in their
/// place, and returns the copies. The user may have changed them since an earlier restore.
fn keep_settings(
    home: &Home,
    staging: &Path,
    policies: PolicySource,
    listed: Option<&Policies>,
) -> Result<Vec<PathBuf>> {
    let mut kept = Vec::new();
    let read = |path: &Path| std::fs::read(path).map_err(|e| Error::io(path, e));
    let (config, archived) = (home.config(), staging.join("config.json"));
    if config.is_file() && archived.is_file() && read(&config)? != read(&archived)? {
        let to = free_name_to_keep(home, "config", "json")?;
        keep_file(&config, &to)?;
        kept.push(to);
    }

    let (db, archived) = (home.policies_db(), staging.join("node/policies.db"));
    let here = crate::db::read_policies(&db);
    let is_same = |here: &Policies| match (policies, listed) {
        (PolicySource::Home, _) => true,
        (PolicySource::Copy, _) if archived.is_file() => {
            crate::db::read_policies(&archived).is_ok_and(|archived| archived == *here)
        }
        (_, Some(listed)) => as_replayed(listed) == as_replayed(here),
        (_, None) => true,
    };
    let is_kept = match &here {
        Ok(here) => !here.is_empty() && !is_same(here),
        // One that cannot be read may hold policies
        Err(_) => policies != PolicySource::Home,
    };
    if is_kept {
        let to = free_name_to_keep(home, "policies", "db")?;
        keep_database(&db, &to)?;
        kept.push(to);
    }
    Ok(kept)
}

/// `policies` without what a replay cannot store. `rad block` takes no scope and no alias.
fn as_replayed(policies: &Policies) -> Policies {
    let mut stored = policies.clone();
    for row in &mut stored.seeding {
        row.rid = prefixed_rid(&row.rid);
        if row.policy == "block" {
            row.scope.clear();
        }
    }
    for row in &mut stored.following {
        if row.policy == "block" {
            row.alias = None;
        }
    }
    stored.seeding.sort_by(|a, b| a.rid.cmp(&b.rid));
    stored.following.sort_by(|a, b| a.nid.cmp(&b.nid));
    stored
}

/// A name in [`KEPT_DIR`] that no file has, for a file of the home.
fn free_name_to_keep(home: &Home, what: &str, extension: &str) -> Result<PathBuf> {
    let directory = home.path().join(KEPT_DIR);
    if !directory.is_dir() {
        crate::perms::create_private_dir(&directory)?;
    }
    let now = compact_stamp();
    let names = (1..).map(|n| match n {
        1 => format!("{what}-from-home-{now}.{extension}"),
        n => format!("{what}-from-home-{now}-{n}.{extension}"),
    });
    let mut free = names.map(|name| directory.join(name));
    Ok(free
        .find(|path| !path.exists())
        .expect("the names never run out"))
}

/// Copies a database into one file, with what its write-ahead log holds. One that SQLite cannot
/// read is copied as it is, with its journals beside it.
fn keep_database(from: &Path, to: &Path) -> Result<()> {
    drop(crate::perms::create_private_file(to)?);
    if crate::db::snapshot(from, to).is_ok() {
        return Ok(());
    }
    remove_sidecars(to)?;
    keep_file(from, to)?;
    for (journal, to) in sidecars(from).iter().zip(sidecars(to)) {
        if journal.is_file() {
            keep_file(journal, &to)?;
        }
    }
    Ok(())
}

/// Copies one file, and leaves no part of it behind when that fails.
fn keep_file(from: &Path, to: &Path) -> Result<()> {
    copy_one(from, to).inspect_err(|_| {
        let _ = std::fs::remove_file(to);
    })
}

/// Copies an archived database over the one at `to`, first removing the journals beside it.
/// SQLite applies a journal a node left on an unclean shutdown to whatever database file sits
/// beside it, so a stale one would rewrite the restored database.
fn install_database(from: &Path, to: &Path) -> Result<()> {
    if !from.is_file() {
        return Ok(());
    }
    remove_sidecars(to)?;
    copy_secret(from, to)
}

/// Removes the rollback journal, the write-ahead log and its index that SQLite keeps beside
/// `db`. heartwood keeps `node.db` in WAL mode by default and the other two databases in
/// rollback-journal mode.
fn remove_sidecars(db: &Path) -> Result<()> {
    sidecars(db)
        .iter()
        .try_for_each(|path| remove_if_present(path))
}

fn sidecars(db: &Path) -> [PathBuf; 3] {
    ["db-journal", "db-wal", "db-shm"].map(|extension| db.with_extension(extension))
}

fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Error::io(path, e)),
        _ => Ok(()),
    }
}

/// The repository config settings a restore takes out of an archive.
///
/// Git RUNS the values of settings such as `core.fsmonitor`, `core.pager` and an `ext::`
/// remote url, and an archive is a file somebody handed you. The rest of a real Radicle
/// storage config is `CONFIG_FROM_INIT`, which leaves the node's own name and DID.
const CONFIG_ALLOWED: &[&str] = &["user.email", "user.name"];

/// The settings `git init` works out for itself, which a restore drops without a warning.
///
/// These describe the filesystem the repository is on now, so an archive's values can only be
/// wrong or hostile. An honest archive includes three of them, and warning on those buries the
/// warning that matters.
///
/// `extensions.objectformat` stays here because a sha256 bundle already fails to unbundle into
/// the sha1 repository `git init` made. Revisit if Radicle storage moves off sha1.
const CONFIG_FROM_INIT: &[&str] = &[
    "core.bare",
    "core.filemode",
    "core.ignorecase",
    "core.logallrefupdates",
    "core.precomposeunicode",
    "core.repositoryformatversion",
    "core.symlinks",
    "extensions.compatobjectformat",
    "extensions.objectformat",
];

/// The settings kept from an archived repository config, and the names of those dropped.
struct AllowedConfig {
    kept: Vec<(String, String)>,
    /// Names of the dropped settings, so the user can judge whether one mattered. Settings in
    /// `CONFIG_FROM_INIT` are never listed, so an honest archive names nothing.
    dropped: Vec<String>,
}

/// Splits the output of `git config --list -z` into the allowlisted settings and the names
/// of the rest.
///
/// Git's own listing resolves quoting, continuations and case folding, so this reader and the
/// shipped restore script, which asks git the same question, agree by construction. Each entry
/// is `name\nvalue\0`, and a setting with no value prints its name alone and is dropped.
fn allowed_config(listed: &str) -> AllowedConfig {
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for entry in listed.split('\0').filter(|entry| !entry.is_empty()) {
        match entry.split_once('\n') {
            Some((name, value)) if CONFIG_ALLOWED.contains(&name) => {
                kept.push((name.to_string(), value.to_string()));
            }
            Some((name, _)) if CONFIG_FROM_INIT.contains(&name) => {}
            Some((name, _)) => dropped.push(name.to_string()),
            None if CONFIG_FROM_INIT.contains(&entry) => {}
            None => dropped.push(entry.to_string()),
        }
    }
    dropped.sort();
    dropped.dedup();
    AllowedConfig { kept, dropped }
}

/// Rebuild the cache `rad issue list` and `rad patch list` read, for every restored
/// repository. Failures only warn, because every repository is already on disk.
///
/// `rad` opens the key for it, with `passphrase` when the user typed one.
fn rebuild_caches(ctx: &Ctx, restored: &[RepoRecord], passphrase: Option<Zeroizing<String>>) {
    if restored.is_empty() {
        return;
    }
    let here = |command: &str| with_rad_home(ctx.home.path(), command);
    let auth = here("rad auth");
    let migrate = format!("run `{}`", here("rad cob migrate"));
    let recache = |kind: Cached, rid: &str| {
        let command = format!("rad {} cache --repo {rid}", kind.subcommand());
        format!("`{}`", here(&command))
    };
    let manual = &format!(
        "{migrate}, then {} and {} for each repository",
        recache(Cached::Issues, "<rid>"),
        recache(Cached::Patches, "<rid>")
    );
    // The one typed opens the archive's key, and the home may have kept its own under another
    let locked = SecretKey::read(ctx.home.secret_key())
        .ok()
        .filter(|key| key.protection().is_encrypted());
    let opens = |given: &Zeroizing<String>| {
        (locked.as_ref()).is_some_and(|key| key.seed(Some(given)).is_ok())
    };
    let was_given_one = passphrase.is_some();
    let passphrase = passphrase.filter(opens);
    let is_key_locked = passphrase.is_none() && locked.is_some();
    let is_typed_wrong = was_given_one && is_key_locked;
    let is_env_wrong =
        is_key_locked && crypt::key_passphrase_from_env().is_some_and(|given| !opens(&given));
    let rad = Rad::unlocked(ctx.home.path(), passphrase);
    if !rad.is_available() {
        ctx.term.warn(&format!(
            "{}, so your issues and patches will not show yet",
            crate::exec::rad_missing(crate::exec::rad_override_from_env().as_deref())
        ));
        ctx.term.detail(manual);
        return;
    }
    ctx.term.step(&format!(
        "rebuilding the lists of issues and patches of {}",
        term::count(restored.len(), "repository", "repositories")
    ));
    if let Some(why) = rad.migrate_cobs().unwrap_or_else(|e| Some(e.one_line())) {
        ctx.term.warn("your issues and patches will not show yet");
        ctx.term.detail(&format!("`rad cob migrate` failed: {why}"));
        ctx.term.detail(manual);
        return;
    }
    let mut failed = Vec::new();
    for repo in restored {
        for kind in Cached::ALL {
            if let Some(why) = rad
                .recache(kind, &repo.rid)
                .unwrap_or_else(|e| Some(e.one_line()))
            {
                failed.push(format!(
                    "{}, {}: {why}. To retry, run {}",
                    repo.display_name(),
                    kind.noun(),
                    recache(kind, &repo.rid)
                ));
            }
        }
    }
    if !failed.is_empty() {
        ctx.term.warn("some issues or patches will not show yet");
        if is_env_wrong {
            ctx.term.detail(
                "RAD_PASSPHRASE does not open the key in this home. Set the right one before you \
                 retry",
            );
            ctx.term.detail(&format!(
                "if you don't know it, {}",
                how_to_install_the_archives_key(ctx)
            ));
        } else if is_typed_wrong {
            ctx.term.detail(
                "the passphrase you typed opens the archive's key, not the one in this home",
            );
            ctx.term.detail(&format!(
                "if you don't know the one for this home, {}",
                how_to_install_the_archives_key(ctx)
            ));
            ctx.term.detail(&format!(
                "if you do, start an ssh-agent if none runs, then run `{auth}` before you \
                 retry"
            ));
        } else if is_key_locked {
            ctx.term.detail(
                "your Radicle key has a passphrase. Before you retry, start an ssh-agent if none runs",
            );
            ctx.term.detail(&format!("then run `{auth}`"));
        }
        for line in &failed {
            ctx.term.detail(line);
        }
    }
}

/// The width of the column for the names of `repos`.
fn repo_column(repos: &[&RepoRecord]) -> usize {
    term::column_of(repos.iter().map(|repo| repo.display_name()))
}

/// What came back out of the bundles, and what did not.
#[derive(Default)]
struct Restored {
    repos: Vec<RepoRecord>,
    /// How each repository stands against the network, by its id. One that was not restored is
    /// here only when the home has a copy of it, which a node would sign on.
    standings: BTreeMap<String, Standing>,
    /// Repositories the archive included that are not in the home now. Tracked explicitly, so a
    /// restore that lost one cannot report success.
    dropped: Vec<String>,
    /// Why each of those could not be restored
    why_dropped: BTreeMap<String, String>,
    /// Repository id and file of each copy kept beside the home's storage
    kept: Vec<(String, PathBuf)>,
    /// The home's own config and policies, where the archive's were different
    settings_kept: Vec<PathBuf>,
    /// Restored repositories with a copy that should have been kept and was not
    unkept: BTreeSet<String>,
    /// Repositories the network's copy of could not be installed, so the home's may be older
    outdated: BTreeSet<String>,
    /// Those of them, or of the dropped ones, whose history the comparison found split
    split: BTreeSet<String>,
}

impl Restored {
    /// Records a repository this run could not restore.
    fn drop_one(&mut self, ctx: &Ctx, rid: &str, planned: Option<&Plan>, why: &str) {
        self.dropped.push(rid.to_string());
        self.why_dropped.insert(rid.to_string(), why.to_string());
        if ctx.home.repository_path(rid).exists() {
            if planned.is_some_and(|plan| plan.standing == Standing::Split) {
                self.split.insert(rid.to_string());
            }
            self.standings.insert(rid.to_string(), Standing::NotChecked);
        }
    }

    fn note_kept(&mut self, rid: &str, to: PathBuf) {
        if !self.kept.iter().any(|(_, path)| *path == to) {
            self.kept.push((rid.to_string(), to));
        }
    }
}

/// The warning a restore gives about the object check before opening the first bundle, if any.
///
/// A git too old to check objects on a bundle accepts the setting and ignores it. `None` from
/// the version reader means the version is unknown, which is a weaker claim than "did not
/// check". The function is pure so tests can see all three answers on any one machine.
fn bundle_check_notice(reaches: Option<bool>) -> Option<(String, Option<String>)> {
    match reaches {
        Some(true) => None,
        Some(false) => Some((
            "the installed git cannot check the archived repositories for damage. They are \
             restored without that check"
                .to_string(),
            Some(format!(
                "git {}.{} or newer checks them. Until then, restore only archives you trust",
                crate::git::FSCK_ON_A_BUNDLE_SINCE.0,
                crate::git::FSCK_ON_A_BUNDLE_SINCE.1
            )),
        )),
        None => Some((
            "the git version could not be read, so the objects inside each bundle may not be \
             checked"
                .to_string(),
            None,
        )),
    }
}

/// Rebuilds each archived repository from the copy its plan names.
///
/// A repository that fails to restore is reported and skipped, so one malformed object in old
/// history does not cost every repository after it, the state record and the report.
fn restore_repositories(
    ctx: &Ctx,
    manifest: &Manifest,
    settled: &[Settled],
    plans: &Plans,
) -> Result<Restored> {
    let carried: Vec<&RepoRecord> = manifest
        .repos
        .iter()
        .filter(|repo| repo.bundle.is_some())
        .collect();
    if carried.is_empty() {
        return Ok(Restored::default());
    }

    let git = &plans.comparison.git;
    if !git.is_available() {
        ctx.term
            .warn("git is not on PATH, so no repositories were restored");
        // The staging directory is not offered, because it lives in this run's scratch and is
        // deleted on exit. The archive still holds the bundles.
        ctx.term
            .detail("the identity and its policies are in place");
        ctx.term
            .detail("install git, then run this restore again with --force");
        let mut restored = Restored::default();
        for repo in carried {
            restored.drop_one(ctx, &repo.rid, None, "git is not on PATH");
        }
        return Ok(restored);
    }

    // Said once, before the first bundle, and only when there is a bundle to open
    if let Some((warning, detail)) = bundle_check_notice(git.fsck_reaches_a_bundle()) {
        ctx.term.warn(&warning);
        if let Some(detail) = detail {
            ctx.term.detail(&detail);
        }
    }

    // Asked a third time, because a link planted at `storage` after `install` asked is one
    // this `create_dir_all` would walk straight through
    refuse_a_link_that_appeared_mid_restore(&ctx.home, settled)?;
    let storage = ctx.home.storage();
    std::fs::create_dir_all(&storage).map_err(|e| Error::io(&storage, e))?;
    ctx.term.step(&format!(
        "restoring {}",
        term::count(carried.len(), "repository", "repositories")
    ));

    let width = repo_column(&carried);
    let mut restored = Restored::default();
    for repo in carried {
        match restore_as_planned(repo, plans, &mut restored) {
            Ok(standing) => {
                restored.standings.insert(repo.rid.clone(), standing);
                restored.repos.push(repo.clone());
            }
            Err(e) => {
                let failed = "could not be restored";
                // The closing report gives the reason, and a JSON report has no room for it
                if ctx.global.json {
                    ctx.term.fail(&format!("{} {failed}", repo.display_name()));
                    ctx.term.detail(&e.to_string());
                } else {
                    ctx.term
                        .row(Mark::Fail, &repo.display_name(), width, failed);
                }
                restored.drop_one(ctx, &repo.rid, plans.by_rid.get(&repo.rid), &e.to_string());
            }
        }
    }
    Ok(restored)
}

/// Restores one repository as planned, and returns how the installed copy stands.
///
/// A copy from the network that cannot be installed, as when git refuses an object some peer
/// wrote, does not cost the user the repository. The best of the other copies is installed.
fn restore_as_planned(
    repo: &RepoRecord,
    plans: &Plans,
    restored: &mut Restored,
) -> Result<Standing> {
    let comparison = &plans.comparison;
    let plan = plans
        .by_rid
        .get(&repo.rid)
        .expect("every archived repository was planned");
    comparison.set_the_homes_aside(repo, plan, restored)?;
    // Only a failed install falls back. Once the newest copy is in, whatever fails after it must
    // not put an older one over it.
    let failed = match comparison.install(repo, &plan.source) {
        Ok(()) => return Ok(comparison.keep_the_others(repo, plan, restored)),
        Err(e) if matches!(plan.source, Source::Network(_)) => e,
        Err(e) => return Err(e),
    };
    // The home is read again, because the failed install can have written newer refs into it
    let mut second = comparison.plan(repo, comparison.held(repo), &Fetched::default());
    let instead = match second.source {
        Source::Home => "this restore leaves the copy in this home as it is now",
        _ => "this restore tries the archive's",
    };
    restored.outdated.insert(repo.rid.clone());
    if [plan.standing, second.standing].contains(&Standing::Split) {
        restored.split.insert(repo.rid.clone());
    }
    comparison.ctx.term.warn(&format!(
        "the network's copy of {} could not be installed, so {instead}: {failed}",
        repo.display_name()
    ));
    comparison.ctx.term.detail(
        "fix that and run this restore again with --force, or restore into a new folder with --home",
    );
    (comparison.ctx.term)
        .detail("if neither helps, see \"Checking a repository yourself\" in the README");
    for (i, clone) in plans.fetched.copies_of(&repo.rid).iter().enumerate() {
        second
            .keep
            .push(comparison.bundled(repo, clone, Place::Network, i)?);
    }
    comparison.set_the_homes_aside(repo, &second, restored)?;
    comparison.install(repo, &second.source)?;
    comparison.keep_the_others(repo, &second, restored);
    // Not even a split stands here, because the side in the home is not the network's and the
    // node must not sign it
    Ok(Standing::NotChecked)
}

/// The folder of the home for copies a restore did not install. Outside `storage`, because a
/// node refuses to start over a name there that is not a repository id, and never as refs in the
/// restored repository, because a node offers every ref there to other nodes.
const KEPT_DIR: &str = "kept-by-restore";

/// Copies a bundle into [`KEPT_DIR`] and returns where it is.
fn keep(ctx: &Ctx, rid: &str, other: &Kept) -> Result<PathBuf> {
    let directory = ctx.home.path().join(KEPT_DIR);
    if !directory.is_dir() {
        crate::perms::create_private_dir(&directory)?;
    }
    let name = format!(
        "{}-from-{}",
        rid.strip_prefix("rad:").unwrap_or(rid),
        other.label
    );
    let extension = match other.copy.is_dir() {
        true => "",
        false => ".bundle",
    };
    let mut to = directory.join(format!("{name}{extension}"));
    // When an install fails half way, the home's copy is set aside a second time. The first one
    // is from before that install wrote anything, so it is not replaced.
    if other.place == Place::Home && to.exists() {
        to = directory.join(format!("{name}-2{extension}"));
    }
    let mut partial = to.as_os_str().to_os_string();
    partial.push(".partial");
    let partial = PathBuf::from(partial);
    let copied = copy_one(&other.copy, &partial)
        .and_then(|()| std::fs::rename(&partial, &to).map_err(|e| Error::io(&to, e)));
    if let Err(e) = copied {
        let _ = match other.copy.is_dir() {
            true => std::fs::remove_dir_all(&partial),
            false => std::fs::remove_file(&partial),
        };
        return Err(e);
    }
    Ok(to)
}

/// The time as it goes into a file name.
fn compact_stamp() -> String {
    crate::cmd::rfc3339_stamp(jiff::Timestamp::now()).replace([':', '-'], "")
}

/// Copies a file, or a repository's folder.
fn copy_one(from: &Path, to: &Path) -> Result<()> {
    if from.is_dir() {
        return copy_folder(from, to);
    }
    let mut source = std::fs::File::open(from).map_err(|e| Error::io(from, e))?;
    let mut into = crate::perms::create_private_file(to)?;
    std::io::copy(&mut source, &mut into).map_err(|e| Error::io(to, e))?;
    into.sync_all().map_err(|e| Error::io(to, e))
}

/// Copies a repository's folder, files and folders only.
fn copy_folder(from: &Path, to: &Path) -> Result<()> {
    crate::perms::create_private_dir(to)?;
    for entry in std::fs::read_dir(from).map_err(|e| Error::io(from, e))? {
        let entry = entry.map_err(|e| Error::io(from, e))?;
        let (path, to) = (entry.path(), to.join(entry.file_name()));
        let kind = entry.file_type().map_err(|e| Error::io(&path, e))?;
        if kind.is_dir() {
            copy_folder(&path, &to)?;
        } else if kind.is_file() {
            std::fs::copy(&path, &to).map_err(|e| Error::io(&path, e))?;
        }
    }
    Ok(())
}

/// Restores one repository from `bundle`, leaving the caller to decide what a failure costs.
fn restore_one(
    ctx: &Ctx,
    git: &Git,
    staging: &Path,
    repo: &RepoRecord,
    bundle: &Path,
    head: Option<&str>,
) -> Result<()> {
    let target = ctx.home.repository_path(&repo.rid);
    // A link at the repository's own name is refused before anything resolves it. `exists`
    // follows a link, `git init --bare` initialises wherever it points, and the archive names
    // the repository, so whoever wrote it knows which name to plant.
    if is_a_link(&target) {
        return Err(Error::refused(
            format!(
                "{} is a symlink, so this repository would be restored outside the home",
                target.display()
            ),
            "move it aside, or restore into a different --home",
        ));
    }
    // Under `--force` the home can hold a copy this run did not create, and a failed unbundle
    // must not delete it
    let existed = target.exists();

    let put_back = || -> Result<()> {
        git.init_bare(&target)?;
        git.unbundle(&target, bundle)?;
        if let Some(head) = head {
            // A bad HEAD is skipped, as the shipped script does, because the history is
            // already unbundled and a wrong pointer must not cost the refs it points at
            if git::names_a_ref(head) {
                git.set_head(&target, head)?;
            } else {
                // A warning and not a failed check, because git rebuilds `HEAD` from the
                // default branch and no signed history rides on it
                ctx.term.warn(&format!(
                    "{}: `{}` does not name a ref, so it came back without its HEAD",
                    repo.display_name(),
                    term::visible(head)
                ));
            }
        }
        let config = staging.join(git::config_entry(&repo.rid));
        if config.is_file() {
            match git.config_listing(&config)? {
                Some(listed) => {
                    let allowed = allowed_config(&listed);
                    if !allowed.dropped.is_empty() {
                        let dropped: Vec<&str> =
                            allowed.dropped.iter().map(String::as_str).collect();
                        ctx.term.warn(&format!(
                            "{}: {} left out of the restored config",
                            repo.display_name(),
                            term::shortlist(&dropped)
                        ));
                        ctx.term.detail(
                            "a config can make git run commands, so a restore keeps only \
                             user.name and user.email",
                        );
                    }
                    for (name, value) in &allowed.kept {
                        if let Some(why) = git.set_config(&target, name, value)? {
                            ctx.term.warn(&format!(
                                "{}: `{name}` could not be restored from the archive's config: \
                                 {why}",
                                repo.display_name()
                            ));
                        }
                    }
                }
                // The repository keeps the working config `git init` gave it, so a config the
                // archive mangled costs a line and not a repository
                None => ctx.term.warn(&format!(
                    "{}: the config in the archive could not be read, so its name and DID \
                     did not come back",
                    repo.display_name()
                )),
            }
        }
        Ok(())
    };

    match put_back() {
        Ok(()) => Ok(()),
        Err(e) => {
            // An empty bare repository left behind would be counted and archived, and `rad`
            // would read it as a repository with no history
            if !existed
                && let Err(swept) = std::fs::remove_dir_all(&target)
                // No directory exists to sweep when `git init` itself failed
                && swept.kind() != std::io::ErrorKind::NotFound
            {
                ctx.term.detail(&format!(
                    "the partly restored {} could not be removed either: {swept}",
                    target.display()
                ));
            }
            Err(e)
        }
    }
}

/// What this restore does with each archived repository, decided before anything is written.
struct Plans<'a> {
    comparison: Comparison<'a>,
    by_rid: BTreeMap<String, Plan>,
    fetched: Fetched,
    wanted: NetworkCheck,
}

struct Plan {
    standing: Standing,
    source: Source,
    /// Copies holding something the source lacks
    keep: Vec<Kept>,
}

/// The copy of a repository that ends up in the home.
enum Source {
    Archive,
    /// A clone in this run's working files
    Network(PathBuf),
    /// What the home already holds, under `--force`
    Home,
    /// Nothing is installed, because writing would lose commits only the home holds
    Unsafe(String),
}

/// A bundle to keep in the home, and what its file name says about where it came from.
struct Kept {
    place: Place,
    label: String,
    /// A bundle, or the repository's own folder when git could not bundle it
    copy: PathBuf,
}

/// Whether this run meant to ask the network anything. Only the advice depends on it, because
/// a repository nobody checked can be behind the network whatever the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetworkCheck {
    /// The run put the repositories to the network, or tried to.
    Wanted,
    /// Nothing was compared, as `--no-sync` asked.
    Declined,
}

/// Compares every archived repository with the network's copies and the home's, and picks which
/// one to install.
///
/// Signed refs are a chain, and signing on a copy the network has passed starts a second one
/// that no node accepts. Restoring an old copy is enough for that, because a starting node signs
/// some refs again unasked. So the newest copy is the one installed, wherever it is.
fn plan_repositories<'a>(
    ctx: &'a Ctx,
    scratch: &'a Scratch,
    staging: &'a Path,
    manifest: &'a Manifest,
    wanted: NetworkCheck,
) -> Result<Plans<'a>> {
    let node_id = manifest.identity.node_id.as_str();
    let mut plans = Plans {
        comparison: Comparison {
            ctx,
            git: Git::new(),
            scratch,
            staging,
            node_id,
            now: compact_stamp(),
            taken: manifest
                .created
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect(),
        },
        by_rid: BTreeMap::new(),
        fetched: Fetched::default(),
        wanted,
    };
    let carried: Vec<&RepoRecord> = manifest
        .repos
        .iter()
        .filter(|repo| repo.bundle.is_some())
        .collect();
    // Without git no repository is restored either
    if carried.is_empty() || !plans.comparison.git.is_available() {
        return Ok(plans);
    }

    match wanted {
        // The closing report says so, and a JSON report has no closing line
        NetworkCheck::Declined if ctx.global.json => ctx
            .term
            .warn("--no-sync: nothing was compared with the network"),
        NetworkCheck::Declined => {}
        // One the user had no work in is asked about too, because that holds only until the day
        // the archive was taken
        NetworkCheck::Wanted => {
            plans.fetched = network::fetch(ctx, staging, scratch.path(), node_id, &carried)?;
        }
    }
    let width = repo_column(&carried);
    for repo in carried {
        let held = plans.comparison.held(repo);
        let plan = plans.comparison.plan(repo, held, &plans.fetched);
        if plans.fetched.is_any_contacted() {
            let (mark, came) = what_came(repo, &plan, &plans.fetched);
            ctx.term.row(mark, &repo.display_name(), width, &came);
        }
        plans.by_rid.insert(repo.rid.clone(), plan);
    }
    Ok(plans)
}

/// What the nodes handed over of one repository, and how that compares, for its row.
fn what_came(repo: &RepoRecord, plan: &Plan, fetched: &Fetched) -> (Mark, String) {
    let rid = repo.rid.as_str();
    let mark = match plan.standing {
        Standing::Split => Mark::Fail,
        Standing::Ahead | Standing::NotChecked => Mark::Warn,
        Standing::NothingSaysOtherwise | Standing::NewerCopy | Standing::NothingToCompare => {
            Mark::Step
        }
    };
    if fetched.is_withheld(rid) {
        return (mark, "no node was asked".to_string());
    }
    let (times, failed) = (fetched.times_fetched(rid), fetched.failed_about(rid).len());
    if let (0, Some(failure)) = (times, fetched.shared_failure(rid)) {
        return (mark, format!("could not fetch: {}", failure.why));
    }
    let mut came = match times {
        0 => "fetched from no node".to_string(),
        _ => format!("fetched from {}", term::count(times, "node", "nodes")),
    };
    if failed > 0 {
        came.push_str(&format!(
            ". {} failed",
            term::count(failed, "node", "nodes")
        ));
    }
    came.push_str(match (plan.standing, &plan.source) {
        (Standing::Split, _) => ". Your sigrefs have diverged",
        (Standing::Ahead, _) => ". The archive or this home has work of yours that they lack",
        (Standing::NewerCopy, Source::Home) => {
            ". The copy in this home is newer than the archive's"
        }
        (Standing::NewerCopy, _) => ". Newer than the archive's copy",
        (Standing::NotChecked, _) if fetched.is_answered(rid) && times > 0 => {
            ". git could not compare every copy"
        }
        (Standing::NotChecked, _) if fetched.is_answered(rid) => ". Another node announces it",
        _ => "",
    });
    (mark, came)
}

/// What planning one repository needs to know about the run.
struct Comparison<'a> {
    ctx: &'a Ctx,
    git: Git,
    scratch: &'a Scratch,
    staging: &'a Path,
    node_id: &'a str,
    /// When the archive was taken, in the letters and digits a file name can hold
    taken: String,
    /// When this run started, in the same form
    now: String,
}

impl Comparison<'_> {
    /// What the home holds of a repository, under `--force`. Only one that is really there is
    /// read, because `restore_one` refuses a link.
    fn held(&self, repo: &RepoRecord) -> Option<Copy> {
        let path = self.ctx.home.repository_path(&repo.rid);
        (path.is_dir() && !is_a_link(&path)).then(|| Copy {
            place: Place::Home,
            head: network::own_head(&self.git, &path, self.node_id),
        })
    }

    /// Picks the copy to install. Every other copy that holds something the picked one lacks is
    /// kept, whoever wrote it.
    fn plan(&self, repo: &RepoRecord, held: Option<Copy>, fetched: &Fetched) -> Plan {
        let mut copies = Vec::new();
        let mut paths = Vec::new();
        for clone in fetched.copies_of(&repo.rid) {
            copies.push(Copy {
                place: Place::Network,
                head: network::own_head(&self.git, clone, self.node_id),
            });
            paths.push(clone.clone());
        }
        if let Some(held) = held {
            copies.push(held);
            paths.push(self.ctx.home.repository_path(&repo.rid));
        }
        copies.push(Copy {
            place: Place::Archive,
            head: repo.sigrefs.get(self.node_id).cloned(),
        });
        paths.push(self.scratch.path_of("archived"));

        let archived = self.staging.join(git::bundle_entry(&repo.rid));
        let tips = |copy: usize| -> Result<BTreeSet<String>> {
            let refs = match copies[copy].place {
                Place::Archive => self.git.bundle_refs(&archived)?,
                Place::Network | Place::Home => self.git.refs(&paths[copy])?,
            };
            Ok(refs.into_iter().map(|r| r.oid).collect())
        };
        // The archive's copy is unpacked only when a question needs it, and at most once,
        // because it doubles what the repository takes on disk
        let mut unpacked = None;
        let mut said_already = false;
        let ask = |question: Question, one: usize, other: usize| -> Result<Answer> {
            let missing: Vec<String> = match question {
                Question::OwnWork => Vec::new(),
                Question::EveryTip => match (tips(one), tips(other)) {
                    (Ok(here), Ok(there)) => there.difference(&here).cloned().collect(),
                    (Err(e), _) | (_, Err(e)) => {
                        return Ok(Answer::CouldNotAsk { said: e.one_line() });
                    }
                },
            };
            if question == Question::EveryTip && missing.is_empty() {
                return Ok(Answer::Yes);
            }
            if copies[one].place == Place::Archive {
                let opened = unpacked.get_or_insert_with(|| {
                    self.git.init_bare(&paths[one])?;
                    self.git.unbundle(&paths[one], &archived)
                });
                if let Err(e) = opened {
                    return Ok(Answer::CouldNotAsk { said: e.one_line() });
                }
            }
            if question == Question::EveryTip {
                // A tip git cannot answer for counts as lacking, because a file too many costs
                // less than a commit too few
                let is_whole = missing
                    .iter()
                    .all(|oid| matches!(self.git.is_under_a_ref(&paths[one], oid), Ok(true)));
                return Ok(match is_whole {
                    true => Answer::Yes,
                    false => Answer::No,
                });
            }
            let head = |copy: usize| copies[copy].head.as_deref().unwrap_or_default();
            let answer = network::history_holds(&self.git, &paths[one], head(one), head(other))?;
            if let Answer::CouldNotAsk { said } = &answer
                && !std::mem::replace(&mut said_already, true)
            {
                self.ctx.term.warn(&format!(
                    "git could not compare the copies of {}: {said}",
                    repo.display_name()
                ));
            }
            Ok(answer)
        };
        let is_answered = fetched.is_answered(&repo.rid);
        let is_elsewhere = !fetched.unasked_about(&repo.rid).is_empty();
        let choice = network::choose(&copies, is_answered, is_elsewhere, ask);
        let _ = std::fs::remove_dir_all(self.scratch.path_of("archived"));
        let choice = choice.unwrap_or_else(|e| {
            // `git` itself could not run. The first copy is the network's or the home's when
            // there is one, so nothing newer is written over.
            self.ctx.term.warn(&format!(
                "{} could not be compared: {e}",
                repo.display_name()
            ));
            network::Choice {
                winner: 0,
                standing: Standing::NotChecked,
                keep: (1..copies.len()).collect(),
            }
        });

        let mut source = match copies[choice.winner].place {
            Place::Archive => Source::Archive,
            Place::Network => Source::Network(paths[choice.winner].clone()),
            Place::Home => Source::Home,
        };
        let mut keep = Vec::new();
        for other in choice.keep {
            match self.bundled(repo, &paths[other], copies[other].place, other) {
                Ok(bundle) => keep.push(bundle),
                Err(e) if copies[other].place == Place::Home => {
                    source = Source::Unsafe(e.one_line());
                }
                Err(e) => self.ctx.term.warn(&format!(
                    "another node's copy of {} could not be kept: {e}",
                    repo.display_name()
                )),
            }
        }
        Plan {
            standing: choice.standing,
            source,
            keep,
        }
    }

    /// A copy as a bundle to keep, with a name that says where it came from.
    fn bundled(&self, repo: &RepoRecord, copy: &Path, place: Place, nth: usize) -> Result<Kept> {
        let label = match place {
            Place::Archive => {
                return Ok(Kept {
                    place,
                    label: format!("backup-{}", self.taken),
                    copy: self.staging.join(git::bundle_entry(&repo.rid)),
                });
            }
            Place::Network => format!("network-{nth}"),
            Place::Home => "home".to_string(),
        };
        let z = repo.rid.strip_prefix("rad:").unwrap_or(&repo.rid);
        let bundle = self.scratch.path_of(&format!("{z}-{label}.bundle"));
        let copy = match self.git.bundle(copy, &bundle) {
            Ok(()) => bundle,
            // A clone is this run's own, so its folder can be kept as it is
            Err(_) if place == Place::Network => copy.to_path_buf(),
            Err(e) => return Err(e),
        };
        Ok(Kept {
            place,
            label: format!("{label}-{}", self.now),
            copy,
        })
    }

    /// Keeps the home's copy when the plan says so. It goes first, because the install writes
    /// over it, and a failure stops the install.
    fn set_the_homes_aside(
        &self,
        repo: &RepoRecord,
        plan: &Plan,
        restored: &mut Restored,
    ) -> Result<()> {
        for other in plan.keep.iter().filter(|other| other.place == Place::Home) {
            restored.note_kept(&repo.rid, keep(self.ctx, &repo.rid, other)?);
        }
        Ok(())
    }

    /// Writes the planned copy into the home.
    fn install(&self, repo: &RepoRecord, source: &Source) -> Result<()> {
        let (ctx, git, staging) = (self.ctx, &self.git, self.staging);
        match source {
            Source::Archive => {
                let bundle = staging.join(git::bundle_entry(&repo.rid));
                restore_one(ctx, git, staging, repo, &bundle, repo.head.as_deref())
            }
            // Installed through a bundle like the archive's copy, so the object check and the
            // link refusal are the same for both, and `--temp-dir` may be on another disk
            Source::Network(clone) => {
                let bundle = self.scratch.path_of("network.bundle");
                git.bundle(clone, &bundle)?;
                let head = git.head_target(clone)?;
                restore_one(ctx, git, staging, repo, &bundle, head.as_deref())
            }
            Source::Home => Ok(()),
            Source::Unsafe(why) => Err(Error::refused(
                format!("the copy already in the home could not be set aside: {why}"),
                "restore into a different --home",
            )),
        }
    }

    /// Keeps the copies that did not come from the home, and returns how the installed one
    /// stands.
    ///
    /// The planned copy is in the home by now, so a failure here is no failed restore. It is not
    /// an all-clear either, because commits the installed copy lacks are only in the archive or
    /// on the network.
    fn keep_the_others(&self, repo: &RepoRecord, plan: &Plan, restored: &mut Restored) -> Standing {
        let mut standing = plan.standing;
        for other in plan.keep.iter().filter(|other| other.place != Place::Home) {
            match keep(self.ctx, &repo.rid, other) {
                Ok(to) => restored.note_kept(&repo.rid, to),
                Err(e) => {
                    let term = &self.ctx.term;
                    term.warn(&format!(
                        "a copy of {} with commits that the one in this home does not have could \
                         not be kept aside: {e}",
                        repo.display_name()
                    ));
                    term.detail("fix that, then run this restore again with --force");
                    restored.unkept.insert(repo.rid.clone());
                    // A split or work of the user's that no node has stays the graver news
                    if !matches!(standing, Standing::Split | Standing::Ahead) {
                        standing = Standing::NotChecked;
                    }
                }
            }
        }
        standing
    }
}

/// The repository id in the form heartwood's tables use, with the `rad:` prefix.
///
/// A manifest can carry bare `z...` rids, which `rad::is_identifier` accepts, and an
/// unprefixed lookup matches no row, so every repository would read "could not be compared".
fn prefixed_rid(rid: &str) -> String {
    if rid.starts_with(RID_PREFIX) {
        rid.to_string()
    } else {
        format!("{RID_PREFIX}{rid}")
    }
}

/// How heartwood's own tables spell a repository id.
const RID_PREFIX: &str = "rad:";

/// The policies an unpacked archive lists in `policies.json`, or `None` when it lists none.
///
/// An empty list is `None` too, because replaying it would only clear the home's own policies.
fn read_policies_json(staging: &Path) -> Result<Option<Policies>> {
    let path = staging.join("policies.json");
    if !path.is_file() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path).map_err(|e| Error::io(&path, e))?;
    let listed: Policies = serde_json::from_str(&text)?;
    Ok((!listed.is_empty()).then_some(listed))
}

/// The policies of an archive that are not in the restored home.
enum PoliciesLost {
    These(Vec<PolicyCommand>),
    /// `policies.json` could not be read, so nothing says which or how many
    Unknown,
}

impl PoliciesLost {
    fn is_any(&self) -> bool {
        !matches!(self, Self::These(lost) if lost.is_empty())
    }

    /// Whether the report prints a command that puts one back.
    fn has_a_command(&self) -> bool {
        matches!(self, Self::These(lost) if lost.iter().any(PolicyCommand::is_safe))
    }

    /// Whether a lost policy may seed a repository without this identity's own work.
    fn may_hold_a_followed_scope(&self) -> bool {
        match self {
            Self::These(lost) => (lost.iter()).any(|policy| {
                policy.args[0] == "seed" && policy.args.iter().any(|a| a == "followed")
            }),
            Self::Unknown => true,
        }
    }
}

/// Re-applies seeding and following through `rad`, for a Radicle whose schema has moved on or
/// an archive with no policy database. Returns the policies that did not come back.
fn replay_policies(
    ctx: &Ctx,
    manifest: &Manifest,
    archived: Option<Policies>,
) -> Vec<PolicyCommand> {
    let Some(policies) = archived else {
        ctx.term
            .warn("this archive lists no policies, so there was nothing to replay");
        return Vec::new();
    };
    let wanted = PolicyCommand::all_of(&policies);

    // `run` refused up front without `rad`, so a missing `rad` here vanished mid-restore.
    // Every row is reported missed and not raised, since exit 4 claims nothing was written.
    let rad = Rad::new(ctx.home.path());
    if !rad.is_available() {
        ctx.term.warn(&format!(
            "{}, so no policy was replayed",
            crate::exec::rad_missing(crate::exec::rad_override_from_env().as_deref())
        ));
        return wanted;
    }
    ctx.term.step("replaying policies through rad");

    // `policies.json` is unvouched for, and an id with a leading `-` would end up in argv as a
    // flag. Such a row is skipped and named, because one lost decision is cheaper than
    // abandoning the rest of the replay.
    let (safe, skipped): (Vec<_>, Vec<_>) = wanted.into_iter().partition(PolicyCommand::is_safe);
    let mut failed = Vec::new();
    for policy in safe {
        if let Some(why) = rad.put_back(&policy).unwrap_or_else(|e| Some(e.one_line())) {
            failed.push((policy, why));
        }
    }

    // In a home whose node never started, `rad seed` writes the policy and then exits 1,
    // because it cannot list the repository in the node's routing table (rad 1.10.3). So the
    // database, and not the exit code, says which policies are missing.
    if !failed.is_empty() {
        match crate::db::read_policies(&ctx.home.policies_db()) {
            Ok(installed) => {
                failed.retain(|(policy, _)| !came_back(&policy.id, &policies, &installed));
            }
            Err(e) => ctx
                .term
                .warn(&format!("the restored policies could not be read: {e}")),
        }
    }

    let term = &ctx.term;
    let names = Names { term, manifest };
    let were_not = |n: usize| match n {
        1 => "It was not restored",
        _ => "They were not restored",
    };
    if !skipped.is_empty() {
        term.warn(&format!(
            "{} an id that looks like a command-line flag. {}:",
            term::count(skipped.len(), "policy has", "policies have"),
            were_not(skipped.len())
        ));
        for policy in &skipped {
            term.item(&format!("{} ({})", policy.id, policy.kind));
        }
    }
    if !failed.is_empty() {
        term.warn(&format!(
            "rad refused {}. {}:",
            term::count(failed.len(), "policy", "policies"),
            were_not(failed.len())
        ));
        let mut by_reason: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (policy, why) in &failed {
            by_reason.entry(why).or_default().push(&policy.id);
        }
        for (why, ids) in by_reason {
            names.list(&ids, |_| {});
            term.quote("rad", why);
        }
    }
    let failed = failed.into_iter().map(|(policy, _)| policy);
    skipped.into_iter().chain(failed).collect()
}

/// Prints every policy that is missing as the command that puts it back. None is left out,
/// because without its block a node may fetch what the user had refused.
fn report_lost_policies(ctx: &Ctx, lost: &PoliciesLost) {
    let term = &ctx.term;
    let lost = match lost {
        PoliciesLost::These(lost) if lost.is_empty() => return,
        PoliciesLost::These(lost) => lost,
        PoliciesLost::Unknown => {
            term.blank();
            term.warn("the policies were not restored. Put them back before you start the node");
            term.detail(&format!(
                "set them again with `{}`, `{}` and `{}`",
                rad_command(ctx, "seed"),
                rad_command(ctx, "follow"),
                rad_command(ctx, "block")
            ));
            return;
        }
    };
    let (safe, skipped): (Vec<_>, Vec<_>) = lost.iter().partition(|policy| policy.is_safe());
    if !safe.is_empty() {
        term.blank();
        term.warn(&format!(
            "{} not restored. Put {} back before you start the node:",
            term::count(safe.len(), "policy was", "policies were"),
            it_or_them(safe.len())
        ));
        for policy in &safe {
            let words: Vec<String> = policy
                .args
                .iter()
                .map(|arg| term::shell_word(arg))
                .collect();
            term.command(&rad_command(ctx, &words.join(" ")));
        }
    }
    if !skipped.is_empty() {
        term.blank();
        term.warn(&format!(
            "{} not restored, because the id looks like a command-line flag:",
            term::count(skipped.len(), "policy was", "policies were")
        ));
        for policy in &skipped {
            term.item(&format!("{} ({})", policy.id, policy.kind));
        }
    }
}

/// Whether the policy the archive lists for `id` is now in the home's database.
fn came_back(id: &str, archived: &Policies, installed: &Policies) -> bool {
    let id = |row: &str| prefixed_rid(row) == prefixed_rid(id);
    let seeding = |policies: &Policies| {
        let row = policies.seeding.iter().find(|row| id(&row.rid))?;
        // `rad block` takes no scope, so a blocked repository comes back with the default one
        let scope = (row.policy != "block").then(|| row.scope.clone());
        Some((row.policy.clone(), scope))
    };
    let following = |policies: &Policies| {
        let row = policies.following.iter().find(|row| id(&row.nid))?;
        Some((row.policy.clone(), row.alias.clone()))
    };
    match seeding(archived) {
        Some(wanted) => seeding(installed) == Some(wanted),
        None => following(archived).is_some_and(|wanted| following(installed) == Some(wanted)),
    }
}

/// What the report is about to say, decided before a word of it is printed.
///
/// Held as a value so tests can check what a restore tells the user about their signed refs.
struct Verdict<'a> {
    /// Repositories whose history has already split. The other side is kept as a file.
    split: Vec<&'a str>,
    /// Repositories holding work no node that answered has
    ahead: Vec<&'a str>,
    /// Repositories a node that may hold them gave no answer about, or git could not compare
    not_checked: Vec<&'a str>,
    /// Repositories no node in the config holds
    nothing_to_compare: Vec<&'a str>,
    /// Repositories a copy newer than the archive's was restored for
    newer: Vec<&'a str>,
    /// Repositories that agree with what the nodes hold
    agrees: Vec<&'a str>,
}

impl<'a> Verdict<'a> {
    fn of(restored: &'a Restored) -> Self {
        let of_standing = |wanted: Standing| -> Vec<&'a str> {
            restored
                .standings
                .iter()
                .filter(|(_, standing)| **standing == wanted)
                .map(|(rid, _)| rid.as_str())
                .collect()
        };
        Self {
            split: of_standing(Standing::Split),
            ahead: of_standing(Standing::Ahead),
            not_checked: of_standing(Standing::NotChecked),
            newer: of_standing(Standing::NewerCopy),
            agrees: of_standing(Standing::NothingSaysOtherwise),
            nothing_to_compare: of_standing(Standing::NothingToCompare),
        }
    }

    /// The repositories another node may hold newer work for, as far as this run can tell.
    fn unchecked(&self) -> Vec<&'a str> {
        self.not_checked
            .iter()
            .chain(&self.ahead)
            .copied()
            .collect()
    }
}

/// How a restore came out. The first line of its report, the mark there and the exit code all
/// come from this one value, so none of them can say that all is well when another does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Repositories of the archive are not in the home, this many of so many
    Short(usize, usize),
    /// Repositories whose history has split
    Split(usize),
    /// `--no-sync` was given, so nothing was compared
    NothingCompared,
    /// Repositories to check before the node starts
    Unchecked(usize),
    /// Policies that did not come back, and how many when that is known
    PoliciesMissed(Option<usize>),
    PoliciesUnreadable,
    Fine,
}

impl Outcome {
    /// Picks the worst that applies. The groups under the closing line name the rest.
    fn of(
        restored: &Restored,
        verdict: &Verdict,
        wanted: NetworkCheck,
        policies_lost: &PoliciesLost,
        has_readable_policies: bool,
    ) -> Self {
        let (dropped, unchecked) = (restored.dropped.len(), verdict.unchecked().len());
        // One whose network side could not be installed stands as not checked, not as split
        let split = verdict.split.len() + restored.split.len();
        if dropped > 0 {
            Self::Short(dropped, dropped + restored.repos.len())
        } else if split > 0 {
            Self::Split(split)
        } else if unchecked > 0 && wanted == NetworkCheck::Declined {
            Self::NothingCompared
        } else if unchecked > 0 {
            Self::Unchecked(unchecked)
        } else if policies_lost.is_any() {
            Self::PoliciesMissed(match policies_lost {
                PoliciesLost::These(lost) => Some(lost.len()),
                PoliciesLost::Unknown => None,
            })
        } else if !has_readable_policies {
            Self::PoliciesUnreadable
        } else {
            Self::Fine
        }
    }

    fn mark(self) -> Mark {
        match self {
            Self::Short(..) | Self::Split(_) => Mark::Fail,
            Self::NothingCompared
            | Self::Unchecked(_)
            | Self::PoliciesMissed(_)
            | Self::PoliciesUnreadable => Mark::Warn,
            Self::Fine => Mark::Ok,
        }
    }

    fn exit_code(self) -> std::process::ExitCode {
        match self.mark() {
            Mark::Ok => std::process::ExitCode::SUCCESS,
            _ => std::process::ExitCode::from(EXIT_CHECKS_FAILED),
        }
    }

    /// The closing line, where `restored` says what was restored and where to.
    fn line(self, restored: &str) -> String {
        let repositories = |n| term::count(n, "repository", "repositories");
        match self {
            Self::Short(dropped, all) => {
                format!("{restored} without {dropped} of {}.", repositories(all))
            }
            Self::Split(n) => format!(
                "{restored}. Your sigrefs have diverged in {}.",
                repositories(n)
            ),
            Self::NothingCompared => {
                format!("{restored}. Nothing was compared with the network.")
            }
            Self::Unchecked(n) => format!(
                "{restored}. Check {} before you start your node.",
                repositories(n)
            ),
            Self::PoliciesMissed(None) => format!("{restored} without its policies."),
            Self::PoliciesMissed(Some(n)) => {
                format!(
                    "{restored} without {}.",
                    term::count(n, "policy", "policies")
                )
            }
            Self::PoliciesUnreadable => {
                format!("{restored}. The policies in it could not be read.")
            }
            Self::Fine => restored.to_string(),
        }
    }
}

fn report(
    ctx: &Ctx,
    args: &Restore,
    manifest: &Manifest,
    restored: &Restored,
    plans: &Plans,
    policies_lost: &PoliciesLost,
    is_replayable: bool,
) -> Result<Reported> {
    let verdict = Verdict::of(restored);
    let unchecked = verdict.unchecked();
    let signed_on_start = signed_on_start(ctx, manifest, &unchecked);
    let policies = crate::db::read_policies(&ctx.home.policies_db());
    let say_unreadable = |e: &Error| {
        ctx.term
            .warn(&format!("the policies in this home could not be read: {e}"));
        ctx.term.detail(&match is_replayable {
            true => "to set them up through `rad` instead, run this restore again with --force \
                     --replay-policies"
                .to_string(),
            false => format!(
                "move {} aside, then set your policies again with `{}` and `{}`",
                ctx.home.policies_db().display(),
                rad_command(ctx, "seed"),
                rad_command(ctx, "follow")
            ),
        });
    };
    let to_download = match &policies {
        Ok(installed) => downloads_without_own_work(ctx, manifest, installed),
        Err(_) => Vec::new(),
    };
    let Restored {
        repos,
        standings,
        dropped,
        kept,
        split,
        ..
    } = restored;
    let outcome = Outcome::of(
        restored,
        &verdict,
        plans.wanted,
        policies_lost,
        policies.is_ok(),
    );
    let can_start =
        matches!(outcome, Outcome::Fine | Outcome::PoliciesMissed(_)) && policies.is_ok();
    let mut first = Vec::new();
    if matches!(policies_lost, PoliciesLost::Unknown) {
        first.push(Step {
            what: "first set your policies again, as shown above",
            command: None,
        });
    }
    if policies_lost.has_a_command() {
        first.push(Step {
            what: "first put the policies above back",
            command: None,
        });
    }
    // A seed put back later is not among the downloads, which the installed policies tell
    if policies_lost.may_hold_a_followed_scope() {
        let follow = format!("follow {}", manifest.identity.node_id);
        first.push(Step {
            what: "if you wrote in a repository you seed that is not in this home, run:",
            command: Some(rad_command(ctx, &follow)),
        });
    }
    if !to_download.is_empty() {
        first.push(Step {
            what: "run the `rad follow` command above if you wrote in a repository listed there",
            command: None,
        });
    }
    let reported = Reported {
        exit: outcome.exit_code(),
        before_start: can_start.then_some(first),
    };

    if ctx.global.json {
        if let Err(e) = &policies {
            say_unreadable(e);
        }
        ctx.term.print_json(&serde_json::json!({
            "restored": manifest.identity.did,
            "home": ctx.home.path().display().to_string(),
            "repositories": repos.len(),
            "standings": standings.iter()
                .map(|(rid, standing)| serde_json::json!({
                    "rid": rid,
                    "standing": standing.as_str(),
                    "standingId": standing.id(),
                    "noAnswerFrom": plans.fetched.silent_about(rid),
                    "notAsked": plans.fetched.unasked_about(rid),
                }))
                .collect::<Vec<_>>(),
            // With the splits whose repository stands as not checked, because the network's side
            // is not in the home
            "atRisk": verdict.split.iter().copied()
                .chain(split.iter().map(String::as_str))
                .collect::<BTreeSet<_>>(),
            "ahead": verdict.ahead,
            "notChecked": verdict.not_checked,
            "nothingToCompare": verdict.nothing_to_compare,
            "newerCopyRestored": verdict.newer,
            "signedOnNodeStart": signed_on_start,
            "downloadsWithoutOwnWork": to_download,
            "kept": kept.iter()
                .map(|(rid, path)| serde_json::json!({
                    "rid": rid,
                    "path": path.display().to_string(),
                }))
                .collect::<Vec<_>>(),
            "settingsKept": restored.settings_kept.iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>(),
            // `null` when the archive's list could not be read
            "policiesNotRestored": match policies_lost {
                PoliciesLost::These(lost) => Some(lost.iter().map(|p| &p.id).collect::<Vec<_>>()),
                PoliciesLost::Unknown => None,
            },
            "notRestored": dropped,
        }))?;
        return Ok(reported);
    }

    let term = &ctx.term;
    let names = Names { term, manifest };
    term.blank();
    term.closing(
        outcome.mark(),
        &outcome.line(&format!(
            "restored {} into {}",
            manifest.identity.alias.as_deref().unwrap_or("unnamed"),
            ctx.home.path().display()
        )),
    );
    term.hint(&format!("repositories: {}", repos.len()));
    // Counted from the installed database, because the manifest's summary rides in every tier and
    // `policies.db` only above `identity`
    if let Ok(installed) = &policies {
        term.hint(&format!(
            "policies: seed {}, follow {}",
            term::count(installed.seeded().count(), "repository", "repositories"),
            term::count(installed.followed().count(), "node", "nodes")
        ));
    }
    if !dropped.is_empty() {
        term.blank();
        term.fail(&format!(
            "{} from the archive could not be restored:",
            term::count(dropped.len(), "repository", "repositories")
        ));
        let rids: Vec<&str> = dropped.iter().map(String::as_str).collect();
        names.list(&rids, |rid| {
            if let Some(why) = restored.why_dropped.get(rid) {
                term.reason(why);
            }
        });
        term.detail(
            "the archive was not changed. Fix the error above, then run this restore again with \
             --force",
        );
    }
    let again = cli::restore_again_from_env(args, &ctx.global, ctx.home.path());
    report_lost_policies(ctx, policies_lost);
    report_comparison(
        &names,
        plans,
        &verdict,
        restored,
        &signed_on_start,
        again.as_deref(),
    );
    // Reported, never propagated, because an error would skip the rest of the report
    if let Err(e) = &policies {
        term.blank();
        say_unreadable(e);
    }
    if !to_download.is_empty() {
        let (are, them, one_of_them) = match to_download.len() {
            1 => ("is", "it", "it"),
            _ => ("are", "them", "one of them"),
        };
        term.blank();
        term.warn(&format!(
            "{} you seed {are} not in this home, so your node will download {them}:",
            term::count(to_download.len(), "repository", "repositories")
        ));
        for line in term::first_few(to_download.iter().map(|rid| names.with_id(rid))) {
            term.item(&line);
        }
        term.detail(&format!(
            "if you ever wrote in {one_of_them}, run this before you start your node:"
        ));
        term.command(&rad_command(
            ctx,
            &format!("follow {}", manifest.identity.node_id),
        ));
        term.detail(
            "without that the download leaves your own work out, and your next push there makes \
             your sigrefs diverge",
        );
    }
    names.report_what_agrees(plans, &verdict);

    // The archive knows only that a node ran when it was taken, so the warning is conditional.
    // Two nodes on one key split its history, so the stop comes first.
    if manifest.node.was_running {
        term.blank();
        term.warn(
            "if the machine this archive came from still runs its node, stop it before you start yours",
        );
    }
    // The step after this report starts on its own
    if !repos.is_empty() {
        term.blank();
    }
    Ok(reported)
}

/// The seeded repositories a node will clone with this identity's own work left out.
///
/// Under scope `followed` a node takes the delegates and the peers it follows, and does not count
/// itself. Once it holds a repository it never adds the user's own refs to it.
fn downloads_without_own_work<'a>(
    ctx: &Ctx,
    manifest: &Manifest,
    policies: &'a crate::db::Policies,
) -> Vec<&'a str> {
    let node_id = &manifest.identity.node_id;
    if policies
        .followed()
        .any(|peer| peer.nid.ends_with(node_id.as_str()))
    {
        return Vec::new();
    }
    let is_delegate_of = |rid: &str| {
        manifest
            .repos
            .iter()
            .any(|repo| repo.rid == rid && repo.is_delegate)
    };
    policies
        .seeded()
        .filter(|policy| policy.scope != "all")
        .map(|policy| policy.rid.as_str())
        .filter(|rid| !is_delegate_of(rid) && !ctx.home.repository_path(rid).exists())
        .collect()
}

/// The ones among `rids` whose refs the first start of a node signs again.
fn signed_on_start<'a>(ctx: &Ctx, manifest: &Manifest, rids: &[&'a str]) -> Vec<&'a str> {
    let git = Git::new();
    rids.iter()
        .copied()
        .filter(|rid| {
            let path = ctx.home.repository_path(rid);
            // Refs that cannot be read, as without git, count as signed again
            let Ok(refs) = git.refs(&path) else {
                return true;
            };
            crate::inventory::sigrefs_by_peer(&refs)
                .get(&manifest.identity.node_id)
                .is_some_and(|head| network::is_signed_again_on_start(&git, &path, head))
        })
        .collect()
}

/// Shows repositories by name, with the id beside a name that the user has to act on.
struct Names<'a> {
    term: &'a term::Term,
    manifest: &'a Manifest,
}

impl Names<'_> {
    fn of<'b>(&'b self, rid: &'b str) -> Cow<'b, str> {
        let known = self.manifest.repos.iter().find(|repo| repo.rid == rid);
        known.map_or(Cow::Borrowed(rid), RepoRecord::display_name)
    }

    fn with_id(&self, rid: &str) -> String {
        match self.of(rid) {
            name if name == rid => rid.to_string(),
            name => format!("{name} ({rid})"),
        }
    }

    /// Lists every one of `rids`, never shortened, because the user has to act on each.
    fn list(&self, rids: &[&str], mut say_more: impl FnMut(&str)) {
        let width = term::column_of(rids.iter().map(|rid| self.of(rid)));
        for rid in rids {
            self.term.named_item(&self.of(rid), width, rid);
            say_more(rid);
        }
    }

    /// The words for `some` of the repositories a group lists.
    fn some_of(&self, some: &[&str], listed: &[&str]) -> String {
        match some.len() == listed.len() && some.len() > 1 {
            true => "these repositories".to_string(),
            false => term::shortlist(some.iter().map(|rid| self.of(rid))),
        }
    }

    /// Prints the repositories that need nothing from the user.
    fn report_what_agrees(&self, plans: &Plans, verdict: &Verdict) {
        let term = self.term;
        let list = |rids: &[&str]| {
            for line in term::first_few(rids.iter().map(|rid| self.of(rid).to_string())) {
                term.passing_item(&line);
            }
        };
        let count = |rids: &[&str]| term::count(rids.len(), "repository", "repositories");
        if !verdict.nothing_to_compare.is_empty() {
            term.blank();
            term.step(&format!(
                "no node in your config handed over a copy of {}, so there was nothing to compare:",
                count(&verdict.nothing_to_compare)
            ));
            list(&verdict.nothing_to_compare);
        }
        if !verdict.newer.is_empty() {
            term.blank();
            term.step(&format!(
                "{} came back newer than in the archive, from the network or from this home:",
                count(&verdict.newer)
            ));
            list(&verdict.newer);
        }
        let compared: Vec<&str> = [&verdict.agrees[..], &verdict.newer].concat();
        if compared.is_empty() {
            return;
        }
        term.blank();
        term.ok(&format!(
            "no copy from the nodes in your config has work of yours missing from {}:",
            term::count(
                compared.len(),
                "restored repository",
                "restored repositories"
            )
        ));
        list(&compared);
        // The archive's allow list decides who may hear of one, and it may have grown since
        let has_private = (self.manifest.repos.iter())
            .any(|repo| repo.is_private() && compared.contains(&repo.rid.as_str()));
        term.hint(&format!(
            "only the nodes in your config were asked{}, so a newer copy on any other node goes \
             unseen",
            match has_private {
                true => ", and about a private repository only those the archive says may have it",
                false => "",
            }
        ));
        let others: BTreeSet<String> = (compared.iter())
            .flat_map(|rid| plans.fetched.unasked_about(rid))
            .collect();
        if !others.is_empty() {
            term.detail(&format!(
                "these announce your repositories and were not asked, because your config does not \
                 name them: {}",
                term::shortlist(&others)
            ));
        }
    }
}

/// Prints what the user has to know or settle about how the restored repositories compare.
fn report_comparison(
    names: &Names,
    plans: &Plans,
    verdict: &Verdict,
    restored: &Restored,
    signed: &[&str],
    again: Option<&str>,
) {
    let term = names.term;
    if !verdict.split.is_empty() {
        term.blank();
        term.fail(&format!(
            "your sigrefs, the signed list of what you publish, have diverged in {}:",
            term::count(verdict.split.len(), "repository", "repositories")
        ));
        names.list(&verdict.split, |_| {});
        let is_unkept = verdict
            .split
            .iter()
            .any(|rid| restored.unkept.contains(*rid));
        term.detail(
            "the network's copy was restored when there was one, because other nodes refuse the \
             other side",
        );
        match is_unkept {
            true => {
                term.detail(
                    "not all of what it lacks could be kept aside. Do not delete the archive",
                );
                term.detail(
                    "fix what the warning above names, then run this restore again with --force",
                );
            }
            false => term.detail("what it lacks is in the files below"),
        }
    }
    if !restored.kept.is_empty() {
        term.blank();
        term.warn(&format!(
            "{} commits the restored repository does not have. A later backup leaves {} out:",
            term::count(restored.kept.len(), "file holds", "files hold"),
            match restored.kept.len() {
                1 => "it",
                _ => "them",
            }
        ));
        for (_, path) in &restored.kept {
            term.item(&path.display().to_string());
        }
        term.detail("to look inside one, see \"Commits kept aside\" in the README");
    }
    if !verdict.not_checked.is_empty() {
        report_not_checked(names, plans, &verdict.not_checked, restored);
    }
    if !verdict.ahead.is_empty() {
        term.blank();
        term.warn(&format!(
            "{} work of yours that no node that answered has. Do not start your node or write in \
             {} yet:",
            term::count(verdict.ahead.len(), "repository holds", "repositories hold"),
            it_or_them(verdict.ahead.len())
        ));
        names.list(&verdict.ahead, |_| {});
        term.detail(
            "either you never announced it, or those nodes are behind and another has newer work",
        );
        report_unasked(names, plans, &verdict.ahead);
    }
    if !(verdict.not_checked.is_empty() && verdict.ahead.is_empty()) {
        report_how_to_check(names, plans, verdict, restored, signed, again);
    }
}

/// Lists the repositories that count as not checked, and what kept each from being checked.
fn report_not_checked(names: &Names, plans: &Plans, listed: &[&str], restored: &Restored) {
    let (term, fetched) = (names.term, &plans.fetched);
    let pick = |wanted: &dyn Fn(&str) -> bool| -> Vec<&str> {
        listed.iter().copied().filter(|rid| wanted(rid)).collect()
    };
    let is_dropped = |rid: &str| restored.dropped.iter().any(|dropped| dropped == rid);
    let failed_here = |rid: &str| {
        is_dropped(rid) || restored.unkept.contains(rid) || restored.outdated.contains(rid)
    };

    let them = it_or_them(listed.len());
    let count = term::count(listed.len(), "repository", "repositories");
    term.blank();
    term.warn(&match pick(&failed_here).is_empty() {
        true => format!(
            "{count} could not be compared with the network. Do not start your node or write in \
             {them} yet:"
        ),
        false => format!("{count} must be checked. Do not start your node or write in {them} yet:"),
    });
    names.list(listed, |rid| {
        if let Some(failure) = fetched.shared_failure(rid) {
            term.quote("rad", &failure.said);
        }
    });

    let say = |some: Vec<&str>, sentence: &dyn Fn(&str) -> String| {
        if !some.is_empty() {
            for line in sentence(&names.some_of(&some, listed)).lines() {
                term.detail(line);
            }
        }
    };
    say(pick(&|rid| restored.split.contains(rid)), &|them| {
        format!(
            "your sigrefs have diverged in {them}, and the network's side could not be installed"
        )
    });
    say(
        pick(&|rid| {
            restored.outdated.contains(rid) && !restored.split.contains(rid) && !is_dropped(rid)
        }),
        &|them| format!("the network's copy of {them} could not be installed"),
    );
    say(pick(&is_dropped), &|them| {
        format!(
            "this restore could not restore {them}\nwhat this home already holds may be older than \
             the archive or the network"
        )
    });
    say(pick(&|rid| restored.unkept.contains(rid)), &|them| {
        format!("commits missing from this home's copy of {them} could not be kept aside")
    });
    let is_unheard = |rid: &str| {
        !fetched.has_an_answer(rid) && fetched.contacted_and_silent_about(rid).next().is_some()
    };
    let unheard = pick(&is_unheard);
    if !unheard.is_empty() {
        term.detail(&format!(
            "no node in your config gave an answer about {}",
            match unheard.len() == listed.len() {
                true => them.to_string(),
                false => names.some_of(&unheard, listed),
            }
        ));
    }
    say(
        pick(&|rid| {
            !is_unheard(rid)
                && fetched.times_fetched(rid) == 0
                && !fetched.failed_about(rid).is_empty()
                && fetched.shared_failure(rid).is_none()
        }),
        &|them| format!("rad fetched {them} from no node"),
    );
    // Most often one node was away for all of them, so the nodes are named once
    let mut by_silent: BTreeMap<Vec<&str>, Vec<&str>> = BTreeMap::new();
    for rid in listed.iter().filter(|rid| !is_unheard(rid)) {
        let silent: Vec<&str> = fetched.contacted_and_silent_about(rid).collect();
        by_silent.entry(silent).or_default().push(rid);
    }
    by_silent.remove(&Vec::new());
    for (silent, rids) in by_silent {
        term.detail(&format!(
            "no answer about {} from:",
            names.some_of(&rids, listed)
        ));
        for node in silent {
            term.item(node);
        }
    }
    report_unasked(names, plans, listed);
    if plans.wanted == NetworkCheck::Declined {
        say(pick(&|rid| !failed_here(rid)), &|them| {
            format!("you passed --no-sync, so no node was asked about {them}")
        });
        return;
    }
    for why in [
        Unasked::SharedWithNobody,
        Unasked::NobodyAllowed,
        Unasked::NobodyNamed,
        Unasked::UnknownVisibility,
    ] {
        let withheld = pick(&|rid| fetched.is_withheld(rid) && why_unasked(names, rid) == why);
        let is = term::is_or_are(withheld.len());
        let was = if withheld.len() == 1 { "was" } else { "were" };
        say(withheld, &|them| match why {
            Unasked::SharedWithNobody => format!(
                "{them} {is} private and {was} shared with nobody when this archive was taken, so \
                 no node was asked"
            ),
            Unasked::NobodyAllowed => format!(
                "{them} {is} private and shared with none of the nodes in your config, so no node \
                 was asked\na node that was allowed to have it may hold newer work"
            ),
            Unasked::NobodyNamed => {
                format!("your config names no node to ask about {them}")
            }
            Unasked::UnknownVisibility => format!(
                "the archive does not say whether {them} {is} private, so no node was asked"
            ),
        });
    }
    say(
        pick(&|rid| {
            fetched.has_an_answer(rid)
                && !fetched.is_answered(rid)
                && fetched.contacted_and_silent_about(rid).next().is_none()
        }),
        &|them| format!("not every node in your config was asked about {them}"),
    );
    say(
        pick(&|rid| {
            !fetched.is_withheld(rid)
                && !fetched.has_an_answer(rid)
                && fetched.times_fetched(rid) == 0
                && !is_unheard(rid)
                && fetched.failed_about(rid).is_empty()
                && !fetched.is_answered(rid)
        }),
        &|them| format!("no node was asked about {them}"),
    );
    // With a copy at hand, a node that was not asked is not the reason
    say(
        pick(&|rid| {
            fetched.is_answered(rid)
                && !failed_here(rid)
                && (fetched.unasked_about(rid).is_empty() || !fetched.copies_of(rid).is_empty())
        }),
        &|them| format!("git could not use every copy of {them}"),
    );
}

/// Names the nodes that announce some of `listed` and that the restore did not ask.
fn report_unasked(names: &Names, plans: &Plans, listed: &[&str]) {
    let mut by_nodes: BTreeMap<Vec<String>, Vec<&str>> = BTreeMap::new();
    for rid in listed {
        let unasked = plans.fetched.unasked_about(rid);
        by_nodes.entry(unasked).or_default().push(rid);
    }
    by_nodes.remove(&Vec::new());
    for (nodes, rids) in by_nodes {
        names.term.detail(&format!(
            "these nodes announce {} and were not asked, because your config does not name them:",
            names.some_of(&rids, listed)
        ));
        for line in term::first_few(nodes) {
            names.term.item(&line);
        }
    }
}

/// Prints how to settle the repositories another node may hold newer work in, before the node
/// starts.
fn report_how_to_check(
    names: &Names,
    plans: &Plans,
    verdict: &Verdict,
    restored: &Restored,
    signed: &[&str],
    again: Option<&str>,
) {
    let (term, fetched) = (names.term, &plans.fetched);
    let unchecked = verdict.unchecked();
    // Under two groups "these repositories" would read as the ones of the last
    if !(verdict.not_checked.is_empty() || verdict.ahead.is_empty()) {
        term.blank();
        term.warn(&format!(
            "check these {} before you start your node:",
            term::count(unchecked.len(), "repository", "repositories")
        ));
        names.list(&unchecked, |_| {});
    }
    if !signed.is_empty() {
        term.detail(
            "starting your node could make your sigrefs diverge for good, if another node has newer \
             work of yours",
        );
    }
    // One that was not restored, or not from the network's copy, is left out of the advice about
    // the archive's copy, because a newer one may exist. The error that stopped it says what to do.
    let compared: Vec<&str> = (unchecked.iter().copied())
        .filter(|rid| {
            !restored.dropped.iter().any(|dropped| dropped == rid)
                && !restored.outdated.contains(*rid)
        })
        .collect();
    let which = |some: &[&str]| match some.len() == unchecked.len() {
        true => it_or_them(some.len()).to_string(),
        false => names.some_of(some, &unchecked),
    };

    // Another run asks the same nodes, so it helps only where one of them gave no answer
    let (mut settled, unanswered): (Vec<&str>, Vec<&str>) = compared
        .iter()
        .partition(|rid| fetched.is_answered(rid) || fetched.is_withheld(rid));
    // Another run can finish what this one could not
    settled.retain(|rid| !restored.unkept.contains(*rid));
    const README: &str = "see \"Checking a repository yourself\" in the README";
    if !unanswered.is_empty() {
        let first = match (&fetched.get_rad, &fetched.stopped) {
            (Some(get_rad), _) => format!("{get_rad} and "),
            (None, Some(why)) => {
                term.detail(&format!("the comparison stopped early: {why}"));
                "fix that and ".to_string()
            }
            (None, None) => String::new(),
        };
        let them = which(&unanswered);
        match again {
            Some(command) => {
                term.detail(&format!("to check {them}, {first}run:"));
                term.command(command);
            }
            None => term.detail(&format!(
                "to check {them}, {first}run this restore again {}",
                match plans.wanted {
                    NetworkCheck::Wanted => "with --force",
                    NetworkCheck::Declined => "with --force and without --no-sync",
                }
            )),
        }
        if fetched.get_rad.is_none() && fetched.stopped.is_none() {
            term.detail(&format!("if a node still gives no answer, {README}"));
        }
    }
    if !settled.is_empty() {
        let them = which(&settled);
        term.detail(&format!(
            "running this restore again changes nothing for {them}"
        ));
        term.detail(&format!("to check {them}, {README}"));
    }
    if unchecked
        .iter()
        .any(|rid| !fetched.unasked_about(rid).is_empty())
    {
        term.detail("a node that was not asked may have newer work of yours");
    }
}

fn it_or_them(n: usize) -> &'static str {
    if n == 1 { "it" } else { "them" }
}

/// Why the config named no node to ask about a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unasked {
    SharedWithNobody,
    NobodyAllowed,
    /// Any node may hear of it, and the config names none
    NobodyNamed,
    UnknownVisibility,
}

fn why_unasked(names: &Names, rid: &str) -> Unasked {
    let manifest = names.manifest;
    match manifest.repos.iter().find(|repo| repo.rid == rid) {
        Some(repo) if repo.is_private() => {
            let own = manifest.identity.did.as_str();
            let mut others = repo.delegates.iter().chain(&repo.allowed);
            match others.any(|did| did != own) || repo.has_another_holder() {
                true => Unasked::NobodyAllowed,
                false => Unasked::SharedWithNobody,
            }
        }
        Some(repo) if repo.is_public() => Unasked::NobodyNamed,
        _ => Unasked::UnknownVisibility,
    }
}

#[cfg(test)]
mod tests {
    /// A rerun would otherwise say each time that the home's policies differ, and keep a copy.
    #[test]
    fn a_blocked_node_and_repository_match_the_archive_after_a_replay() {
        let policies = |scope: &str, alias: Option<&str>| super::Policies {
            seeding: vec![crate::db::SeedingPolicy {
                rid: "rad:zone".into(),
                scope: scope.into(),
                policy: "block".into(),
            }],
            following: vec![crate::db::FollowingPolicy {
                nid: "z6Mk".into(),
                alias: alias.map(Into::into),
                policy: "block".into(),
            }],
        };
        let (archived, replayed) = (policies("all", Some("mallory")), policies("followed", None));
        assert_eq!(super::as_replayed(&archived), super::as_replayed(&replayed));
        let mut allowed = archived.clone();
        allowed.seeding[0].policy = "allow".into();
        assert_ne!(super::as_replayed(&archived), super::as_replayed(&allowed));
    }

    /// Both spellings of the identity must be the archive's key, because the signed refs are
    /// looked up under the node id and a wrong one compares nothing at exit 0.
    #[test]
    fn a_manifest_whose_node_id_is_not_its_key_is_refused_like_a_wrong_did() {
        const DID: &str = "did:key:z6MkjDYUKMUeY58Vtr8dGJrHRvnTfjKWVGCBYJDVTHXsXzm5";
        const NODE_ID: &str = "z6MkjDYUKMUeY58Vtr8dGJrHRvnTfjKWVGCBYJDVTHXsXzm5";
        const SOMEBODY_ELSE: &str = "z6MktaNvN1tjt7bWaP9WNaKUnfLNqk7oYGjPGyMbcHDW2i8x";

        assert!(describes_this_key(DID, DID, NODE_ID).is_ok());
        assert!(describes_this_key(DID, DID, SOMEBODY_ELSE).is_err());
        assert!(describes_this_key(DID, &format!("did:key:{SOMEBODY_ELSE}"), NODE_ID).is_err());
        // A node id that is the DID over again, not the bare key
        assert!(describes_this_key(DID, DID, DID).is_err());
    }

    use super::*;

    #[test]
    fn a_restore_with_anything_left_to_do_neither_exits_0_nor_opens_with_a_check_mark() {
        for bits in 0..32_u8 {
            let has = |bit: u8| bits & (1 << bit) != 0;
            let restored = Restored {
                dropped: has(0).then(|| "rad:zA".to_string()).into_iter().collect(),
                ..Restored::default()
            };
            let mut verdict = Verdict::of(&restored);
            verdict.split.extend(has(1).then_some("rad:zB"));
            verdict.ahead.extend(has(2).then_some("rad:zC"));
            let lost = match has(3) {
                true => PoliciesLost::Unknown,
                false => PoliciesLost::These(Vec::new()),
            };
            let outcome = Outcome::of(&restored, &verdict, NetworkCheck::Wanted, &lost, !has(4));

            let is_clean = bits == 0;
            assert_eq!(outcome.mark() == Mark::Ok, is_clean, "{outcome:?}");
            let exit = format!("{:?}", outcome.exit_code());
            let expected = match is_clean {
                true => std::process::ExitCode::SUCCESS,
                false => std::process::ExitCode::from(EXIT_CHECKS_FAILED),
            };
            assert_eq!(exit, format!("{expected:?}"), "{outcome:?}");
        }
    }

    /// All three answers about the object check, on a machine that can only see one.
    ///
    /// A git that checks gets no word. "Did not check" is a fact about this git and names the
    /// fixing version, and "could not be read" is a fact about the reader and names none.
    #[test]
    fn only_the_git_that_checks_a_bundle_passes_without_a_word_about_it() {
        assert_eq!(bundle_check_notice(Some(true)), None);

        let (warning, detail) =
            bundle_check_notice(Some(false)).expect("a git that does not check says so");
        assert!(
            warning.contains("cannot check the archived repositories"),
            "{warning}"
        );
        let detail = detail.expect("the version that would fix it is named");
        assert!(
            detail.contains(&format!(
                "{}.{}",
                crate::git::FSCK_ON_A_BUNDLE_SINCE.0,
                crate::git::FSCK_ON_A_BUNDLE_SINCE.1
            )),
            "{detail}"
        );

        let (unknown, detail) =
            bundle_check_notice(None).expect("a version that could not be read says so");
        assert!(unknown.contains("could not be read"), "{unknown}");
        assert!(!unknown.contains("does not check"), "{unknown}");
        assert_eq!(
            detail, None,
            "nothing to advise: which git ran is not known"
        );
    }

    /// What `git config --list -z` prints for these settings, which is what the reader reads.
    fn listing(settings: &[(&str, &str)]) -> String {
        settings
            .iter()
            .map(|(name, value)| format!("{name}\n{value}\0"))
            .collect()
    }

    #[test]
    fn a_repository_config_out_of_an_archive_gives_up_everything_git_decides_here() {
        // The five settings `rad` leaves in `storage/<rid>/config`. The three under `[core]`
        // describe this disk, so the archive's values are dropped without a word.
        let real = listing(&[
            ("core.repositoryformatversion", "0"),
            ("core.filemode", "true"),
            ("core.bare", "true"),
            ("user.name", "maninak"),
            ("user.email", "maninak@z6MkvAFB"),
        ]);
        let allowed = allowed_config(&real);
        assert_eq!(
            allowed.kept,
            vec![
                ("user.name".to_string(), "maninak".to_string()),
                ("user.email".to_string(), "maninak@z6MkvAFB".to_string()),
            ]
        );
        // An honest archive includes exactly these, so a warning here would fire on every
        // repository of every recovery
        assert!(allowed.dropped.is_empty(), "{:?}", allowed.dropped);
    }

    #[test]
    fn a_repository_config_cannot_carry_a_setting_git_would_run() {
        // Each of these makes git run a command on an ordinary operation. They are spelled as
        // git lists them, lowercased and with subsections.
        let hostile = listing(&[
            ("core.fsmonitor", "/tmp/pwn"),
            ("core.pager", "/tmp/pwn"),
            ("core.sshcommand", "/tmp/pwn"),
            ("remote.rad.url", "ext::sh -c /tmp/pwn"),
            ("alias.st", "!/tmp/pwn"),
            ("include.path", "/tmp/pwn.config"),
            ("user.name", "kept"),
        ]);
        let allowed = allowed_config(&hostile);
        assert_eq!(
            allowed.kept,
            vec![("user.name".to_string(), "kept".to_string())]
        );
        // Named, so the warning says what was left out
        assert_eq!(
            allowed.dropped,
            vec![
                "alias.st",
                "core.fsmonitor",
                "core.pager",
                "core.sshcommand",
                "include.path",
                "remote.rad.url",
            ]
        );
    }

    #[test]
    fn a_setting_with_no_value_is_left_out_rather_than_read_as_an_empty_one() {
        // `[user] name` with no value, which git lists as a name alone and reads as true.
        // Written back as an empty string, it would name nobody and read as false.
        let odd = "user.name\0user.email\nkept\0";
        let allowed = allowed_config(odd);
        assert_eq!(
            allowed.kept,
            vec![("user.email".to_string(), "kept".to_string())]
        );
        assert_eq!(allowed.dropped, vec!["user.name"]);
    }

    #[test]
    fn a_second_displaced_key_does_not_take_the_note_describing_the_first() {
        // Both retirements sit in one directory, and the reader needs to tell them apart
        let first = "the key at keys/radicle is now radicle.retired.\n";
        let second = "the key at keys/radicle is now radicle.retired.2.\n";
        let both = appended(&appended("", first), second);
        assert!(both.contains("radicle.retired.\n"), "{both}");
        assert!(both.contains("radicle.retired.2.\n"), "{both}");
        assert!(
            both.starts_with(first),
            "the older note comes first: {both}"
        );
        assert_eq!(appended("", first), first);
    }

    #[test]
    #[cfg(unix)]
    fn a_private_copy_lands_with_owner_only_permissions() {
        use crate::container::MODE_SECRET;
        use std::os::unix::fs::PermissionsExt;

        let scratch = crate::key::tests::TestScratch::create("restore-owner-only");

        let source = scratch.path_of("source");
        std::fs::write(&source, b"key material").expect("source is writable");
        let target = scratch.path_of("target");
        copy_secret(&source, &target).expect("copy succeeds");

        assert_eq!(
            std::fs::read(&target).expect("target exists"),
            b"key material"
        );
        let mode = std::fs::metadata(&target)
            .expect("target exists")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, MODE_SECRET);
    }

    #[test]
    fn an_installed_database_takes_no_journal_from_the_home_it_overwrites() {
        let scratch = crate::key::tests::TestScratch::create("restore-stale-journal");
        let archived = scratch.path_of("archived.db");
        std::fs::write(&archived, b"archived").expect("source is writable");
        let db = scratch.path_of("node.db");
        std::fs::write(&db, b"overwritten").expect("old database is writable");
        std::fs::write(scratch.path_of("node.db-journal"), b"stale").expect("journal is writable");
        std::fs::write(scratch.path_of("node.db-wal"), b"stale").expect("log is writable");
        std::fs::write(scratch.path_of("node.db-shm"), b"stale").expect("index is writable");

        install_database(&archived, &db).expect("install succeeds");

        assert_eq!(std::fs::read(&db).expect("database exists"), b"archived");
        assert!(!scratch.path_of("node.db-journal").exists());
        assert!(!scratch.path_of("node.db-wal").exists());
        assert!(!scratch.path_of("node.db-shm").exists());
    }
}
