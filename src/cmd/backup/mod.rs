//! Creating an archive, with every cheap failure checked before a byte is written.

use std::collections::BTreeSet;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use crate::archives::{self, Fate, Missing, Settings, sidecar_path};
use crate::cli::Create;
use crate::cmd::{Ctx, Scratch, fill, rfc3339_stamp};
use crate::container::{COMPRESSION_LEVEL, MODE_DOC, MODE_SECRET, Writer};
use crate::crypt::{self, Encryption};
use crate::db;
use crate::error::{Error, Result};
use crate::git::{self, Git};
use crate::instructions;
use crate::inventory::{self, Inventory};
use crate::key::{Identity, SecretKey};
use crate::manifest::{
    self, IdentityInfo, Manifest, NodeInfo, PolicySummary, RepoSelection, SourceInfo, Tier,
    ToolInfo,
};
use crate::move_code::{MOVE_CODE_WORK_FACTOR, MoveCode};
use crate::rad::Rad;
use crate::state;
use crate::term::{self, Mark};

mod destination;
mod node;

pub(crate) use destination::names_an_archive;
use destination::{Destination, prepare};
use node::quiesce;

const SIDECAR: &str = include_str!("../../../assets/sidecar.txt");

/// What a run produced, and whether it produced all of it.
///
/// A run that lost a repository still writes a usable archive, and `is_incomplete` turns the
/// loss into exit 3, which an unattended timer can see.
pub struct Outcome {
    pub path: Option<PathBuf>,
    pub is_incomplete: bool,
    /// Whether the node `--stop-node` stopped is still down, which is exit 3 too.
    pub is_node_left_down: bool,
    /// What a move's archive would leave for `doctor` and `diff`, unwritten. A move records it
    /// only once it keeps the archive, because a move that stops deletes it.
    pub record: Option<state::Record>,
}

/// Why an archive is being written, which decides what its manifest says about the source
/// machine's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// An ordinary backup. The key stays on this machine, and so may a node running it.
    Backup,
    /// A move. This machine's key is retired once the archive is verified, so the restored
    /// home is meant to be the only one holding the identity.
    Move,
    /// A move under `--keep-source`, where this machine keeps its key.
    ///
    /// The archive records that, so the restored home warns about the copy left behind.
    /// Recorded as a plain `Move`, it would announce a diverged identity as safe.
    MoveKeepingSource,
}

/// How the archive is locked, which a move decides for itself.
pub enum Seal<'a> {
    /// As the flags say, asking for a passphrase when one is needed, at the scrypt work factor
    /// age times on this machine, capped at 20 and fitted to free memory on Linux.
    Asked,
    /// As the flags say, at this pinned scrypt work factor.
    AskedAt(u8),
    /// With a move code this run made, at the work factor that marks one. Nothing is asked.
    MoveCode(&'a MoveCode),
}

impl Seal<'_> {
    fn work_factor(&self) -> Option<u8> {
        match self {
            Self::Asked => None,
            Self::AskedAt(work_factor) => Some(*work_factor),
            Self::MoveCode(_) => Some(MOVE_CODE_WORK_FACTOR),
        }
    }
}

impl Purpose {
    /// Whether the source machine gives up its key.
    ///
    /// The answer is written into the archive and read on another machine, to decide whether
    /// to warn that two homes hold one identity.
    fn retires_key(self) -> bool {
        match self {
            Self::Backup | Self::MoveKeepingSource => false,
            Self::Move => true,
        }
    }
}

pub fn run(ctx: &Ctx, args: &Create, purpose: Purpose, seal: Seal<'_>) -> Result<Outcome> {
    ctx.home.require_identity()?;
    let home = &ctx.home;
    let term = &ctx.term;

    let identity = Identity::read(home.public_key())?;
    let secret = SecretKey::read(home.secret_key())?;
    let node_id = identity.node_id();

    let tier: Tier = args.tier.into();
    let selection: RepoSelection = args
        .repos
        .map(Into::into)
        .unwrap_or_else(|| args.tier.default_repos());

    let git = Git::new();
    let rad = Rad::new(home.path());
    let rad = rad.is_available().then_some(rad);

    if selection != RepoSelection::None && !git.is_available() {
        return Err(Error::refused(
            "repositories were asked for, but git is not on PATH",
            "install git, or pass --repos none",
        ));
    }

    // A retention that would empty the directory is refused before anything is touched
    if let Some(keep) = args.keep {
        crate::cmd::refuse_keep_zero(keep)?;
    }

    // The passphrase is asked before the node stops, so finding it never keeps the node down.
    // A dry run writes no archive and is never asked.
    let encryption = match (args.dry_run, &seal) {
        (true, _) => None,
        (false, Seal::MoveCode(code)) => Some(Encryption::Passphrase(zeroize::Zeroizing::new(
            code.as_str().to_string(),
        ))),
        (false, Seal::Asked | Seal::AskedAt(_)) => Some(ask_encryption(ctx, args)?),
    };

    let mut node = quiesce(ctx, args, rad.as_ref(), &secret)?;

    term.step("reading your policies and repositories");
    let policies = db::read_policies(&home.policies_db())?;
    let routing = db::read_routing_counts(&home.node_db(), &node_id)?;
    let aliases = db::read_alias_book(&home.node_db())?;
    let (inventory, sight) = inventory::collect_with_sight(
        home,
        &git,
        rad.as_ref(),
        selection,
        inventory::Purpose::Archive,
        &node_id,
        &policies,
        &routing,
    )?;
    // The warnings printed at the end and kept in the archive. A warning already printed as it
    // happened goes into `said`, so the closing report does not repeat it.
    let mut warnings = inventory.warnings.clone();

    if args.dry_run {
        dry_run(ctx, &inventory, tier, selection, &warnings)?;
        // `quiesce` already ran, so a dry run with `--stop-node` did stop the node, and the
        // node must start again before returning
        node.restart();
        return Ok(Outcome {
            path: None,
            is_incomplete: false,
            is_node_left_down: node.is_left_down,
            record: None,
        });
    }

    let encryption = encryption.expect("a run that is not a dry run has returned by now");
    let now = jiff::Timestamp::now();
    // The alias is read once, so the file name and the manifest cannot disagree after an edit
    // to `config.json` between two reads
    let alias = home.read_alias()?;
    let destination = prepare(
        args,
        &identity,
        alias.as_deref(),
        &now,
        &encryption,
        std::io::stdout().is_terminal(),
        &crate::cmd::Commands::from_env(ctx),
    )?;

    let scratch = working_files(ctx.global.temp_dir.as_deref(), purpose, home.path())?;

    let mut manifest = Manifest {
        format: manifest::FORMAT_VERSION,
        tool: ToolInfo::default(),
        created: rfc3339_stamp(now),
        tier,
        repo_selection: selection,
        identity: IdentityInfo {
            did: identity.did(),
            node_id: node_id.clone(),
            alias,
            public_key: identity.to_openssh()?,
            fingerprint: identity.fingerprint(),
            key_is_encrypted: secret.protection().is_encrypted(),
        },
        source: SourceInfo {
            host: read_hostname(),
            rad_home: home.path().display().to_string(),
            rad_version: rad.as_ref().and_then(|rad| rad.version().ok()),
            git_version: git.version().ok(),
            os: std::env::consts::OS.to_string(),
            retires_key: Some(purpose.retires_key()),
        },
        node: NodeInfo {
            was_running: node.was_running,
            why_running_is_unknown: node.why_running_is_unknown.clone(),
            was_stopped_by_backup: node.was_stopped_by_backup,
        },
        entries: Vec::new(),
        repos: inventory.records.clone(),
        policies: PolicySummary {
            seeded: policies.seeded().count(),
            blocked_repos: policies.blocked_repos().count(),
            followed: policies.followed().count(),
            blocked_peers: policies.blocked_peers().count(),
        },
        warnings: Vec::new(),
    };

    let output = destination.open(term)?;
    let mut writer = Writer::create(output, &encryption, COMPRESSION_LEVEL, seal.work_factor())?;

    term.step("archiving the identity");
    writer.add_file("keys/radicle", &home.secret_key(), MODE_SECRET)?;
    writer.add_file("keys/radicle.pub", &home.public_key(), MODE_DOC)?;
    if home.config().is_file() {
        writer.add_file("config.json", &home.config(), MODE_DOC)?;
    } else {
        warnings.push(format!(
            "{} does not exist, so the archive has no node settings",
            home.config().display()
        ));
    }

    if tier != Tier::Identity {
        term.step("archiving policies, aliases and inbox state");
        writer.add_bytes(
            "policies.json",
            &serde_json::to_vec_pretty(&policies)?,
            MODE_DOC,
        )?;
        writer.add_bytes(
            "aliases.json",
            &serde_json::to_vec_pretty(&aliases)?,
            MODE_DOC,
        )?;
        snapshot_into(
            &mut writer,
            &scratch,
            &home.policies_db(),
            "node/policies.db",
        )?;
        snapshot_into(
            &mut writer,
            &scratch,
            &home.notifications_db(),
            "node/notifications.db",
        )?;
        if args.with_node_db {
            snapshot_into(&mut writer, &scratch, &home.node_db(), "node/node.db")?;
        }
    }

    let bundled =
        archive_repositories(ctx, &mut writer, &scratch, &git, &inventory, &mut manifest)?;
    let archived = bundled.archived;
    let dropped = bundled.failures.len();
    let mut said: Vec<String> = (bundled.failures.iter())
        .map(|failure| failure.noted.clone())
        .collect();

    writer.add_bytes(
        manifest::RESTORE_DOC_ENTRY,
        instructions::restore_doc(&manifest).as_bytes(),
        MODE_DOC,
    )?;
    writer.add_bytes(
        manifest::RESTORE_SCRIPT_ENTRY,
        instructions::RESTORE_SCRIPT.as_bytes(),
        instructions::SCRIPT_MODE,
    )?;

    // A count recorded as zero because its table was renamed would mislead a restore, so the
    // manifest carries the warning for whoever reads the archive
    for drift in crate::db::drain_schema_drift() {
        let warning = crate::db::schema_drift_warning(&drift);
        ctx.term.warn(&warning);
        said.push(warning);
    }

    manifest.warnings = warnings.iter().chain(&said).cloned().collect();
    writer.finish(&mut manifest)?;
    // A move that stops deletes the archive it wrote, so it must never rename over a file,
    // such as a timer's backup that got the same name in the same second. The partial goes
    // with the dropped destination.
    if let (Purpose::Move | Purpose::MoveKeepingSource, Destination::File { final_path, .. }) =
        (&purpose, &destination)
        && final_path.symlink_metadata().is_ok()
    {
        return Err(Error::refused(
            format!("{} already exists", final_path.display()),
            "give a path that does not exist yet, or move that file aside",
        ));
    }
    // A private selection blind to visibility included none of them, and a timer reading only
    // the exit status must hear about it
    let is_incomplete = dropped > 0 || sight == inventory::PrivateSight::Blind;
    let path = destination.commit(&ctx.term, is_incomplete)?;
    // The note is stricter than the exit status, because a selection judged by refs alone
    // exits 0 and its archive still must not stand in for one judged in full
    let missing = match dropped > 0 || sight != inventory::PrivateSight::Seen {
        true => Missing::Repositories,
        false => Missing::Nothing,
    };

    // The archive is committed, so nothing below may fail the run. The note goes first,
    // because pruning reads it to tell which archives it may delete.
    if let Some(path) = &path
        && let Err(e) = write_sidecar(path, &manifest, &encryption, &seal, archived, missing)
    {
        ctx.term.warn(&format!(
            "the archive is written, but its note beside it is not: {e}"
        ));
        // A note an earlier archive left at this path would describe this one wrongly
        let stale = sidecar_path(path);
        if let Some(e) = crate::cmd::prune::unremoved_sidecar(&stale) {
            ctx.term
                .warn(&format!("{} could not be removed: {e}", stale.display()));
        }
    }
    node.restart();
    if let (Some(path), Some(keep)) = (&path, args.keep)
        && let Err(e) = prune(ctx, path, &manifest, keep)
    {
        ctx.term.warn(&format!(
            "the archive is written, but older ones were not pruned: {e}"
        ));
    }
    let mut record = record_of(&manifest, &policies, path.as_deref(), &node_id, &encryption);
    record.is_incomplete = is_incomplete;
    let record = match purpose {
        Purpose::Backup => {
            remember(ctx, &record);
            None
        }
        Purpose::Move | Purpose::MoveKeepingSource => Some(record),
    };

    report(
        ctx,
        &manifest,
        &inventory,
        path.as_deref(),
        &Closing {
            failures: &bundled.failures,
            unsaid: &warnings,
            opens: Opens::with(&encryption, &seal),
            is_move: matches!(purpose, Purpose::Move | Purpose::MoveKeepingSource),
            is_plain_run: args.output.is_none()
                && !args.stdout
                && !args.plaintext
                && args.recipient.is_empty()
                && args.tier != crate::cli::TierArg::Full,
            sight,
            is_node_left_down: node.is_left_down,
        },
    )?;
    Ok(Outcome {
        path,
        is_incomplete,
        is_node_left_down: node.is_left_down,
        record,
    })
}

/// The first line of a dry run, with the article and the count agreeing with what they name.
fn dry_run_headline(tier: Tier, repositories: usize) -> String {
    let article = if tier == Tier::Identity { "an" } else { "a" };
    let included = match repositories {
        0 => "no repositories".to_string(),
        n => term::count(n, "repository", "repositories"),
    };
    format!(
        "{article} {} archive, including {included}, would hold:",
        tier.as_str()
    )
}

/// Prints what a run would include, and how much, without writing anything.
///
/// The sizes are storage sizes, which over-estimate the compressed bundles. Over is the safe
/// side of "will this fit".
fn dry_run(
    ctx: &Ctx,
    inventory: &Inventory,
    tier: Tier,
    selection: RepoSelection,
    warnings: &[String],
) -> Result<()> {
    let term = &ctx.term;
    let mut total = 0;
    let mut unreadable = 0;
    let mut selected = Vec::new();
    for record in &inventory.records {
        if !inventory.selected.contains(&record.rid) {
            continue;
        }
        let (bytes, missed) = directory_size(&ctx.home.repository_path(&record.rid));
        total += bytes;
        unreadable += missed;
        selected.push((record, bytes));
    }

    // A dry run honours `--json`, because a consumer handed the human table parses it only as
    // far as the first line
    if ctx.global.json {
        let repos: Vec<serde_json::Value> = selected
            .iter()
            .map(|(record, bytes)| {
                serde_json::json!({
                    "rid": record.rid,
                    "name": record.display_name(),
                    "bytes": bytes,
                    "private": record.is_private(),
                })
            })
            .collect();
        return term.print_json(&serde_json::json!({
            "dryRun": true,
            "tier": tier.as_str(),
            "selection": selection.as_str(),
            "repos": repos,
            "bytes": total,
            "warnings": warnings,
        }));
    }

    term.headline(&dry_run_headline(tier, selected.len()));
    term.blank();

    for (record, bytes) in &selected {
        term.print(&format!(
            "  {:<40} {:>9}{}",
            record.display_name(),
            term::human_bytes(*bytes),
            if record.is_private() { "  private" } else { "" }
        ))?;
    }
    if selected.is_empty() {
        term.print(match tier {
            Tier::Identity => "  no repositories, only the identity key and its config",
            _ => "  no repositories, only the identity key, its config, policies, aliases and inbox state",
        })?;
    }
    term.blank();
    term.ok(&format!(
        "{} selected, about {} of git storage before compression",
        term::count(inventory.selected.len(), "repository", "repositories"),
        term::human_bytes(total)
    ));
    // The estimate runs high on purpose, and an unmeasured part makes it run low, so the
    // unmeasured part is printed
    if unreadable > 0 {
        term.warn(&format!(
            "{} could not be measured, so that size is a floor and not an estimate",
            term::count(unreadable, "directory or file", "directories and files")
        ));
    }
    for warning in warnings {
        term.warn(warning);
    }
    term.hint("nothing was written; drop --dry-run to take it");
    Ok(())
}

/// The bytes a directory occupies, and how many entries under it could not be read.
///
/// The walk follows no symlinks. An unreadable entry is counted, because it is what makes the
/// dry run's estimate run low.
fn directory_size(path: &Path) -> (u64, usize) {
    let Ok(entries) = std::fs::read_dir(path) else {
        return (0, 1);
    };
    let mut bytes = 0;
    let mut unreadable = 0;
    for entry in entries {
        // An entry the directory would not name is one more thing the estimate has not seen
        let Ok(entry) = entry else {
            unreadable += 1;
            continue;
        };
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => {
                let (under, missed) = directory_size(&entry.path());
                bytes += under;
                unreadable += missed;
            }
            Ok(kind) if kind.is_file() => match entry.metadata() {
                Ok(meta) => bytes += meta.len(),
                Err(_) => unreadable += 1,
            },
            // A symlink, a socket or a fifo, which the archive does not include either
            Ok(_) => {}
            Err(_) => unreadable += 1,
        }
    }
    (bytes, unreadable)
}

fn record_of(
    manifest: &Manifest,
    policies: &db::Policies,
    path: Option<&Path>,
    node_id: &str,
    encryption: &Encryption,
) -> state::Record {
    let mut record =
        state::Record::from_manifest(manifest, path, node_id, encryption.is_encrypted());
    record.policies = Some(state::PolicySets::of(policies));
    record
}

/// Records what was written, for `doctor` and `diff` to read later.
///
/// A failed state write prints a warning and never fails a run whose archive is written.
pub fn remember(ctx: &Ctx, record: &state::Record) {
    if let Err(e) = state::write(record) {
        ctx.term.warn(&format!(
            "the archive is written, but this tool could not remember it: {e}"
        ));
    }
}

fn ask_encryption(ctx: &Ctx, args: &Create) -> Result<Encryption> {
    if args.plaintext {
        ctx.term
            .warn("--plaintext: this archive will hold your private key unencrypted");
        return Ok(Encryption::Plaintext);
    }
    if !args.recipient.is_empty() {
        return Ok(Encryption::Recipients(args.recipient.clone()));
    }
    let passphrase = crypt::read_passphrase(
        crypt::Protects::Archive,
        ctx.global.passphrase_file.as_deref(),
        "Passphrase for the archive: ",
        crypt::Purpose::Sealing,
        ctx.term.is_interactive(),
    )?;
    Ok(Encryption::Passphrase(passphrase))
}
/// Takes a consistent copy of a database, then archives that copy.
fn snapshot_into(writer: &mut Writer, scratch: &Scratch, source: &Path, entry: &str) -> Result<()> {
    if !source.is_file() {
        return Ok(());
    }
    let name = source
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "database.db".to_string());
    let copy = scratch.path_of(&name);
    db::snapshot(source, &copy).map_err(|e| scratch.named_if_full(e))?;
    writer.add_file(entry, &copy, MODE_SECRET)?;
    std::fs::remove_file(&copy).map_err(|e| Error::io(&copy, e))?;
    Ok(())
}

/// How many repositories reached the archive, and each selected one that did not.
struct Bundled {
    archived: usize,
    failures: Vec<Failure>,
}

/// A selected repository that is not in the archive, and why.
struct Failure {
    rid: String,
    /// The line the manifest keeps, which names the repository on its own.
    noted: String,
    why: Error,
}

/// Bundles each selected repository and records what went in.
fn archive_repositories(
    ctx: &Ctx,
    writer: &mut Writer,
    scratch: &Scratch,
    git: &Git,
    inventory: &Inventory,
    manifest: &mut Manifest,
) -> Result<Bundled> {
    if inventory.selected.is_empty() {
        return Ok(Bundled {
            archived: 0,
            failures: Vec::new(),
        });
    }
    ctx.term.step(&format!(
        "bundling {}",
        crate::term::count(inventory.selected.len(), "repository", "repositories")
    ));

    let mut archived = 0;
    let mut failures = Vec::new();
    let width = term::column_of(
        inventory
            .records
            .iter()
            .filter(|record| inventory.selected.contains(&record.rid))
            .map(|record| record.display_name()),
    );
    // The index keeps each bundle's lookup cheap, because a seed carries thousands of
    // repositories
    let by_rid: std::collections::BTreeMap<String, usize> = manifest
        .repos
        .iter()
        .enumerate()
        .map(|(at, record)| (record.rid.clone(), at))
        .collect();

    for rid in &inventory.selected {
        let repo_path = ctx.home.repository_path(rid);
        let bundle = scratch.path_of("repository.bundle");
        // One broken repository must not cost the user every other one. Its failure is
        // printed, carried into the manifest and reflected in the exit code.
        if let Err(why) = git.bundle(&repo_path, &bundle) {
            let noted = format!("{rid} could not be bundled: {why}");
            let why = scratch.named_if_full(why);
            let name = inventory.display_name(rid);
            // A `--json` run prints no closing report, so it says everything here
            match ctx.global.json {
                true => {
                    ctx.term.fail(&format!("{name}: {why}"));
                }
                false => (ctx.term).row(Mark::Fail, &name, width, "could not be bundled"),
            }
            failures.push(Failure {
                rid: rid.clone(),
                noted,
                why,
            });
            let _ = std::fs::remove_file(&bundle);
            continue;
        }

        let entry = git::bundle_entry(rid);
        let stored = writer.add_file(&entry, &bundle, MODE_SECRET)?;
        std::fs::remove_file(&bundle).map_err(|e| Error::io(&bundle, e))?;

        let config = repo_path.join("config");
        if config.is_file() {
            writer.add_file(&git::config_entry(rid), &config, MODE_DOC)?;
        }

        if let Some(record) = by_rid.get(rid).and_then(|at| manifest.repos.get_mut(*at)) {
            record.bundle = Some(stored);
        }
        archived += 1;
    }

    if ctx.global.json && !failures.is_empty() {
        ctx.term.warn(&format!(
            "{} of {} could not be bundled and {} NOT in this archive",
            failures.len(),
            term::count(
                inventory.selected.len(),
                "selected repository",
                "selected repositories"
            ),
            term::is_or_are(failures.len())
        ));
    }
    Ok(Bundled { archived, failures })
}

/// The sidecar's shell command that opens the archive, and the paragraph saying what that
/// command will want.
///
/// `age -d` alone asks for a passphrase, which a recipient archive does not have, so each kind
/// of encryption gets the line that opens it.
fn opening_lines(encryption: &Encryption, seal: &Seal<'_>, file_name: &str) -> (String, String) {
    if let Seal::MoveCode(_) = seal {
        return (
            format!("age -d {file_name} | zstd -dc | tar -x"),
            "Each rad-backup command above asks for the move code that `rad backup move --code` \
             showed on the machine this identity moved from. On that machine, `rad backup \
             move-code` shows it again. age -d, and rad-backup 0.5.0 or older, need the code \
             typed exactly as shown, in capitals and with its dashes."
                .to_string(),
        );
    }
    match encryption {
        Encryption::Plaintext => (
            format!("zstd -dc {file_name} | tar -x"),
            "This archive is not encrypted. Whoever holds the file holds the key inside it."
                .to_string(),
        ),
        Encryption::Passphrase(_) => (
            format!("age -d {file_name} | zstd -dc | tar -x"),
            "Each rad-backup command above asks for the passphrase this archive was encrypted with."
                .to_string(),
        ),
        // KEYFILE and PASSFILE carry no angle brackets, because a pasted `<key file>` is a
        // shell redirect whose `>` truncates the archive to nothing
        Encryption::Recipients(recipients) => (
            format!("age -d -i KEYFILE {file_name} | zstd -dc | tar -x"),
            format!(
                "Each rad-backup command above needs --identity KEYFILE, naming the private \
                 half of one of the keys this archive was encrypted to:\n\n{}\n\nAdd \
                 --identity-passphrase-file \
                 PASSFILE when that key has a passphrase of its own, which is a different \
                 secret from an archive passphrase.",
                recipients
                    .iter()
                    .map(|recipient| format!("    {recipient}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            ),
        ),
    }
}

fn write_sidecar(
    archive: &Path,
    manifest: &Manifest,
    encryption: &Encryption,
    seal: &Seal<'_>,
    archived: usize,
    missing: Missing,
) -> Result<()> {
    let settings = Settings::new(manifest.tier.as_str(), manifest.repo_selection.as_str());
    let file_name = archive
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (manual, opening) = opening_lines(encryption, seal, &file_name);
    let summary = format!(
        "the {} tier: {} entries, {}, {}",
        manifest.tier.as_str(),
        manifest.entries.len(),
        term::count(archived, "repository", "repositories"),
        term::human_bytes(manifest.total_bytes())
    );
    let text = fill(
        SIDECAR,
        &[
            ("FILE", &file_name),
            (
                "ALIAS",
                manifest.identity.alias.as_deref().unwrap_or("unnamed"),
            ),
            ("DID", &manifest.identity.did),
            ("CREATED", &manifest.created),
            ("SUMMARY", &summary),
            (
                "ENCRYPTION",
                match seal {
                    Seal::MoveCode(_) => "move code",
                    Seal::Asked | Seal::AskedAt(_) => encryption.label(),
                },
            ),
            ("SETTINGS", settings.note_value()),
            ("MISSING_REPOS", missing.note_value()),
            ("OPENING", &opening),
            ("MANUAL", &manual),
        ],
    );
    // The note is staged and renamed over its path, because writing through a symlink planted
    // at its name truncates the target. The note is owner-only, like the archive.
    crate::perms::write_atomically(&sidecar_path(archive), text.as_bytes(), MODE_SECRET)
}

/// Deletes older archives of the same identity, keeping the newest `keep` and the newest one
/// that holds every selected repository.
///
/// The rule and the listing are `rad backup prune`'s, so a retention means the same thing
/// whichever command enforces it.
fn prune(ctx: &Ctx, current: &Path, manifest: &Manifest, keep: usize) -> Result<()> {
    let Some(directory) = current.parent() else {
        return Ok(());
    };
    let present = archives::in_dir(directory, &manifest.identity.node_id)?;
    let (completeness, unreadable) = archives::completeness(&present);
    for e in &unreadable {
        ctx.term.warn(&format!(
            "could not read {e}. rad-backup cannot tell whether the archive beside that note \
             is missing repositories"
        ));
    }
    let fates = archives::fates(&present, &completeness, keep, jiff::Timestamp::now());
    for (archive, fate) in present.iter().zip(fates) {
        if archive.path == current || fate == Fate::Kept {
            continue;
        }
        if fate == Fate::Undated {
            ctx.term.step(&archives::kept_undated(archive));
            continue;
        }
        if fate == Fate::Spared {
            ctx.term.step(&format!(
                "kept the older archive {}. No newer archive is known to have everything it \
                 may have",
                archive.name()
            ));
            continue;
        }
        std::fs::remove_file(&archive.path).map_err(|e| Error::io(&archive.path, e))?;
        ctx.term
            .step(&format!("removed the older archive {}", archive.name()));
        // The warning follows the line naming the archive, so it reads as being about it.
        // `prune`'s own helper reports a note left standing over a deleted archive.
        let sidecar = sidecar_path(&archive.path);
        if let Some(e) = crate::cmd::prune::unremoved_sidecar(&sidecar) {
            ctx.term
                .warn(&format!("{} could not be removed: {e}", sidecar.display()));
        }
    }
    Ok(())
}

/// What opens the archive, as the report says it.
enum Opens<'a> {
    Plaintext,
    Passphrase,
    MoveCode,
    Keys(&'a [String]),
}

impl<'a> Opens<'a> {
    fn with(encryption: &'a Encryption, seal: &Seal<'_>) -> Self {
        match (encryption, seal) {
            (_, Seal::MoveCode(_)) => Self::MoveCode,
            (Encryption::Plaintext, _) => Self::Plaintext,
            (Encryption::Recipients(keys), _) => Self::Keys(keys),
            (Encryption::Passphrase(_), _) => Self::Passphrase,
        }
    }
}

/// What the closing report needs besides the archive's own manifest.
struct Closing<'a> {
    failures: &'a [Failure],
    /// The warnings no earlier line printed.
    unsaid: &'a [String],
    opens: Opens<'a>,
    is_move: bool,
    /// Whether a bare `rad backup` would write to the same place and open the same way.
    is_plain_run: bool,
    sight: inventory::PrivateSight,
    is_node_left_down: bool,
}

impl Closing<'_> {
    /// The mark and what follows the alias. Only a run that exits 0, saved all it was
    /// asked to and has no late warning gets the check mark.
    fn line(&self, archived: usize, stranded: usize) -> (Mark, String) {
        let failed = self.failures.len();
        if failed > 0 {
            let of = term::count(failed + archived, "repository", "repositories");
            (Mark::Fail, format!(" without {failed} of {of}"))
        } else if self.sight == inventory::PrivateSight::Blind {
            (Mark::Warn, " without any repository".to_string())
        } else if stranded > 0 {
            let of = term::count(stranded, "private repository", "private repositories");
            (Mark::Warn, format!(" without {of}"))
        } else if self.is_node_left_down {
            (Mark::Warn, ". Your node is still stopped".to_string())
        } else if !self.unsaid.is_empty() || self.sight != inventory::PrivateSight::Seen {
            (Mark::Warn, String::new())
        } else {
            (Mark::Ok, String::new())
        }
    }
}

fn report(
    ctx: &Ctx,
    manifest: &Manifest,
    inventory: &Inventory,
    path: Option<&Path>,
    closing: &Closing<'_>,
) -> Result<()> {
    if ctx.global.json {
        let mut value = serde_json::to_value(manifest)?;
        if let (Some(object), Some(path)) = (value.as_object_mut(), path) {
            object.insert(
                "archive".to_string(),
                serde_json::Value::String(path.display().to_string()),
            );
        }
        return ctx.term.print_json(&value);
    }

    // A private repository left out is lost only if no peer holds it. The check reads `bundle`
    // on `manifest.repos`, because a selected repository whose bundle failed is not included.
    let carried: BTreeSet<&str> = manifest
        .repos
        .iter()
        .filter(|record| record.bundle.is_some())
        .map(|record| record.rid.as_str())
        .collect();
    // One that was asked for and failed is in the group of its own below
    let stranded = inventory
        .private()
        .filter(|record| !carried.contains(record.rid.as_str()))
        .filter(|record| !inventory.selected.contains(&record.rid))
        .filter(|record| !record.has_another_holder())
        .count();

    let term = &ctx.term;
    let alias = manifest.identity.alias.as_deref();
    let (mark, how) = closing.line(carried.len(), stranded);
    let backed_up = format!("backed up {}{how}", alias.unwrap_or("your identity"));
    term.blank();
    match path {
        Some(path) => {
            term.closing(mark, &format!("{backed_up}. The archive is at:"));
            term.path(mark, path);
        }
        None => term.closing(
            mark,
            &format!("{backed_up}. The archive went to standard output"),
        ),
    }
    term.hint(&format!(
        "identity: {} ({})",
        alias.unwrap_or("unnamed"),
        manifest.identity.did,
    ));
    report_what_was_saved(term, manifest, carried.len(), &closing.opens);

    if !closing.failures.is_empty() {
        report_failures(ctx, inventory, closing.failures, closing.is_move);
    }
    if stranded > 0 {
        term.blank();
        term.warn(&format!(
            "{} not in this archive and on no other node",
            term::count(
                stranded,
                "private repository is",
                "private repositories are"
            )
        ));
        let to_include = match stranded {
            1 => "to include it, run",
            _ => "to include them, run",
        };
        // A selection replaces the one before it, so one of seeded repositories has to widen
        // to `all`, or the next archive would lack what this one holds
        let wider = match manifest.repo_selection {
            RepoSelection::Seeded => "--repos all",
            _ => "--repos private",
        };
        if closing.is_plain_run || closing.is_move {
            term.detail(&format!("{to_include}:"));
            term.command(&crate::cmd::rad_backup_command(ctx, wider));
        } else {
            term.detail(&format!("{to_include} this again with {wider}"));
        }
    }
    if !closing.unsaid.is_empty() || !manifest.identity.key_is_encrypted {
        term.blank();
    }
    if !manifest.identity.key_is_encrypted {
        term.warn("the archived key has no passphrase of its own");
    }
    // Only what was not printed as it happened. The manifest keeps every one of them.
    for warning in closing.unsaid {
        term.warn(warning);
    }
    if let (Some(path), false) = (path, closing.is_move) {
        term.blank();
        let archive = term::shell_word(&path.display().to_string());
        if let Opens::Keys(_) = closing.opens {
            term.hint("to check the archive, run this with your private key file as KEYFILE:");
            term.passing_command(&format!("rad backup verify --identity KEYFILE {archive}"));
        } else {
            term.hint("to check the archive, run:");
            term.passing_command(&format!("rad backup verify {archive}"));
        }
    }
    Ok(())
}

/// The dim lines under the closing one, which say what the archive holds and what opens it.
fn report_what_was_saved(
    term: &term::Term,
    manifest: &Manifest,
    archived: usize,
    opens: &Opens<'_>,
) {
    let mut saved = "your key".to_string();
    if manifest.repo_selection != RepoSelection::None {
        saved.push_str(", ");
        saved.push_str(&match manifest.repo_selection {
            RepoSelection::Private => {
                term::count(archived, "private repository", "private repositories")
            }
            _ => term::count(archived, "repository", "repositories"),
        });
    }
    term.hint(&format!(
        "saved: {saved} ({})",
        term::human_bytes(manifest.total_bytes())
    ));
    // Policies show only above the identity tier, because only those tiers carry the policy
    // database
    if manifest.tier != Tier::Identity {
        term.hint(&format!(
            "policies: seed {}, follow {}",
            term::count(manifest.policies.seeded, "repository", "repositories"),
            term::count(manifest.policies.followed, "node", "nodes")
        ));
    }
    match opens {
        Opens::Plaintext => term.hint("opens without a passphrase"),
        Opens::Passphrase => term.hint("opens only with the archive passphrase"),
        Opens::MoveCode => term.hint("opens only with the move code"),
        // The keys are named here as well as in the note, because this run is the last moment
        // the user can check they still hold a matching private key
        Opens::Keys(keys) => {
            term.hint(match keys.len() {
                1 => "opens only with the private half of this key:",
                _ => "opens only with the private half of one of these keys:",
            });
            for key in *keys {
                term.hint(&format!("  {key}"));
            }
        }
    }
    term.hint(&format!(
        "settings: --tier {} --repos {}",
        manifest.tier.as_str(),
        manifest.repo_selection.as_str(),
    ));
}

/// Names every selected repository that is not in the archive, and what git said about it.
fn report_failures(ctx: &Ctx, inventory: &Inventory, failures: &[Failure], is_move: bool) {
    let term = &ctx.term;
    let names: Vec<String> = (failures.iter())
        .map(|failure| inventory.display_name(&failure.rid))
        .collect();
    let width = term::column_of(names.iter().map(String::as_str));
    term.blank();
    term.fail(&format!(
        "{} NOT in the archive:",
        term::count(failures.len(), "repository is", "repositories are")
    ));
    let mut damaged = None;
    for (failure, name) in failures.iter().zip(&names) {
        term.named_item(name, width, &failure.rid);
        match &failure.why {
            Error::Command { stderr, .. } if !stderr.is_empty() => {
                damaged = damaged.or(Some(&failure.rid));
                term.quote("git", stderr);
            }
            why => term.reason(&why.to_string()),
        }
    }
    // A move deletes this archive and says what to do next itself
    if !is_move {
        term.detail(match failures.len() {
            1 => "the repository is still on this machine. The next backup tries it again",
            _ => "the repositories are still on this machine. The next backup tries them again",
        });
    }
    if let Some(rid) = damaged {
        term.detail(match failures.len() {
            1 => "to see whether it is damaged, run:",
            _ => "to see whether one is damaged, run this with its folder, such as:",
        });
        let folder = ctx.home.repository_path(rid).display().to_string();
        term.command(&format!("git --git-dir {} fsck", term::shell_word(&folder)));
    }
}

fn read_hostname() -> Option<String> {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .or_else(|| {
            // The second is the name Windows sets
            ["HOSTNAME", "COMPUTERNAME"]
                .into_iter()
                .filter_map(|variable| std::env::var(variable).ok())
                .find(|name| !name.is_empty())
        })
        // macOS and the BSDs have neither of the two above, and `uname -n` is POSIX
        .or_else(|| {
            crate::exec::Tool::on_path("uname")
                .spoken(&["-n"])
                .ok()
                .map(|said| said.stdout)
                .filter(|name| !name.is_empty())
        })
}

/// Makes a backup's working files beside the Radicle home, on a disk that already holds the key,
/// because the archive's folder may be synced and a client could upload a bundle of a private
/// repository. A service account may not write there, so its home is the second choice.
fn working_files(temp_dir: Option<&Path>, purpose: Purpose, home: &Path) -> Result<Scratch> {
    let beside = crate::cmd::private_scratch(temp_dir, home);
    match (&beside, purpose, temp_dir) {
        (Err(_), Purpose::Backup, None) => Scratch::create(home).or(beside),
        _ => beside,
    }
}

#[cfg(test)]
mod tests {
    /// Bundles of private repositories in a synced folder leave the machine unencrypted.
    #[test]
    fn no_backup_makes_working_files_beside_its_archive() {
        let scratch = crate::key::tests::TestScratch::create("backup-working-files");
        let home = scratch.path_of("home");
        for purpose in [Purpose::Backup, Purpose::Move, Purpose::MoveKeepingSource] {
            let work = working_files(None, purpose, &home).expect("the parent is writable");
            let made = work.path_of("any");
            assert_eq!(
                made.parent().and_then(Path::parent),
                home.parent(),
                "{purpose:?}"
            );
        }
    }

    #[test]
    fn the_dry_run_headline_agrees_in_article_and_count() {
        assert_eq!(
            dry_run_headline(Tier::Identity, 0),
            "an identity archive, including no repositories, would hold:"
        );
        assert_eq!(
            dry_run_headline(Tier::State, 1),
            "a state archive, including 1 repository, would hold:"
        );
        assert_eq!(
            dry_run_headline(Tier::Full, 3),
            "a full archive, including 3 repositories, would hold:"
        );
    }

    use super::*;

    /// Spelled out per variant, so a new variant answers this on purpose.
    #[test]
    fn only_a_move_that_gives_up_the_key_says_so_in_the_archive() {
        assert!(!Purpose::Backup.retires_key());
        assert!(Purpose::Move.retires_key());
        assert!(!Purpose::MoveKeepingSource.retires_key());
    }

    /// An erroring `read_dir` iterator and an undeterminable `file_type` count in the same
    /// tally, but no fixture reaches them on Linux.
    #[cfg(unix)]
    #[test]
    fn a_directory_the_estimate_could_not_read_is_counted_rather_than_costed_off_the_total() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!("rad-backup-size-{}", std::process::id()));
        let shut = root.join("shut");
        std::fs::create_dir_all(&shut).expect("scratch directories are creatable");
        std::fs::write(root.join("kept"), vec![0u8; 512]).expect("scratch file is writable");
        std::fs::write(shut.join("hidden"), vec![0u8; 4096]).expect("scratch file is writable");

        let (open_bytes, open_misses) = directory_size(&root);
        assert_eq!(open_bytes, 512 + 4096);
        assert_eq!(open_misses, 0);

        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000))
            .expect("mode is settable");
        let (bytes, missed) = directory_size(&root);
        let walks_through_any_mode = std::fs::read_dir(&shut).is_ok();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700))
            .expect("mode is settable back");

        if !walks_through_any_mode {
            assert_eq!(
                bytes, 512,
                "the unreadable directory costs nothing to the total"
            );
            assert_eq!(missed, 1, "and is counted rather than passed over");
        } else {
            crate::perms::tests::skip_as_privileged_from_env(
                "a directory the estimate cannot read",
            );
        }

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn nothing_the_sidecar_offers_to_run_carries_a_shell_redirect() {
        let encrypted = Encryption::Passphrase(zeroize::Zeroizing::new("hunter2".to_string()));
        let keyed = Encryption::Recipients(vec![
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample backup@laptop".to_string(),
        ]);
        for encryption in [Encryption::Plaintext, encrypted, keyed] {
            let (manual, _) = opening_lines(
                &encryption,
                &Seal::Asked,
                "alice-z6MkAAA-20260901T000000Z.tar.zst",
            );
            for redirect in ['<', '>'] {
                assert!(
                    !manual.contains(redirect),
                    "{manual:?} would redirect when pasted into a shell"
                );
            }
        }
    }

    /// A `format!` whose source indentation leaks into the string prints prose followed by
    /// spaces.
    #[test]
    fn the_note_beside_the_archive_is_not_indented_by_the_source_that_wrote_it() {
        let keyed = Encryption::Recipients(vec!["ssh-ed25519 AAAAExample me@laptop".to_string()]);
        let (_, opening) = opening_lines(&keyed, &Seal::Asked, "alice.tar.zst.age");
        for line in opening.lines() {
            // The recipients themselves are indented on purpose, as a block to read down
            assert!(
                !line.starts_with("     ") && line.trim_end() == line,
                "{line:?} carries the layout of the code that built it"
            );
        }
    }
}
