//! Checks an archive's digests, and with `--deep` rebuilds it in a throwaway home.

use std::path::Path;

use crate::archives::Completeness;
use crate::cli::Verify;
use crate::cmd::Ctx;
use crate::container::Reader;
use crate::db;
use crate::error::{EXIT_CHECKS_FAILED, Error, Result};
use crate::git::Git;
use crate::key::{Identity, SecretKey};
use crate::manifest::{Manifest, RepoRecord};
use crate::term::{self, Mark};

/// A check's stable id, printed as `checkId` for scripts to match on.
///
/// Ids are frozen once released, and messages may change. An id names one thing looked at,
/// never one outcome, and never carries a count or a DID, because those vary between runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckId {
    /// Every entry's digest against the archive's own record.
    Files,
    /// The presence of the private key's entry, checked on every run. Only a deep run reads
    /// the key, under `PrivateKey`.
    PrivateKeyPresent,
    PublicKey,
    PrivateKey,
    SeedingPolicies,
    Repositories,
}

impl CheckId {
    /// The id string scripts match on. Each one is spelled out, so renaming a variant cannot
    /// change it.
    fn id(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::PrivateKeyPresent => "private-key-present",
            Self::PublicKey => "public-key",
            Self::PrivateKey => "private-key",
            Self::SeedingPolicies => "seeding-policies",
            Self::Repositories => "repositories",
        }
    }
}

/// What a verification found. It passes when `problems` is empty.
pub struct Report {
    pub manifest: Manifest,
    pub problems: Vec<String>,
    pub checks: Vec<(CheckId, String, bool)>,
    /// The archive that was checked. With no archive named, it is the newest one.
    pub archive: std::path::PathBuf,
}

impl Report {
    pub fn passed(&self) -> bool {
        self.problems.is_empty()
    }
}

pub fn run(ctx: &Ctx, args: &Verify) -> Result<std::process::ExitCode> {
    let report = check(ctx, args, None)?;
    let missing: Vec<&RepoRecord> = report.manifest.missing_repos().collect();

    if ctx.global.json {
        ctx.term.print_json(&serde_json::json!({
            "archive": report.archive.display().to_string(),
            "passed": report.passed(),
            "checks": report.checks.iter()
                .map(|(id, name, ok)| serde_json::json!({
                    "checkId": id.id(),
                    "check": name,
                    "passed": ok,
                }))
                .collect::<Vec<_>>(),
            "problems": report.problems,
            "repositoriesMissing": missing.iter().map(|repo| &repo.rid).collect::<Vec<_>>(),
            "identity": report.manifest.identity.did,
            "created": report.manifest.created,
        }))?;
    } else {
        let term = &ctx.term;
        // What every archive is checked for comes first, as without --deep
        let (always, deep): (Vec<_>, Vec<_>) = report
            .checks
            .iter()
            .partition(|(id, ..)| matches!(id, CheckId::Files | CheckId::PrivateKeyPresent));
        for (_, name, passed) in always.into_iter().chain(deep) {
            if *passed {
                term.ok(name);
            } else {
                term.fail(name);
            }
        }
        for problem in &report.problems {
            term.fail(problem);
        }
        let is_noted_incomplete = matches!(
            crate::archives::noted_completeness(&report.archive),
            Ok(Completeness::Incomplete(_))
        );
        if !missing.is_empty() {
            let names: Vec<_> = missing.iter().map(|repo| repo.display_name()).collect();
            term.warn(&format!(
                "{} missing from this archive: {}",
                term::count(names.len(), "repository is", "repositories are"),
                term::shortlist(&names)
            ));
        } else if is_noted_incomplete {
            term.warn("the note beside this archive says it may lack repositories");
        }
        term.blank();
        if report.passed() {
            let (mark, lacks) = match missing.len() {
                0 if is_noted_incomplete => (Mark::Warn, ", but may lack repositories".to_string()),
                0 => (Mark::Ok, String::new()),
                n => {
                    let lacking = term::count(n, "repository", "repositories");
                    (Mark::Warn, format!(", but lacks {lacking}"))
                }
            };
            term.closing(
                mark,
                &format!(
                    "the archive is intact{lacks}: {}, {}",
                    term::count(report.manifest.entries.len(), "file", "files"),
                    term::human_bytes(report.manifest.total_bytes())
                ),
            );
            term.path(mark, &report.archive);
            if !args.deep {
                let to_test = "to also test a restore into a temporary directory, run";
                match crate::cli::verify_deep_from_env(args, &report.archive) {
                    Some(command) => {
                        term.hint(&format!("{to_test}:"));
                        term.passing_command(&command);
                    }
                    None => term.hint(&format!("{to_test} this again with --deep")),
                }
            }
        } else {
            term.closing(
                Mark::Fail,
                &format!(
                    "the archive has {}",
                    term::count(report.problems.len(), "problem", "problems")
                ),
            );
            term.path(Mark::Fail, &report.archive);
        }
    }

    Ok(if report.passed() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(EXIT_CHECKS_FAILED)
    })
}

/// Checks an archive. `secret` is what opens it when the caller already holds that, as a move
/// holds the code it encrypted with, so nothing is asked and nothing passes through the
/// environment. Without it, the archive's passphrase is asked for as any reader asks.
pub fn check(
    ctx: &Ctx,
    args: &Verify,
    secret: Option<&zeroize::Zeroizing<String>>,
) -> Result<Report> {
    let archive = &crate::cmd::resolve_archive(ctx, args.target.archive.as_deref())?;
    let read;
    let passphrase = match secret {
        Some(secret) => Some(secret),
        None => {
            read = crate::cmd::read_archive_passphrase(ctx, archive)?;
            read.as_ref()
        }
    };

    let mut checks = Vec::new();
    let mut problems = Vec::new();

    let reader = Reader::open(archive, passphrase, &ctx.identities())?;
    let scan = if args.deep {
        let scratch = crate::cmd::private_scratch(ctx.global.temp_dir.as_deref(), ctx.home.path())?;
        let staging = scratch.path_of("home");
        let scan = reader.unpack(archive, &staging)?;
        check_unpacked_home(&staging, &scan.manifest, &mut checks, &mut problems)?;
        let holds_a_bundle = scan.manifest.repos.iter().any(|repo| repo.bundle.is_some());
        if holds_a_bundle && Git::new().fsck_reaches_a_bundle() == Some(false) {
            let (major, minor) = crate::git::FSCK_ON_A_BUNDLE_SINCE;
            ctx.term.warn(&format!(
                "this git cannot check the archived repositories for damage, so git \
                 {major}.{minor} or newer may still refuse one"
            ));
        }
        scan
    } else {
        reader.scan(archive)?
    };

    let mismatches = scan.mismatches();
    checks.push((
        CheckId::Files,
        format!("{} files in the archive are intact", scan.observed.len()),
        mismatches.is_empty(),
    ));
    problems.extend(mismatches);

    let secret_key_present = scan.observed.contains_key("keys/radicle");
    checks.push((
        CheckId::PrivateKeyPresent,
        "the private key is in the archive".to_string(),
        secret_key_present,
    ));
    if !secret_key_present {
        problems.push(
            "the private key (keys/radicle) is missing from the archive. It cannot restore your \
             identity"
                .into(),
        );
    }

    Ok(Report {
        manifest: scan.manifest,
        problems,
        checks,
        archive: archive.clone(),
    })
}

/// Why a key file did not read, without the path of the throwaway copy it was read from.
fn unreadable(e: &crate::error::Error) -> String {
    match e {
        crate::error::Error::BadKey { reason, .. } => reason.clone(),
        other => other.one_line(),
    }
}

/// Compares what the unpacked home holds with what the manifest claims.
fn check_unpacked_home(
    staging: &Path,
    manifest: &Manifest,
    checks: &mut Vec<(CheckId, String, bool)>,
    problems: &mut Vec<String>,
) -> Result<()> {
    let public_key_path = staging.join("keys/radicle.pub");
    match Identity::read(&public_key_path) {
        Ok(identity) => {
            let matches = identity.did() == manifest.identity.did;
            checks.push((
                CheckId::PublicKey,
                format!("the public key is {}", identity.did()),
                matches,
            ));
            if !matches {
                problems.push(format!(
                    "the public key in the archive is {}, but the archive's record names {}",
                    identity.did(),
                    term::visible(&manifest.identity.did)
                ));
            }
        }
        Err(e) => {
            checks.push((
                CheckId::PublicKey,
                "the public key is readable".to_string(),
                false,
            ));
            problems.push(format!(
                "the public key could not be read: {}",
                unreadable(&e)
            ));
        }
    }

    match SecretKey::read(staging.join("keys/radicle")) {
        Ok(secret) => match secret.identity() {
            Ok(identity) => {
                let matches = identity.did() == manifest.identity.did;
                checks.push((
                    CheckId::PrivateKey,
                    "the private key belongs to that identity".to_string(),
                    matches,
                ));
                if !matches {
                    problems.push(
                        "the private key in the archive does not match its public key".into(),
                    );
                }
            }
            Err(e) => {
                checks.push((
                    CheckId::PrivateKey,
                    "the private key is usable".to_string(),
                    false,
                ));
                problems.push(format!("the private key could not be used: {e}"));
            }
        },
        Err(e) => {
            checks.push((
                CheckId::PrivateKey,
                "the private key is readable".to_string(),
                false,
            ));
            problems.push(format!(
                "the private key could not be read: {}",
                unreadable(&e)
            ));
        }
    }

    let policies_db = staging.join("node/policies.db");
    if policies_db.is_file() {
        match db::read_policies(&policies_db) {
            Ok(policies) => {
                let seeded = policies.seeded().count();
                let matches = seeded == manifest.policies.seeded;
                checks.push((
                    CheckId::SeedingPolicies,
                    format!("{seeded} seeding policies can be restored"),
                    matches,
                ));
                if !matches {
                    problems.push(format!(
                        "the policy database holds {seeded} seeded repositories, but the \
                         archive's record says {}",
                        manifest.policies.seeded
                    ));
                }
            }
            Err(e) => {
                checks.push((
                    CheckId::SeedingPolicies,
                    "the policy database can be opened".to_string(),
                    false,
                ));
                problems.push(format!("the policy database could not be opened: {e}"));
            }
        }
    }

    let git = Git::new();
    let carried = manifest
        .repos
        .iter()
        .filter(|repo| repo.bundle.is_some())
        .count();
    if !git.is_available() {
        // Without git no bundle is opened, so the run reports a problem. An "intact" over
        // unopened bundles would read like a fully verified archive. No `repositories` check
        // is pushed, because a failed one reads as a broken archive.
        if carried > 0 {
            problems.push(format!(
                "git was not found, so {} in this archive could not be checked. Install git \
                 and run verify again",
                crate::term::count(carried, "repository", "repositories")
            ));
        }
        return Ok(());
    }
    let mut bundles_opened = 0;
    for repo in manifest.repos.iter().filter(|repo| repo.bundle.is_some()) {
        let bundle = staging.join(crate::git::bundle_entry(&repo.rid));
        // Restored for real, because git can list the refs of a bundle it then refuses. One at
        // a time, so the check needs room for the biggest repository and not for all of them.
        let opened = git.bundle_refs(&bundle).and_then(|refs| {
            let target = staging.join("opened");
            let restored = git
                .init_bare(&target)
                .and_then(|()| git.unbundle(&target, &bundle));
            if target.exists() {
                std::fs::remove_dir_all(&target).map_err(|e| Error::io(&target, e))?;
            }
            restored.map(|()| refs)
        });
        match opened {
            Ok(refs) if !refs.is_empty() => bundles_opened += 1,
            Ok(_) => problems.push(format!(
                "{}: the archived copy of this repository is empty",
                repo.rid
            )),
            Err(e) => problems.push(format!(
                "{}: the archived copy of this repository could not be restored: {}",
                repo.rid,
                e.one_line()
            )),
        }
    }
    checks.extend(repositories_check(bundles_opened, carried));
    Ok(())
}

/// The check over the archived repositories, passed only when every one was restored with
/// work in it.
///
/// Returns `None` when the archive includes no repository.
fn repositories_check(opened: usize, carried: usize) -> Option<(CheckId, String, bool)> {
    if carried == 0 {
        return None;
    }
    let passed = opened == carried;
    let can_be_restored = crate::term::count(
        carried,
        "archived repository can be restored",
        "archived repositories can be restored",
    );
    let said = if passed {
        can_be_restored
    } else {
        format!("{opened} of {can_be_restored}")
    };
    Some((CheckId::Repositories, said, passed))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ids are spelled a second time here, so an edit to `CheckId::id` has to be made
    /// twice to ship. A new variant needs a line here, because nothing notices one left out.
    #[test]
    fn check_ids_are_pinned_because_scripts_match_on_them() {
        let pinned = [
            (CheckId::Files, "files"),
            (CheckId::PrivateKeyPresent, "private-key-present"),
            (CheckId::PublicKey, "public-key"),
            (CheckId::PrivateKey, "private-key"),
            (CheckId::SeedingPolicies, "seeding-policies"),
            (CheckId::Repositories, "repositories"),
        ];
        for (id, spelled) in pinned {
            assert_eq!(id.id(), spelled);
        }
        let distinct: std::collections::BTreeSet<_> =
            pinned.iter().map(|(id, _)| id.id()).collect();
        assert_eq!(distinct.len(), pinned.len(), "two checks share an id");
    }

    #[test]
    fn one_repository_that_did_not_open_fails_the_repositories_check_however_many_did() {
        let passed = |opened, carried| repositories_check(opened, carried).map(|check| check.2);
        assert_eq!(passed(3, 4), Some(false));
        assert_eq!(
            passed(0, 2),
            Some(false),
            "none opening is still a failed line"
        );
        assert_eq!(passed(4, 4), Some(true));
        assert_eq!(passed(0, 0), None);
    }
}
