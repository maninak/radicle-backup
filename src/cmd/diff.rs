//! Reports what changed since the last archive, read from the state record with no passphrase.

use std::collections::BTreeSet;

use crate::cmd::{Ctx, rad_backup_command};
use crate::db;
use crate::error::{EXIT_CHECKS_FAILED, Error, Result};
use crate::git::Git;
use crate::inventory;
use crate::key::Identity;
use crate::manifest::RepoSelection;
use crate::rad::Rad;
use crate::state;
use crate::term;

/// The repository selection to list now, matching the one the archive recorded.
///
/// A selection this version does not know reads as `all`, because describing too much makes a
/// repository look newly added, and too little makes one look lost.
fn comparison_selection(recorded: &str) -> RepoSelection {
    // Listing fewer repositories than the archive described reports the rest as gone every run
    match RepoSelection::from_word(recorded) {
        RepoSelection::Unknown => RepoSelection::All,
        known => known,
    }
}

/// What one set of ids gained and lost since the last archive, each list sorted.
#[derive(Debug, serde::Serialize)]
struct SetChange<'a> {
    added: Vec<&'a str>,
    removed: Vec<&'a str>,
}

impl<'a> SetChange<'a> {
    fn between(then: &'a BTreeSet<String>, now: &'a BTreeSet<String>) -> Self {
        Self {
            added: now.difference(then).map(String::as_str).collect(),
            removed: then.difference(now).map(String::as_str).collect(),
        }
    }

    fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

/// The changes to every policy set, compared by id. Equal counts are not enough, because
/// seeding one repository and unseeding another leaves them equal.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyChanges<'a> {
    seeded: SetChange<'a>,
    followed: SetChange<'a>,
    blocked_repos: SetChange<'a>,
    blocked_peers: SetChange<'a>,
}

impl<'a> PolicyChanges<'a> {
    fn between(then: &'a state::PolicySets, now: &'a state::PolicySets) -> Self {
        Self {
            seeded: SetChange::between(&then.seeded, &now.seeded),
            followed: SetChange::between(&then.followed, &now.followed),
            blocked_repos: SetChange::between(&then.blocked_repos, &now.blocked_repos),
            blocked_peers: SetChange::between(&then.blocked_peers, &now.blocked_peers),
        }
    }

    fn is_empty(&self) -> bool {
        self.seeded.is_empty()
            && self.followed.is_empty()
            && self.blocked_repos.is_empty()
            && self.blocked_peers.is_empty()
    }
}

/// Prints a set's changes, such as "2 repositories newly seeded", each over its names.
fn say_set_change(
    term: &term::Term,
    change: &SetChange,
    (singular, plural): (&str, &str),
    verb: &str,
    name: &dyn Fn(&str) -> String,
) {
    for (ids, how) in [(&change.added, "newly"), (&change.removed, "no longer")] {
        if ids.is_empty() {
            continue;
        }
        let count = term::count(ids.len(), singular, plural);
        term.warn(&format!("{count} {how} {verb}"));
        for id in ids {
            term.detail(&name(id));
        }
    }
}

pub fn run(ctx: &Ctx) -> Result<std::process::ExitCode> {
    ctx.home.require_identity()?;
    let identity = Identity::read(ctx.home.public_key())?;
    let node_id = identity.node_id();

    let stored = state::read(&identity.did())?;
    if let Some(complaint) = stored.complaint() {
        ctx.term.warn(&complaint);
    }
    let Some(record) = stored.record() else {
        let why = match stored {
            state::Stored::Unreadable { .. } => "the record of the last archive is unreadable",
            state::Stored::Absent | state::Stored::Record(_) => {
                "there is no archive of this identity to compare against"
            }
        };
        return Err(Error::refused(
            why,
            format!("take one with `{}`", rad_backup_command(ctx, "")),
        ));
    };

    let git = Git::new();
    let rad = Rad::new(ctx.home.path());
    let rad = rad.is_available().then_some(rad);
    if rad.is_none() {
        ctx.term.warn(&format!(
            "{}. `diff` may report some of your repositories as changed or gone when they are not.",
            crate::exec::rad_missing(crate::exec::rad_override_from_env().as_deref())
        ));
    }
    let policies = db::read_policies(&ctx.home.policies_db())?;
    let routing = db::read_routing_counts(&ctx.home.node_db(), &node_id)?;
    let inventory = inventory::collect(
        &ctx.home,
        &git,
        rad.as_ref(),
        comparison_selection(&record.repo_selection),
        inventory::Purpose::Inspection,
        &node_id,
        &policies,
        &routing,
    )?;

    let rids_now: BTreeSet<String> = inventory
        .records
        .iter()
        .map(|repo| repo.rid.clone())
        .collect();
    let added: Vec<&String> = rids_now.difference(&record.described).collect();
    let removed: Vec<&String> = record.described.difference(&rids_now).collect();

    // A repository has moved on when this peer's signed refs point somewhere new, which can
    // cost work. A new repository has no archived signed refs, so the first filter keeps it
    // from being listed a second time as moved.
    let moved: Vec<&crate::manifest::RepoRecord> = inventory
        .records
        .iter()
        .filter(|repo| record.described.contains(&repo.rid))
        .filter(|repo| record.predates_work_in(repo, &node_id))
        .collect();
    // The JSON report lists moved repositories by rid, and the terminal lines by name
    let moved_rids: Vec<&String> = moved.iter().map(|repo| &repo.rid).collect();
    let moved_names: Vec<_> = moved.iter().map(|repo| repo.display_name()).collect();

    let policies_now = state::PolicySets::of(&policies);
    let policy_changes = record
        .policies
        .as_ref()
        .map(|then| PolicyChanges::between(then, &policies_now));
    let policy_drift = match &policy_changes {
        Some(changes) => !changes.is_empty(),
        // A record that predates the sets has only counts, which miss a swap of one repository
        // for another
        None => {
            policies_now.seeded.len() != record.seeded
                || policies_now.followed.len() != record.followed
        }
    };
    let drifted =
        !added.is_empty() || !removed.is_empty() || !moved_names.is_empty() || policy_drift;

    // Nothing changed is no comfort when the archive itself falls short. A run that lost a
    // repository, or one with `--repos none`, leaves private work on this disk alone.
    let not_archived: Vec<&crate::manifest::RepoRecord> = inventory
        .private()
        .filter(|repo| record.described.contains(&repo.rid) && !record.carries(&repo.rid))
        .collect();
    let file = record.file();
    let is_sound =
        not_archived.is_empty() && !record.is_incomplete && file == state::ArchiveFile::NoFaultSeen;

    if ctx.global.json {
        // Every repository list here is by rid, because a consumer cannot look anything up by
        // name
        ctx.term.print_json(&serde_json::json!({
            "since": record.created,
            "archive": record.archive,
            "changed": drifted,
            "privateRepositoriesNotArchived":
                not_archived.iter().map(|repo| &repo.rid).collect::<Vec<_>>(),
            "repositoriesAdded": added,
            "repositoriesGone": removed,
            "repositoriesMoved": moved_rids,
            "policiesChanged": policy_drift,
            // `null` when the record predates the sets, and `policiesChanged` compared counts
            "policies": policy_changes,
        }))?;
    } else {
        let term = &ctx.term;
        let age = record
            .age_in_days(jiff::Timestamp::now())
            .map(term::days_ago)
            .unwrap_or_else(|| record.created.clone());
        term.headline(&format!("since the {} archive, taken {age}", record.tier));
        term.blank();

        match &file {
            state::ArchiveFile::Gone => term.warn(&format!(
                "that archive is not there now: {}",
                record.archive.as_deref().unwrap_or_default()
            )),
            state::ArchiveFile::Unreachable(why) => term.warn(&format!(
                "that archive could not be looked at: {}: {why}",
                record.archive.as_deref().unwrap_or_default()
            )),
            state::ArchiveFile::Resized { .. } => term.warn(&format!(
                "that archive is not the size it was written with, so it may be damaged: {}",
                record.archive.as_deref().unwrap_or_default()
            )),
            state::ArchiveFile::NoFaultSeen => {}
        }
        if !not_archived.is_empty() {
            term.warn(&format!(
                "{} not in that archive",
                term::count(
                    not_archived.len(),
                    "private repository is",
                    "private repositories are"
                )
            ));
            for repo in &not_archived {
                term.detail(&repo.display_name());
            }
        } else if record.is_incomplete {
            term.warn("that archive lacks a repository it was meant to have");
        }
        if !drifted {
            match policy_changes {
                Some(_) => term.ok("nothing has changed"),
                None => term.ok("no repository has changed"),
            }
        }
        if !added.is_empty() {
            term.warn(&term::count(
                added.len(),
                "new repository",
                "new repositories",
            ));
            for rid in &added {
                // A person cannot recognise a rid, so a new repository prints by name. A gone
                // repository is not in the inventory, so it has no name and is only counted.
                term.detail(&inventory.display_name(rid));
            }
        }
        if !moved_names.is_empty() {
            term.warn(&format!(
                "{} with new work of yours",
                term::count(moved_names.len(), "repository", "repositories")
            ));
            for name in &moved_names {
                term.detail(name);
            }
        }
        if !removed.is_empty() {
            term.step(&format!(
                "{} no longer on this machine",
                term::count(removed.len(), "repository", "repositories")
            ));
        }
        let repo_name = |rid: &str| inventory.display_name(rid);
        // A peer prints with its local alias beside its id, because an id alone means nothing
        let peer_name = |nid: &str| {
            let alias = policies
                .following
                .iter()
                .find(|policy| policy.nid == nid)
                .and_then(|policy| policy.alias.as_deref())
                .filter(|alias| !alias.is_empty());
            match alias {
                Some(alias) => format!("{} ({nid})", term::visible(alias)),
                None => nid.to_string(),
            }
        };
        const REPOS: (&str, &str) = ("repository", "repositories");
        const PEERS: (&str, &str) = ("peer", "peers");
        match &policy_changes {
            Some(changes) => {
                say_set_change(term, &changes.seeded, REPOS, "seeded", &repo_name);
                say_set_change(term, &changes.followed, PEERS, "followed", &peer_name);
                say_set_change(term, &changes.blocked_repos, REPOS, "blocked", &repo_name);
                say_set_change(term, &changes.blocked_peers, PEERS, "blocked", &peer_name);
            }
            None => {
                if policies_now.seeded.len() != record.seeded {
                    term.warn(&format!(
                        "{} seeded now, {} at the last archive",
                        term::count(policies_now.seeded.len(), REPOS.0, REPOS.1),
                        record.seeded
                    ));
                }
                if policies_now.followed.len() != record.followed {
                    term.warn(&format!(
                        "{} followed now, {} at the last archive",
                        term::count(policies_now.followed.len(), PEERS.0, PEERS.1),
                        record.followed
                    ));
                }
                if record.seeded + record.followed > 0 {
                    term.hint(&format!(
                        "the last archive only counted your policies. After your next backup, \
                         `{}` names each change.",
                        rad_backup_command(ctx, "diff")
                    ));
                }
            }
        }
        if drifted || !is_sound {
            term.blank();
            term.detail(&format!(
                "take a fresh archive: {}",
                rad_backup_command(ctx, "")
            ));
        }
    }

    Ok(if drifted || !is_sound {
        std::process::ExitCode::from(EXIT_CHECKS_FAILED)
    } else {
        std::process::ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_comparison_describes_what_the_archive_it_compares_against_described() {
        // An archive taken with `--repos all` describes repositories this peer does not own,
        // and a comparison blind to them reports every one as gone
        assert_eq!(comparison_selection("all"), RepoSelection::All);
        assert_eq!(comparison_selection("seeded"), RepoSelection::Seeded);
        assert_eq!(comparison_selection("mine"), RepoSelection::Mine);
        assert_eq!(comparison_selection("private"), RepoSelection::Private);
        assert_eq!(comparison_selection("none"), RepoSelection::None);
    }

    #[test]
    fn a_selection_this_version_cannot_read_describes_everything_rather_than_nothing() {
        // A repository that looks newly added is a curiosity. One that looks lost sends
        // somebody hunting for a backup they already have.
        assert_eq!(comparison_selection("some-later-word"), RepoSelection::All);
        assert_eq!(comparison_selection(""), RepoSelection::All);
    }
}
