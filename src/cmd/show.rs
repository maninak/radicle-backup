//! Prints what an archive holds.

use crate::cli::ArchiveArg;
use crate::cmd::Ctx;
use crate::container::Reader;
use crate::error::Result;
use crate::manifest::Manifest;
use crate::term;

pub fn run(ctx: &Ctx, args: &ArchiveArg) -> Result<()> {
    let manifest = read_manifest(ctx, args)?;
    if ctx.global.json {
        return ctx.term.print_json(&serde_json::to_value(&manifest)?);
    }

    let term = &ctx.term;

    term.headline(&format!(
        "{} ({})",
        manifest.identity.alias.as_deref().unwrap_or("unnamed"),
        manifest.identity.did
    ));
    term.hint(&format!(
        "taken {} from {} on {}",
        manifest.created,
        manifest.source.rad_home,
        manifest.source.host.as_deref().unwrap_or("an unnamed host")
    ));
    term.hint(&format!(
        "written by {} {}, on {} {}",
        manifest.tool.name,
        manifest.tool.version,
        manifest.source.os,
        manifest
            .source
            .rad_version
            .as_deref()
            .unwrap_or("an unrecorded rad")
    ));
    term.blank();

    term.headline(&format!(
        "{} entries, {}",
        manifest.entries.len(),
        term::human_bytes(manifest.total_bytes())
    ));
    for entry in &manifest.entries {
        term.print(&format!(
            "{:>10}  {}",
            term::human_bytes(entry.bytes),
            entry.path
        ))?;
    }

    if !manifest.repos.is_empty() {
        term.blank();
        let carried = manifest
            .repos
            .iter()
            .filter(|repo| repo.bundle.is_some())
            .count();
        term.headline(&format!(
            "{}, {carried} included",
            term::count(manifest.repos.len(), "repository", "repositories")
        ));
        for repo in &manifest.repos {
            let marks = [
                repo.bundle.is_some().then_some("archived"),
                repo.is_private().then_some("private"),
                repo.is_delegate.then_some("delegate"),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ");
            // An unnamed repository leaves the name column empty, because the next column
            // already shows its identifier
            term.print(&format!(
                "{:<24} {:<40} {marks}",
                truncate(repo.name.as_deref().unwrap_or(""), 24),
                repo.rid
            ))?;
        }
    }

    term.blank();
    term.headline("policies");
    term.print(&format!(
        "{} seeded, {} blocked repositories, {} followed, {} blocked peers",
        manifest.policies.seeded,
        manifest.policies.blocked_repos,
        manifest.policies.followed,
        manifest.policies.blocked_peers
    ))?;

    // Archive warnings print under a heading with no `!`, because they describe the run that
    // took the archive, not a fault now
    if !manifest.warnings.is_empty() {
        term.blank();
        term.headline("noted when this archive was taken");
        for warning in &manifest.warnings {
            term.print(warning)?;
        }
    }
    Ok(())
}

/// Reads an archive end to end and returns its manifest.
pub fn read_manifest(ctx: &Ctx, args: &ArchiveArg) -> Result<Manifest> {
    // The manifest carries the digest of every entry as written, so it is the last entry and
    // even a listing reads the whole archive
    let archive = crate::cmd::resolve_archive(ctx, args.archive.as_deref())?;
    let passphrase = crate::cmd::read_archive_passphrase(ctx, &archive)?;
    let reader = Reader::open(&archive, passphrase.as_ref(), &ctx.identities())?;
    Ok(reader.scan(&archive)?.manifest)
}

fn truncate(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let kept: String = text.chars().take(width.saturating_sub(1)).collect();
    format!("{kept}…")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_names_are_cut_with_a_mark_that_says_they_were() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("a-very-long-repository-name", 10), "a-very-lo…");
    }
}
