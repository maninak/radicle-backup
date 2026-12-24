//! The `rad` commands this tool runs, reading tables only for their `rad:z` identifiers.

use std::path::Path;

use zeroize::Zeroizing;

use crate::db::Policies;
use crate::error::Result;
use crate::exec::Tool;
use crate::git::parse_version;

pub use crate::manifest::is_identifier;

/// What `rad` was able to say about one repository.
///
/// A failed call keeps its reason, because a repository whose visibility could not be read
/// looks public and the private selection would silently leave it out of the archive.
pub enum Described {
    Identity(RepoIdentity),
    Unavailable { why: String },
}

/// What `rad ls` was able to answer, keeping a failed listing apart from an empty one
pub enum Listed {
    Ids(Vec<String>),
    Unavailable { why: String },
}

/// Which repositories to ask `rad ls` about.
#[derive(Debug, Clone, Copy)]
pub enum Listing {
    /// Repositories this identity initialised or forked
    Own,
    /// Repositories marked private, which only the peers their identity document allows can
    /// fetch
    Private,
}

impl Listing {
    /// The command as it would be typed, for a message about the one that failed.
    pub fn spelling(self) -> &'static str {
        match self {
            Self::Own => "ls",
            Self::Private => "ls --private",
        }
    }
}

/// The first rad that takes the newest of the user's signed refs from another node.
///
/// Any node can put old signed refs of the user on top of the newest commit. rad 1.6 accepts
/// them, 1.7 finds the repeat and can still settle on the older commit, and 1.8.0, its release
/// candidates included, takes the newest one that is no repeat.
const NOTICES_A_REPLAY_SINCE: (u32, u32) = (1, 8);

/// Whether the `rad` or `radicle-node` that printed `said` can be trusted to have fetched the
/// user's newest signed refs. `None` when its version cannot be read.
pub fn notices_a_replay(said: &str) -> Option<bool> {
    Some(parse_version(said)? >= NOTICES_A_REPLAY_SINCE)
}

/// The version string of the `radicle-node` on PATH, which `rad node start` runs and which does
/// the fetching.
pub fn node_version() -> Result<String> {
    let printed = Tool::on_path("radicle-node").output(&["--version"])?;
    Ok(printed.trim().to_string())
}

/// A policy, as the `rad` command that puts it back.
#[derive(Debug, Clone)]
pub struct PolicyCommand {
    pub id: String,
    /// What the policy is, for one whose id cannot go into a command
    pub kind: &'static str,
    /// What goes after `rad`
    pub args: Vec<String>,
}

impl PolicyCommand {
    /// Every policy of an archive, in the order they are put back.
    pub fn all_of(policies: &Policies) -> Vec<Self> {
        let command = |id: &str, kind, args: &[&str]| Self {
            id: id.to_string(),
            kind,
            args: args.iter().map(ToString::to_string).collect(),
        };
        let seeded = policies.seeded().map(|row| {
            let args = ["seed", &row.rid, "--scope", &row.scope, "--no-fetch"];
            command(&row.rid, "a seeded repository", &args)
        });
        let blocked_repos = policies.blocked_repos().map(|row| {
            let args = ["block", row.rid.as_str()];
            command(&row.rid, "a blocked repository", &args)
        });
        let followed = policies.followed().map(|row| {
            let args = match &row.alias {
                Some(alias) => vec!["follow", &row.nid, "--alias", alias],
                None => vec!["follow", &row.nid],
            };
            command(&row.nid, "a followed node", &args)
        });
        let blocked_peers = policies.blocked_peers().map(|row| {
            let args = ["block", row.nid.as_str()];
            command(&row.nid, "a blocked node", &args)
        });
        seeded
            .chain(blocked_repos)
            .chain(followed)
            .chain(blocked_peers)
            .collect()
    }

    /// Whether `rad` would take the id for an id. One from an archive can look like a flag.
    pub fn is_safe(&self) -> bool {
        is_identifier(&self.id)
    }
}

pub struct Rad {
    tool: Tool,
}

impl Rad {
    pub fn new(home: &Path) -> Self {
        Self {
            tool: Tool::rad(home),
        }
    }

    /// `rad` with the passphrase the user typed for the key in `home`, if there is one.
    pub fn unlocked(home: &Path, passphrase: Option<Zeroizing<String>>) -> Self {
        Self {
            tool: Tool::rad(home).with_key_passphrase(passphrase),
        }
    }

    pub fn is_available(&self) -> bool {
        self.tool.is_available()
    }

    /// The version string `rad --version` prints, recorded in the manifest so a later restore
    /// knows which Radicle wrote the storage.
    pub fn version(&self) -> Result<String> {
        Ok(self.tool.output(&["--version"])?.trim().to_string())
    }

    /// Asks the node to stop. Returns what `rad` said when it failed.
    pub fn stop_node(&self) -> Result<Option<String>> {
        self.tool.overheard().refused(&["node", "stop"])
    }

    /// Asks the node to stop, and returns all that `rad` said, because it can print an error
    /// and still exit 0.
    pub fn stop_node_and_listen(&self) -> Result<crate::exec::Spoken> {
        self.tool.overheard().spoken(&["node", "stop"])
    }

    /// Starts the node. Returns what `rad` said when it failed.
    pub fn start_node(&self) -> Result<Option<String>> {
        let tool = self.tool.for_node_start().overheard();
        tool.refused(&["node", "start"])
    }

    /// Starts the node with `rad`'s own question for the key's passphrase on the terminal, and
    /// returns whether it started.
    pub fn start_node_asking(&self) -> Result<bool> {
        let tool = self.tool.for_node_start();
        tool.asking_at_the_terminal(&["node", "start"])
    }

    /// What a repository's identity document says about it.
    ///
    /// One `rad inspect` answers every question, because a seed asks this of every repository
    /// it holds and each extra subprocess is another fork and exec.
    pub fn describe_repo(&self, rid: &str) -> Result<Described> {
        let json = match self.tool.output(&["inspect", rid, "--identity"]) {
            Ok(json) => json,
            Err(e) => return Ok(Described::Unavailable { why: e.one_line() }),
        };
        match serde_json::from_str::<serde_json::Value>(&json) {
            Ok(document) => Ok(Described::Identity(RepoIdentity::from_document(&document))),
            Err(e) => Ok(Described::Unavailable {
                why: format!("`rad inspect --identity` did not print valid JSON: {e}"),
            }),
        }
    }

    pub fn list(&self, listing: Listing) -> Result<Listed> {
        let args: &[&str] = match listing {
            Listing::Own => &["ls"],
            Listing::Private => &["ls", "--private"],
        };
        match self.tool.output(args) {
            Ok(printed) => Ok(Listed::Ids(parse_repository_ids(&printed))),
            Err(e) => Ok(Listed::Unavailable { why: e.one_line() }),
        }
    }

    /// Asks the running node to connect to `address`, a node id with its address.
    ///
    /// Returns what `rad` said when it failed. A node that refused the connection reads as a
    /// success, so [`Self::node_status`] has the answer.
    pub fn connect(&self, address: &str, timeout: &str) -> Result<Option<String>> {
        self.tool
            .overheard()
            .refused(&["node", "connect", address, "--timeout", timeout])
    }

    /// What the running node prints about itself and the nodes it is connected to.
    pub fn node_status(&self) -> Result<String> {
        self.tool.output(&["node", "status"])
    }

    /// Fetches a repository from the node named. Returns what `rad` printed,
    /// because it exits 0 with nothing fetched.
    pub fn fetch(&self, rid: &str, node_id: &str, timeout: &str) -> Result<crate::exec::Spoken> {
        self.tool.overheard().spoken(&[
            "sync",
            rid,
            "--fetch",
            "--seed",
            node_id,
            "--timeout",
            timeout,
        ])
    }

    /// The node ids the running node has heard announce a repository.
    pub fn holders(&self, rid: &str) -> Result<std::collections::BTreeSet<String>> {
        let printed = self
            .tool
            .output(&["node", "routing", "--rid", rid, "--json"])?;
        // A row that cannot be read fails the call, because the caller takes a missing node for
        // one that holds nothing
        printed
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let row: serde_json::Value = serde_json::from_str(line)?;
                match row.get("nid").and_then(serde_json::Value::as_str) {
                    Some(node_id) => Ok(node_id.to_string()),
                    None => Err(crate::error::Error::refused(
                        format!("`rad node routing` printed a row with no node: {line}"),
                        "update rad",
                    )),
                }
            })
            .collect()
    }

    /// Seeds a repository so that a clone holds every peer's work. Under scope `followed` a
    /// clone leaves out this identity's own work unless it is a delegate. Returns what `rad`
    /// said when it failed.
    pub fn seed_whole(&self, rid: &str) -> Result<Option<String>> {
        self.tool
            .overheard()
            .refused(&["seed", rid, "--scope", "all", "--no-fetch"])
    }

    /// Puts one policy back, and returns what `rad` said when it failed.
    pub fn put_back(&self, policy: &PolicyCommand) -> Result<Option<String>> {
        if !policy.is_safe() {
            return Ok(Some("its id looks like a command-line flag".to_string()));
        }
        self.tool.overheard().refused(&policy.args)
    }

    /// Writes a new `config.json` with the alias the node announces.
    pub fn init_config(&self, alias: &str) -> Result<()> {
        // `rad config init` prints the new config on stdout, which is noise to the user
        self.tool
            .output(&["config", "init", "--alias", alias])
            .map(drop)
    }

    /// Creates or upgrades the collaborative object database, which `rad issue cache` needs.
    /// `None` when it worked, else what `rad` said.
    pub fn migrate_cobs(&self) -> Result<Option<String>> {
        self.tool.overheard().refused(&["cob", "migrate"])
    }

    /// Rebuilds the cache `rad issue list` or `rad patch list` reads, for one repository.
    /// `None` when it worked, else what `rad` said.
    ///
    /// Never `--storage`: rad 1.10.3 still demands a working copy in the current directory.
    pub fn recache(&self, kind: Cached, rid: &str) -> Result<Option<String>> {
        self.tool
            .overheard()
            .refused(&[kind.subcommand(), "cache", &format!("--repo={rid}")])
    }
}

/// A kind of collaborative object `rad` keeps a cache of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cached {
    Issues,
    Patches,
}

impl Cached {
    pub const ALL: [Self; 2] = [Self::Issues, Self::Patches];

    pub fn subcommand(self) -> &'static str {
        match self {
            Self::Issues => "issue",
            Self::Patches => "patch",
        }
    }

    pub fn noun(self) -> &'static str {
        match self {
            Self::Issues => "issues",
            Self::Patches => "patches",
        }
    }
}

/// The parts of an identity document this tool reads.
///
/// Parsed leniently, so a document that has grown or lost fields yields what could be read,
/// because nothing here is worth failing a backup over.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RepoIdentity {
    pub name: Option<String>,
    pub delegates: Vec<String>,
    /// `public` or `private`, defaulting to `public` as heartwood does when the document has
    /// no `visibility`
    pub visibility: String,
    /// The peers a private repository is shared with, always empty for a public one
    pub allowed: Vec<String>,
}

impl RepoIdentity {
    fn from_document(document: &serde_json::Value) -> Self {
        let name = document
            .get("payload")
            .and_then(|payload| payload.get("xyz.radicle.project"))
            .and_then(|project| project.get("name"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let delegates = strings_at(document.get("delegates"));
        let visibility = document
            .get("visibility")
            .and_then(|visibility| visibility.get("type"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("public")
            .to_string();
        let allowed = match visibility.as_str() {
            "public" => Vec::new(),
            _ => strings_at(document.get("visibility").and_then(|v| v.get("allow"))),
        };
        Self {
            name,
            delegates,
            visibility,
            allowed,
        }
    }
}

fn strings_at(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Pulls repository identifiers out of any `rad` output, sorted and deduplicated.
///
/// Table borders, column widths and colour change between releases, and a `rad:z...` token is
/// the identifier itself.
fn parse_repository_ids(printed: &str) -> Vec<String> {
    let mut ids: Vec<String> = printed
        .split(|c: char| c.is_whitespace() || c == '│' || c == '|')
        .filter(|token| token.starts_with("rad:z"))
        .map(|token| token.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()))
        .map(str::to_string)
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real `rad ls` output from rad 1.10.1, box drawing and all
    const LISTING: &str = "\
╭──────────────────────────────────────────────────────────────────╮
│ Name              RID                                Visibility  │
├──────────────────────────────────────────────────────────────────┤
│ awesome-radicle   rad:z3yQUb9HDAC7TQrUDGkQsXDsYFj9G   public     │
│ delete-me         rad:z3aBsetMhPLWMhqkaBJD9CZ4Lb1ZT   local      │
╰──────────────────────────────────────────────────────────────────╯";

    #[test]
    fn identifiers_survive_the_table_that_rad_ls_draws_around_them() {
        assert_eq!(
            parse_repository_ids(LISTING),
            vec![
                "rad:z3aBsetMhPLWMhqkaBJD9CZ4Lb1ZT".to_string(),
                "rad:z3yQUb9HDAC7TQrUDGkQsXDsYFj9G".to_string(),
            ]
        );
    }

    #[test]
    fn a_listing_with_no_repositories_yields_nothing_rather_than_a_blank_entry() {
        assert!(parse_repository_ids("").is_empty());
        assert!(parse_repository_ids("Nothing to show.").is_empty());
    }

    #[test]
    fn a_policy_whose_id_is_a_flag_never_reaches_rad() {
        let rad = Rad {
            tool: Tool::on_path("/no/such/rad"),
        };
        let listed = r#"{"seeding":[{"rid":"--help","scope":"all","policy":"allow"},
            {"rid":"rad:zAAA","scope":"all","policy":"allow"}],"following":[]}"#;
        let policies = serde_json::from_str(listed).expect("it parses");
        let [flag, fine] = &PolicyCommand::all_of(&policies)[..] else {
            panic!("two policies");
        };
        assert!(rad.put_back(flag).is_ok(), "`rad` was run with a flag");
        assert!(rad.put_back(fine).is_err());
    }

    #[test]
    fn the_same_identifier_seen_twice_is_reported_once() {
        let text = "rad:zAAA rad:zAAA rad:zBBB";
        assert_eq!(parse_repository_ids(text), vec!["rad:zAAA", "rad:zBBB"]);
    }

    #[test]
    fn an_identifier_that_would_reach_rad_as_a_flag_is_not_an_identifier() {
        assert!(is_identifier("rad:z3gqcJUoA1n9HaHKufZs5FCSGazv5"));
        assert!(is_identifier(
            "z6MkiTBz1ymuepK3Q7DwjNhrsFYVvfa4qGwrfKMdDwbrCVvV"
        ));

        // These reach `rad seed` or `rad follow` in an argv position from an unvouched
        // archive, and a leading `-` there is a flag
        assert!(!is_identifier("--help"));
        assert!(!is_identifier("-v"));
        assert!(!is_identifier("rad:-v"));
        assert!(!is_identifier(""));
        assert!(!is_identifier("rad:"));
        assert!(!is_identifier("../../.ssh"));
    }

    #[test]
    fn a_rad_that_a_replay_fools_is_told_from_one_that_notices() {
        for (said, expected) in [
            ("rad 1.6.1 (8a2c3c9e4)", Some(false)),
            ("rad 1.7.1 (8a2c3c9e4)", Some(false)),
            ("rad 1.8.0 (8a2c3c9e4)", Some(true)),
            ("rad 1.10.3 (7e1cb406b)", Some(true)),
            ("rad pre-release", None),
        ] {
            assert_eq!(notices_a_replay(said), expected, "{said}");
        }
    }
}
