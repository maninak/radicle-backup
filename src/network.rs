//! Fetches what other nodes hold of an identity's work, and picks the copy a restore installs.
//!
//! A node from the config is asked by a node that can connect to no other, in an empty
//! Radicle home of its own. A node never updates the user's own signed refs in a repository it
//! already stores, so only a clone brings them back, and it fetches by itself from every node it
//! is connected to, so with two of them nothing says whose copy came. A starting node also signs
//! old refs again, which on a copy the network has passed splits the history.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::cmd::Ctx;
use crate::crypt::{self, Protects, Purpose};
use crate::error::{Error, Result};
use crate::exec::Answer;
use crate::git::{self, Git};
use crate::home::Home;
use crate::key::SecretKey;
use crate::manifest::RepoRecord;
use crate::perms::{copy_doc, copy_secret, create_private_dir, once_closed};
use crate::rad::{self, Rad};
use crate::term;
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// How long the node gets to answer on its socket, because `rad node start` returns earlier
const NODE_START_TIMEOUT: Duration = Duration::from_secs(20);
const NODE_POLL: Duration = Duration::from_millis(200);

/// How long the configured nodes get to connect, from the start of the comparison. A seed counts
/// a node that just stopped as connected for another minute and refuses a second session with its
/// key, and rad dials again 4, 12, 28, 60 and 124 seconds after the first try. Revisit when rad
/// redials on request.
const CONNECT_WINDOW: Duration = Duration::from_secs(130);
/// How long a node gets to connect when the ones before it used up that window
const CONNECT_LEAST: Duration = Duration::from_secs(20);
/// When a wait is long enough that the user should hear why
const CONNECT_SLOW: Duration = Duration::from_secs(10);
const PASSPHRASE_TRIES: usize = 3;
const CONNECT_POLL: Duration = Duration::from_secs(1);
const CONNECT_TIMEOUT: &str = "10s";

/// How long one repository may take from a node that is connected, so a big one arrives whole
const FETCH_TIMEOUT: &str = "600s";
/// [`FETCH_TIMEOUT`] in words
const FETCH_TIMEOUT_SAID: &str = "10 minutes";

/// How many repositories a node is asked for between two lines that say how far it is
const PROGRESS_EVERY: usize = 50;

/// The folder of the comparison's home inside a run's working files. Short, because a node
/// socket path has a length limit.
const COMPARE_DIR: &str = "net";

/// Why a connected node handed over nothing usable.
#[derive(Debug)]
pub struct Failure {
    pub why: String,
    /// The last lines `rad` printed about it
    pub said: String,
}

/// What other nodes answered.
#[derive(Default)]
pub struct Fetched {
    copies: BTreeMap<String, Vec<PathBuf>>,
    /// For each repository, the nodes that still owe an answer about it. A repository that is not
    /// here was never put to a configured node.
    owed: BTreeMap<String, BTreeSet<String>>,
    /// The repositories at least one node answered about
    answered: BTreeSet<String>,
    /// The nodes that handed over a copy of a repository
    handed_over: BTreeMap<String, BTreeSet<String>>,
    /// Each time a connected node handed over nothing usable of a repository
    failures: BTreeMap<String, Vec<Failure>>,
    /// The nodes this run tried to connect to
    contacted: BTreeSet<String>,
    /// What stopped the asking before every node had its turn
    pub stopped: Option<String>,
    /// The nodes that announce a repository and are not in the config, so nothing asked them
    unasked: BTreeMap<String, BTreeSet<String>>,
    /// Repositories no node was asked about, because the config names none that may hear of them
    withheld: BTreeSet<String>,
    /// What the user has to do before nodes can be asked, when that is why none was
    pub get_rad: Option<String>,
    /// The key's passphrase when the user typed it, so that the rest of the run need not ask
    pub passphrase: Option<Zeroizing<String>>,
}

impl Fetched {
    /// The clones of one repository, one for each different state of its refs.
    pub fn copies_of(&self, rid: &str) -> &[PathBuf] {
        self.copies.get(rid).map_or(&[], Vec::as_slice)
    }

    /// The node ids that gave no answer about a repository.
    pub fn silent_about(&self, rid: &str) -> Vec<String> {
        self.owed.get(rid).into_iter().flatten().cloned().collect()
    }

    /// The node ids that announce a repository and were not asked, because the config does not
    /// name them. A newer copy that only they hold goes unseen.
    pub fn unasked_about(&self, rid: &str) -> Vec<String> {
        let unasked = self.unasked.get(rid);
        unasked.into_iter().flatten().cloned().collect()
    }

    /// How many nodes handed over a copy of a repository.
    pub fn times_fetched(&self, rid: &str) -> usize {
        self.handed_over.get(rid).map_or(0, BTreeSet::len)
    }

    /// The nodes that were tried and handed over no copy of a repository, without saying that
    /// they have none.
    pub fn failed_about(&self, rid: &str) -> Vec<&str> {
        let handed_over = self.handed_over.get(rid);
        self.contacted_and_silent_about(rid)
            .filter(|node| !handed_over.is_some_and(|nodes| nodes.contains(*node)))
            .collect()
    }

    /// The nodes that were tried and still owe an answer about a repository.
    pub fn contacted_and_silent_about(&self, rid: &str) -> impl Iterator<Item = &str> {
        let owed = self.owed.get(rid).into_iter().flatten();
        owed.filter(|node| self.contacted.contains(*node))
            .map(String::as_str)
    }

    /// Whether at least one node answered about a repository.
    pub fn has_an_answer(&self, rid: &str) -> bool {
        self.answered.contains(rid)
    }

    /// Whether this run got as far as trying a node.
    pub fn is_any_contacted(&self) -> bool {
        !self.contacted.is_empty()
    }

    /// The one reason every node that failed about a repository gave, or `None` when they gave
    /// several or one gave none.
    pub fn shared_failure(&self, rid: &str) -> Option<&Failure> {
        let failures = self.failures.get(rid)?;
        let first = failures.first()?;
        let is_shared = failures.len() == self.failed_about(rid).len()
            && failures.iter().all(|other| other.why == first.why);
        is_shared.then_some(first)
    }

    /// Whether every node that was to be asked answered about a repository, with a copy or by
    /// saying it has none. One that was never asked about does not count.
    pub fn is_answered(&self, rid: &str) -> bool {
        self.owed.get(rid).is_some_and(BTreeSet::is_empty)
    }

    /// Whether no node was asked about a repository, because none the config names may hear of it.
    pub fn is_withheld(&self, rid: &str) -> bool {
        self.withheld.contains(rid)
    }
}

/// The home of the comparison's node inside a run's working folder.
pub fn home_in(working_folder: &Path) -> Home {
    Home::at(working_folder.join(COMPARE_DIR))
}

/// Clones each of `repos` into `work` from every configured node that may hear of it, using the
/// key and config unpacked in `staging`.
///
/// Only a passphrase the user could not give is an error, because a restore without a network still
/// has to restore. What else kept nodes from being asked is in the answer.
pub fn fetch(
    ctx: &Ctx,
    staging: &Path,
    work: &Path,
    own_node_id: &str,
    repos: &[&RepoRecord],
) -> Result<Fetched> {
    let home = home_in(work);
    if !Rad::new(home.path()).is_available() {
        ctx.term.warn(&format!(
            "{}, so nothing was compared with the network",
            crate::exec::rad_missing(crate::exec::rad_override_from_env().as_deref())
        ));
        return Ok(Fetched {
            get_rad: Some("install rad 1.8.0 or newer".to_string()),
            ..Fetched::default()
        });
    }
    let kept = work.join("copies");
    let config = match create_private_dir(&kept).and_then(|()| config_in(staging)) {
        Ok(config) => config,
        Err(e) => {
            ctx.term
                .warn(&format!("nothing was compared with the network: {e}"));
            return Ok(Fetched {
                stopped: Some(e.one_line()),
                ..Fetched::default()
            });
        }
    };
    let mut nodes = Peer::all_in(&config, own_node_id);
    let (asked, withheld): (Vec<&RepoRecord>, Vec<&RepoRecord>) = repos
        .iter()
        .partition(|repo| nodes.iter().any(|node| repo.is_visible_to(&node.node_id)));
    let mut fetched = Fetched {
        withheld: withheld.iter().map(|repo| repo.rid.clone()).collect(),
        ..Fetched::default()
    };
    if asked.is_empty() {
        return Ok(fetched);
    }
    // Radicle has no release builds for Windows, and a build takes its version from this
    // variable
    let give_a_version = |program: &str| match cfg!(windows) {
        true => format!("build {program} again with RADICLE_VERSION set to its version"),
        false => format!("install a release build of {program}"),
    };
    // Before the passphrase, because a program too old to compare has nothing to use it for
    let programs = [
        (
            "rad",
            Rad::new(home.path()).version(),
            "update rad to 1.8.0 or newer",
        ),
        (
            "radicle-node",
            rad::node_version(),
            "put radicle-node 1.8.0 or newer first on your PATH",
        ),
    ];
    let too_old: Vec<(String, String)> = programs
        .into_iter()
        .filter_map(|(program, said, newer)| {
            let said = said.unwrap_or_default();
            let warning = version_warning(program, &said)?;
            // A build made without git tags gives a commit or `unknown` as its version, however
            // new it is. One that says nothing is missing or broken.
            let has_no_version = !said.is_empty() && rad::notices_a_replay(&said).is_none();
            let remedy = match has_no_version {
                true => give_a_version(program),
                false => newer.to_string(),
            };
            Some((warning, remedy))
        })
        .collect();
    if !too_old.is_empty() {
        ctx.term.warn("nothing was compared with the network");
        let mut remedies = Vec::new();
        for (warning, remedy) in &too_old {
            ctx.term.detail(warning);
            remedies.push(remedy.as_str());
        }
        let get_rad = remedies.join(" and ");
        ctx.term.detail(&format!(
            "{get_rad}, then run this restore again with --force"
        ));
        fetched.get_rad = Some(get_rad);
        return Ok(fetched);
    }
    nodes.retain(|node| asked.iter().any(|repo| repo.is_visible_to(&node.node_id)));
    // Every answer is owed until it came
    for repo in &asked {
        let may_hear = nodes
            .iter()
            .filter(|node| repo.is_visible_to(&node.node_id));
        let owing = may_hear.map(|node| node.node_id.clone()).collect();
        fetched.owed.insert(repo.rid.clone(), owing);
    }
    fetched.passphrase = ask_key_passphrase(ctx, staging)?;
    let rad = Rad::unlocked(home.path(), fetched.passphrase.clone());
    ctx.term.step(&format!(
        "comparing {} with the network",
        term::count(asked.len(), "repository", "repositories")
    ));
    ctx.term.hint(&format!(
        "nothing is installed until it finishes. rad waits up to {FETCH_TIMEOUT_SAID} for each \
         answer from a node"
    ));
    let mut session = Session {
        ctx,
        rad: &rad,
        home: &home,
        staging,
        config,
        kept,
        own_node_id,
        fetched,
    };
    session.ask_everyone(&nodes, &asked);
    Ok(session.fetched)
}

/// Why the `program` that printed `said_version` is not used to compare, or `None` when it can be.
fn version_warning(program: &str, said_version: &str) -> Option<String> {
    let who = match rad::notices_a_replay(said_version) {
        Some(true) => return None,
        Some(false) => format!("{said_version} cannot tell"),
        None => format!(
            "the version of `{program}` could not be read, and one before 1.8.0 cannot tell"
        ),
    };
    Some(format!(
        "{who} when a node hands over an old copy of your work as the newest"
    ))
}

fn config_in(staging: &Path) -> Result<Value> {
    let archived = staging.join("config.json");
    let text = std::fs::read_to_string(&archived).map_err(|e| Error::io(&archived, e))?;
    Ok(serde_json::from_str(&text)?)
}

/// Asks for the key's passphrase once, because `rad node start` would ask for every node.
///
/// Returns `None` when `rad` needs none or finds the right one in the environment. Fails on a
/// wrong one there, after the last try, and when there is nobody to ask, because the restore would
/// go on to install an archive that nothing was compared with. A question `rad` asked would also be
/// captured, and wait for good.
fn ask_key_passphrase(ctx: &Ctx, staging: &Path) -> Result<Option<Zeroizing<String>>> {
    let key = SecretKey::read(staging.join("keys/radicle"))?;
    if !key.protection().is_encrypted() {
        return Ok(None);
    }
    if let Some(given) = crypt::key_passphrase_from_env() {
        return match key.seed(Some(&given)) {
            Err(Error::WrongPassphrase) => Err(Error::refused(
                "RAD_PASSPHRASE does not open the Radicle key in this archive. Nothing was installed",
                "set the passphrase the key had when the archive was taken and run this restore again\n\
                 or pass --no-sync to restore the archive unchecked",
            )),
            opened => opened.map(|_| None),
        };
    }
    if !ctx.term.is_interactive() {
        return Err(Error::refused(
            "the Radicle key in this archive has a passphrase, and there is no terminal to ask at\n\
             nothing was installed",
            "set RAD_PASSPHRASE and run this restore again, or pass --no-sync to restore the \
             archive unchecked",
        ));
    }
    for _ in 0..PASSPHRASE_TRIES {
        let typed = crypt::read_passphrase(
            Protects::RadicleKey,
            None,
            "Passphrase for the Radicle key in this archive: ",
            Purpose::Opening,
            true,
        );
        match typed.and_then(|typed| key.seed(Some(&typed)).map(|_| typed)) {
            Ok(typed) => return Ok(Some(typed)),
            Err(e) => ctx.term.warn(&e.one_line()),
        }
    }
    Err(Error::refused(
        "the Radicle key in this archive did not open\n\
         nothing was compared with the network, and nothing was installed",
        "run this restore again with the right passphrase\n\
         without it, --no-sync restores the archive unchecked",
    ))
}

/// Fills an empty home with the key and a config.
fn prepare(home: &Home, staging: &Path, config: &Value) -> Result<()> {
    create_private_dir(home.path())?;
    for directory in [home.keys_dir(), home.node_dir(), home.storage()] {
        create_private_dir(&directory)?;
    }
    copy_secret(&staging.join("keys/radicle"), &home.secret_key())?;
    copy_doc(&staging.join("keys/radicle.pub"), &home.public_key())?;
    crate::perms::write_owner_only(&home.config(), config.to_string().as_bytes())
}

/// The archived config for a node that connects to `node` and to no other, accepts no connection,
/// gives out no address, and does not pull in every repository it hears of.
///
/// The limit is what keeps the others out. A node hears of them from the one it asks, and when
/// that one hands nothing over, `rad` connects to them in spite of `static`. The limit does not
/// hold once `node` has dropped: another can take its place, and heartwood does not check the
/// limit when it reconnects to `node`. So `Session::clone_from` looks at who is connected.
fn only(archived: &Value, node: &Peer) -> Value {
    let mut config = archived.clone();
    let address = json!([node.address]);
    for (at, value) in [
        (&["preferredSeeds"][..], address.clone()),
        (&["node", "connect"], address),
        (&["node", "peers"], json!({ "type": "static" })),
        (&["node", "limits", "connection"], json!({ "outbound": 1 })),
        (&["node", "listen"], json!([])),
        (&["node", "externalAddresses"], json!([])),
        (&["node", "seedingPolicy"], json!({ "default": "block" })),
    ] {
        put(&mut config, at, value);
    }
    config
}

/// Sets a value inside a config, and replaces whatever on the way there is not an object.
fn put(config: &mut Value, at: &[&str], value: Value) {
    let mut here = config;
    for key in at {
        if !here.is_object() {
            *here = json!({});
        }
        here = &mut here[*key];
    }
    *here = value;
}

/// A node the config names, as `<node id>@<address>`.
struct Peer {
    node_id: String,
    address: String,
}

impl Peer {
    /// The preferred seeds and the nodes to stay connected to, each once.
    ///
    /// The archive is unvouched for and these reach `rad` as arguments, so an entry that does
    /// not start with a node id is left out.
    fn all_in(config: &Value, own_node_id: &str) -> Vec<Self> {
        let mut seen = BTreeSet::new();
        ["/preferredSeeds", "/node/connect"]
            .into_iter()
            .filter_map(|at| config.pointer(at)?.as_array())
            .flatten()
            .filter_map(|entry| entry.as_str())
            .filter_map(|entry| {
                let (node_id, _) = entry.split_once('@')?;
                (rad::is_identifier(node_id) && node_id != own_node_id && seen.insert(node_id))
                    .then(|| Self {
                        node_id: node_id.to_string(),
                        address: entry.to_string(),
                    })
            })
            .collect()
    }
}

/// How it went with one of the comparison's nodes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Contact {
    Reached,
    Unreached,
    /// The node did not start or did not stop, so its home cannot be used for the next one.
    Stuck,
}

/// The comparison's node, stopped when this goes out of scope.
struct Running<'a> {
    ctx: &'a Ctx,
    home: &'a Home,
    rad: &'a Rad,
}

impl<'a> Running<'a> {
    /// Fails with the reason, which is `rad`'s own when it gave one.
    fn start(ctx: &'a Ctx, home: &'a Home, rad: &'a Rad) -> std::result::Result<Self, String> {
        // Held before the start is judged, so a node that is only slow is still stopped
        let node = Self { ctx, home, rad };
        let refused = rad.start_node().unwrap_or_else(|e| Some(e.one_line()));
        if refused.is_none() && node.wait_until(|state| state.is_running()) {
            return Ok(node);
        }
        let failed = "the node that asks the network would not start";
        Err(match refused.or_else(|| home.probe_node_state().doubt()) {
            Some(why) => format!("{failed}: {why}"),
            None => failed.to_string(),
        })
    }

    fn wait_until(&self, wanted: impl Fn(&crate::home::NodeState) -> bool) -> bool {
        let deadline = Instant::now() + NODE_START_TIMEOUT;
        loop {
            if wanted(&self.home.probe_node_state()) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(NODE_POLL);
        }
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        if self.home.probe_node_state().is_stopped() {
            return;
        }
        let stopped = matches!(self.rad.stop_node(), Ok(None));
        if !(stopped && self.wait_until(|state| state.is_stopped())) {
            self.ctx
                .term
                .warn("the node this restore started to ask the network did not stop");
            self.ctx
                .term
                .detail("stop that `radicle-node` process yourself before you start your own node");
            self.ctx
                .term
                .detail("two nodes with one key make your sigrefs diverge");
        }
    }
}

struct Session<'a> {
    ctx: &'a Ctx,
    rad: &'a Rad,
    /// Where each of the nodes runs in turn
    home: &'a Home,
    staging: &'a Path,
    config: Value,
    /// Where the storage of each node that has stopped goes
    kept: PathBuf,
    own_node_id: &'a str,
    fetched: Fetched,
}

/// What came of asking one node for one repository.
enum Reply {
    HandedOver,
    HasNone,
    /// It is connected and nothing usable came.
    Failed(Failure),
    /// It dropped the connection, so nothing says whose copy came.
    Dropped,
}

impl<'a> Session<'a> {
    /// Asks each node for the repositories it may hear of.
    fn ask_everyone(&mut self, nodes: &[Peer], repos: &[&RepoRecord]) {
        let started = Instant::now();
        let mut unreached = Vec::new();
        for node in nodes {
            let left = CONNECT_WINDOW.saturating_sub(started.elapsed());
            match self.ask(node, repos, left.max(CONNECT_LEAST)) {
                Contact::Reached => {}
                Contact::Unreached => unreached.push(node),
                Contact::Stuck => break,
            }
        }
        if !unreached.is_empty() {
            self.ctx.term.warn(&format!(
                "{} from your config could not be reached:",
                term::count(unreached.len(), "node", "nodes")
            ));
            for node in &unreached {
                self.ctx.term.detail(&node.address);
            }
            self.ctx
                .term
                .detail("a node refuses a second connection with your key");
            self.ctx
                .term
                .detail("check that no other machine of yours is running its node");
        }
        // Known only now, because each node tells of others
        let is_configured = |id: &String| nodes.iter().any(|node| node.node_id == *id);
        self.fetched.unasked.retain(|_, holders| {
            holders.retain(|id| !is_configured(id));
            !holders.is_empty()
        });
    }

    /// Asks one node, through a node that can connect to no other.
    fn ask(&mut self, node: &Peer, repos: &[&RepoRecord], window: Duration) -> Contact {
        let running = match self.start(&only(&self.config, node)) {
            Ok(running) => running,
            Err(why) => return self.stuck(why),
        };
        self.fetched.contacted.insert(node.node_id.clone());
        if !self.connects(node, window) {
            drop(running);
            return self.clear(Contact::Unreached);
        }
        let repos: Vec<&RepoRecord> = repos
            .iter()
            .copied()
            .filter(|repo| repo.is_visible_to(&node.node_id))
            .collect();
        self.ctx.term.hint(&format!("asking {}", node.node_id));
        let mut answered = Vec::new();
        let mut handed_over = Vec::new();
        for (i, repo) in repos.iter().enumerate() {
            let rid = &repo.rid;
            self.ctx.term.verbose(&format!(
                "{} of {}: {}",
                i + 1,
                repos.len(),
                repo.display_name()
            ));
            match self.clone_from(repo, node) {
                Reply::HandedOver => {
                    answered.push(rid);
                    handed_over.push(rid);
                    self.drop_an_equal_copy(rid);
                }
                Reply::HasNone => answered.push(rid),
                Reply::Failed(failure) => {
                    // A JSON report has no room for the reason
                    if self.ctx.global.json {
                        self.ctx.term.warn(&format!(
                            "could not get {rid} from {}: {}",
                            node.node_id, failure.why
                        ));
                    }
                    let failures = self.fetched.failures.entry(rid.clone()).or_default();
                    failures.push(failure);
                }
                Reply::Dropped => {
                    self.ctx.term.warn(&format!(
                        "the connection to {} dropped, so it was asked nothing more",
                        node.node_id
                    ));
                    break;
                }
            }
            if (i + 1) % PROGRESS_EVERY == 0 {
                let asked = i + 1;
                self.ctx.term.hint(&format!("{asked} of {}", repos.len()));
            }
        }
        // Last, because a node tells of others for as long as it is connected
        for rid in repos.iter().map(|repo| &repo.rid) {
            match self.holders_of(rid) {
                Some(holders) => {
                    let unasked = self.fetched.unasked.entry(rid.clone()).or_default();
                    unasked.extend(holders);
                }
                None => {
                    self.ctx.term.warn(&format!(
                        "`rad node routing` does not say which nodes have {rid}"
                    ));
                    answered.retain(|known| *known != rid);
                }
            }
        }
        drop(running);
        let contact = self.keep_copies(&repos);
        if contact == Contact::Reached {
            for rid in handed_over {
                let nodes = self.fetched.handed_over.entry(rid.clone()).or_default();
                nodes.insert(node.node_id.clone());
            }
            for rid in answered {
                if let Some(owed) = self.fetched.owed.get_mut(rid) {
                    owed.remove(&node.node_id);
                }
                self.fetched.answered.insert(rid.clone());
            }
        }
        contact
    }

    fn start(&self, config: &Value) -> std::result::Result<Running<'a>, String> {
        prepare(self.home, self.staging, config).map_err(|e| e.one_line())?;
        Running::start(self.ctx, self.home, self.rad)
    }

    /// Ends the asking, and records why for the report.
    fn stuck(&mut self, why: String) -> Contact {
        self.ctx
            .term
            .warn(&format!("the network could not be asked further: {why}"));
        self.fetched.stopped = Some(why);
        Contact::Stuck
    }

    /// Waits until `node` is connected.
    fn connects(&self, node: &Peer, window: Duration) -> bool {
        let started = Instant::now();
        let mut slow = Some(started + CONNECT_SLOW);
        loop {
            // The status is what counts, because `rad node connect` exits 0 on a refusal
            let _ = self.rad.connect(&node.address, CONNECT_TIMEOUT);
            if self.is_alone_with(node) {
                return true;
            }
            if started.elapsed() >= window {
                return false;
            }
            if slow.is_some_and(|at| Instant::now() >= at) {
                slow = None;
                self.ctx.term.hint(&format!(
                    "waiting up to {} seconds for {}",
                    window.as_secs(),
                    node.node_id
                ));
                self.ctx
                    .term
                    .hint("a node can refuse your key for a minute after your last node stopped");
            }
            std::thread::sleep(CONNECT_POLL);
        }
    }

    /// Whether `node` is connected and no other is.
    fn is_alone_with(&self, node: &Peer) -> bool {
        let status = self.rad.node_status().unwrap_or_default();
        connected_nodes(&status, self.own_node_id) == BTreeSet::from([node.node_id.as_str()])
    }

    /// Fetches a repository from one node.
    ///
    /// `rad` names the node it was told to ask also when another handed over the copy, so an
    /// answer counts only while no other is connected.
    fn clone_from(&self, repo: &RepoRecord, node: &Peer) -> Reply {
        let rid = repo.rid.as_str();
        // No node takes a repository it does not seed. This changes the filter the connected node
        // gets. It is a Bloom filter, so it does not spell the id out, and any node that seeds the
        // repository sends one like it.
        let refused = self
            .rad
            .seed_whole(rid)
            .unwrap_or_else(|e| Some(e.one_line()));
        if let Some(why) = refused {
            return Reply::Failed(Failure {
                said: why.clone(),
                why,
            });
        }
        let said = self.fetch(rid, &node.node_id);
        if !self.is_alone_with(node) {
            return Reply::Dropped;
        }
        if self.home.repository_path(rid).is_dir() && says_it_fetched_from(&said, &node.node_id) {
            return Reply::HandedOver;
        }
        // Nodes never list a private repository, so not being listed says nothing there
        let is_known_to_lack_it = repo.is_public()
            && self
                .holders_of(rid)
                .is_some_and(|holders| !holders.contains(&node.node_id));
        match is_known_to_lack_it && says_it_has_none(&said, &node.node_id) {
            true => Reply::HasNone,
            false => Reply::Failed(Failure {
                why: why_it_failed(&said, &node.node_id),
                said: last_lines(&said),
            }),
        }
    }

    /// The other nodes known to announce a repository, or `None` when `rad` cannot say.
    ///
    /// A node announces what it holds as soon as it connects, so this is asked after a fetch.
    fn holders_of(&self, rid: &str) -> Option<BTreeSet<String>> {
        let mut holders = self.rad.holders(rid).ok()?;
        holders.remove(self.own_node_id);
        Some(holders)
    }

    /// Runs one fetch, and returns what `rad` said.
    ///
    /// The exit code says nothing, because `rad sync --fetch` exits 0 with nothing fetched. Only
    /// a repository in storage is a copy.
    fn fetch(&self, rid: &str, node_id: &str) -> String {
        match self.rad.fetch(rid, node_id, FETCH_TIMEOUT) {
            Ok(said) => format!("{}\n{}", said.stdout, said.stderr),
            Err(e) => e.one_line(),
        }
    }

    /// Deletes the copy an earlier node handed over when the one in storage has the same refs.
    /// The one in storage stays, because the running node would fetch it again.
    fn drop_an_equal_copy(&mut self, rid: &str) {
        let here = refs_of(&self.home.repository_path(rid));
        if let Some(known) = self.fetched.copies.get_mut(rid) {
            known.retain(|copy| {
                here.is_none() || refs_of(copy) != here || std::fs::remove_dir_all(copy).is_err()
            });
        }
    }

    /// Moves what a stopped node fetched out of its home, and deletes the home for the next one.
    fn keep_copies(&mut self, repos: &[&RepoRecord]) -> Contact {
        let nth = std::fs::read_dir(&self.kept).map_or(0, Iterator::count);
        let to = self.kept.join(nth.to_string());
        if !self.home.probe_node_state().is_stopped() {
            return self.still_running();
        }
        if let Err(e) = once_closed(|| std::fs::rename(self.home.storage(), &to)) {
            return self.stuck(format!(
                "what it handed over could not be kept for the comparison: {e}"
            ));
        }
        for repo in repos {
            let copy = to.join(repo.rid.strip_prefix("rad:").unwrap_or(&repo.rid));
            if copy.is_dir() {
                let known = self.fetched.copies.entry(repo.rid.clone()).or_default();
                known.push(copy);
            }
        }
        self.clear(Contact::Reached)
    }

    /// Deletes the home of a node that stopped, and returns `contact` when that worked.
    fn clear(&mut self, contact: Contact) -> Contact {
        if !self.home.probe_node_state().is_stopped() {
            return self.still_running();
        }
        match once_closed(|| std::fs::remove_dir_all(self.home.path())) {
            Ok(()) => contact,
            Err(e) => self.stuck(Error::io(self.home.path(), e).one_line()),
        }
    }

    /// Ends the asking over a node that did not stop, which `Running` has warned about.
    fn still_running(&mut self) -> Contact {
        self.fetched.stopped = Some("the node that asks the network did not stop".to_string());
        Contact::Stuck
    }
}

/// Every ref of a repository with its commit, or `None` when git cannot read them.
fn refs_of(copy: &Path) -> Option<BTreeSet<(String, String)>> {
    let refs = Git::new().refs(copy).ok()?.into_iter();
    Some(refs.map(|r| (r.name, r.oid)).collect())
}

/// Whether `rad` reports a fetch from this node. While the node asked is away `rad` can reach
/// another, so a copy that came is not proof.
fn says_it_fetched_from(said: &str, node_id: &str) -> bool {
    said.lines()
        .any(|line| line.contains("Fetched from") && line.contains(node_id))
}

/// Why `rad` could not fetch from a node: the reason it gives beside the node's id, else the
/// last line it printed.
fn why_it_failed(said: &str, node_id: &str) -> String {
    let beside_the_id = format!("{node_id}: ");
    said.lines()
        .find_map(|line| Some(line.split_once(&beside_the_id)?.1))
        .or_else(|| said.lines().rfind(|line| !line.trim().is_empty()))
        .unwrap_or("rad did not say why")
        .trim()
        .trim_start_matches("✗ ")
        .trim_start_matches("Error: ")
        .to_string()
}

/// The end of what `rad` printed, where it says what went wrong.
fn last_lines(said: &str) -> String {
    const SHOWN: usize = 3;
    let lines: Vec<&str> = (said.lines().map(str::trim_end))
        .filter(|line| !line.is_empty())
        .collect();
    lines[lines.len().saturating_sub(SHOWN)..].join("\n")
}

/// Whether `rad` reports that a node closed the fetch before it began.
///
/// A node does that for a repository it does not hold and for one it will not serve to this key,
/// and never says which. It is also what a node with a damaged repository does, so the caller
/// first checks that the node does not announce the repository. Any other failure is no answer,
/// a handshake that timed out included. Revisit when heartwood
/// sends a reason, or rewords this error (`HandshakeError`).
fn says_it_has_none(said: &str, node_id: &str) -> bool {
    said.lines().any(|line| {
        line.contains(node_id)
            && line.contains("fetch handshake")
            && line.contains("connection reset")
    })
}

/// The commit at the tip of this identity's signed refs in a repository, or `None` when it has
/// none there or git cannot read it.
pub fn own_head(git: &Git, git_dir: &Path, node_id: &str) -> Option<String> {
    crate::inventory::sigrefs_by_peer(&git.refs(git_dir).ok()?).remove(node_id)
}

/// The nodes `rad node status` shows as connected.
///
/// Only a row of its table counts, because the node's log is printed below and names every node
/// that went away.
fn connected_nodes<'a>(status: &'a str, own_node_id: &str) -> BTreeSet<&'a str> {
    status
        .lines()
        .filter(|line| line.trim_start().starts_with('│'))
        .filter(|line| line.contains('✓'))
        .flat_map(|line| line.split(|c: char| !c.is_ascii_alphanumeric()))
        .filter(|word| word.starts_with("z6Mk") && *word != own_node_id)
        .collect()
}

/// Where a copy of a repository is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Network,
    /// The home being restored into, which holds one only under `--force`
    Home,
    Archive,
}

/// A copy of one repository, and the tip of this identity's signed refs in it.
#[derive(Debug, Clone)]
pub struct Copy {
    pub place: Place,
    pub head: Option<String>,
}

/// How the copy a restore installs stands against the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Every node asked answered, one handed over what the archive holds, and none handed
    /// over more.
    NothingSaysOtherwise,
    /// Every node asked answered, and a copy newer than the archive's was restored.
    NewerCopy,
    /// The restored copy holds work that no node that answered has. A lagging node looks the
    /// same as unannounced work, so this counts as not compared.
    Ahead,
    /// Two copies hold signed work that the other lacks. The history has already split.
    Split,
    /// No configured node handed over a copy, and no other node is known to announce one.
    NothingToCompare,
    /// A configured node gave no answer, or none has a copy and another node announces one, or
    /// git could not compare what came.
    NotChecked,
}

impl Standing {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NothingSaysOtherwise => {
                "no copy the nodes in your config handed over has work of yours missing here"
            }
            Self::NewerCopy => "a copy newer than the archive's was restored",
            Self::Ahead => "holds work of yours that no node that answered has",
            Self::Split => "holds only one side of your sigrefs, which have diverged",
            Self::NothingToCompare => "no node in your config handed over a copy",
            Self::NotChecked => "not checked",
        }
    }

    /// The id a script matches on as `standingId`, frozen once released. `as_str` is wording
    /// and may change.
    pub fn id(self) -> &'static str {
        match self {
            Self::NothingSaysOtherwise => "nothing-reported-otherwise",
            Self::NewerCopy => "newer-copy-restored",
            Self::Ahead => "ahead",
            Self::Split => "at-risk",
            Self::NothingToCompare => "nothing-to-compare",
            Self::NotChecked => "not-checked",
        }
    }
}

/// Which copy to install, and what that says about the others.
#[derive(Debug, PartialEq, Eq)]
pub struct Choice {
    /// An index into the copies `choose` was given
    pub winner: usize,
    pub standing: Standing,
    /// The copies that hold something the winner lacks, whoever wrote it, or may do. A restore
    /// keeps each of them as a file.
    pub keep: Vec<usize>,
}

/// What `choose` asks about two copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Question {
    /// Whether the first holds the tip of the user's signed refs in the second.
    OwnWork,
    /// Whether the first holds every tip in the second, of any peer.
    EveryTip,
}

/// Picks the copy that holds the most of this identity's signed work, and among equals one that
/// holds everything the others do.
///
/// `copies` is in order of preference, the network's first, because writing on any other of two
/// split histories is refused by the nodes that hold the network's. A later copy wins only when
/// it holds everything the earlier one does. An answer `ask` cannot give never moves the choice.
///
/// Without `is_answered`, which is [`Fetched::is_answered`], no standing says that all is well.
/// `is_announced_elsewhere` says that a node outside the config announces the repository. That
/// counts only when no configured node handed over a copy as new as the archive's, because most
/// public repositories have such a node, and a warning about each of them is one nobody reads.
/// An older copy is [`Standing::Ahead`] either way.
pub fn choose(
    copies: &[Copy],
    is_answered: bool,
    is_announced_elsewhere: bool,
    mut ask: impl FnMut(Question, usize, usize) -> Result<Answer>,
) -> Result<Choice> {
    let mut holds = |one: usize, other: usize| -> Result<Answer> {
        Ok(match (&copies[one].head, &copies[other].head) {
            (_, None) => Answer::Yes,
            (None, Some(_)) => Answer::No,
            (Some(a), Some(b)) if git::same_oid(a, b) => Answer::Yes,
            (Some(_), Some(_)) => ask(Question::OwnWork, one, other)?,
        })
    };
    let is_same = |one: usize, other: usize| match (&copies[one].head, &copies[other].head) {
        (Some(a), Some(b)) => git::same_oid(a, b),
        (None, None) => true,
        _ => false,
    };

    let mut winner = 0;
    for next in 1..copies.len() {
        if !is_same(winner, next)
            && holds(winner, next)? != Answer::Yes
            && holds(next, winner)? == Answer::Yes
        {
            winner = next;
        }
    }
    let (mut is_split, mut is_unknown) = (false, false);
    for other in (0..copies.len()).filter(|other| *other != winner) {
        match holds(winner, other)? {
            Answer::Yes => {}
            Answer::No => is_split = true,
            Answer::CouldNotAsk { .. } => is_unknown = true,
        }
    }

    // The archive goes first among equals, because it needs no second bundle
    let archive = copies.iter().position(|copy| copy.place == Place::Archive);
    let mut equals: Vec<usize> = (0..copies.len()).filter(|i| is_same(*i, winner)).collect();
    equals.sort_by_key(|i| Some(*i) != archive);
    let mut lacks = |one: usize| -> Result<Vec<usize>> {
        let mut lacking = Vec::new();
        for other in (0..copies.len()).filter(|other| *other != one) {
            if ask(Question::EveryTip, one, other)? != Answer::Yes {
                lacking.push(other);
            }
        }
        Ok(lacking)
    };
    winner = equals[0];
    let mut keep = lacks(winner)?;
    for equal in &equals[1..] {
        if !keep.iter().any(|other| equals.contains(other)) {
            break;
        }
        let lacking = lacks(*equal)?;
        if !lacking.iter().any(|other| equals.contains(other)) {
            (winner, keep) = (*equal, lacking);
        }
    }

    let mut from_network = (0..copies.len()).filter(|i| copies[*i].place == Place::Network);
    let standing = if is_split {
        Standing::Split
    } else if is_unknown {
        Standing::NotChecked
    } else if from_network.clone().next().is_none() {
        Standing::NothingToCompare
    } else if !from_network.any(|i| is_same(i, winner)) {
        Standing::Ahead
    } else if archive.is_some_and(|archive| is_same(archive, winner)) {
        Standing::NothingSaysOtherwise
    } else {
        Standing::NewerCopy
    };
    Ok(Choice {
        winner,
        standing: match standing {
            Standing::Split | Standing::Ahead => standing,
            _ if !is_answered => Standing::NotChecked,
            Standing::NothingToCompare if is_announced_elsewhere => Standing::NotChecked,
            _ => standing,
        },
        keep,
    })
}

/// Whether the first start of a node on this copy signs the user's refs again.
///
/// A node does that to refs an older rad signed, and to refs signed only once. The copy it signs
/// then differs from one another machine signed again, so if another copy is newer the history
/// splits. Refs in the current form name their predecessor in the signed list. Unreadable refs
/// answer yes, because the caller only warns. Revisit when heartwood adds a feature level above
/// `parent`, because its nodes then sign these again as well.
pub fn is_signed_again_on_start(git: &Git, git_dir: &Path, head: &str) -> bool {
    match git.file_in(git_dir, head, "refs") {
        Ok(Some(signed)) => !signed.contains(" refs/rad/sigrefs-parent"),
        _ => true,
    }
}

/// Whether the repository at `git_dir` holds `other` in the history of `own`.
///
/// `git merge-base` exits 128 both for a commit that is missing here, which means "no", and for
/// a repository it cannot read, which means nothing. `own` is the control, so a repository that
/// cannot produce it either is read as broken.
pub fn history_holds(git: &Git, git_dir: &Path, own: &str, other: &str) -> Result<Answer> {
    // `merge-base` takes no `--`, so a value shaped like a flag never reaches it
    if !git::names_an_oid(own) || !git::names_an_oid(other) {
        return Ok(Answer::CouldNotAsk {
            said: "a recorded commit is not a commit id".to_string(),
        });
    }
    let answer = git.is_ancestor(git_dir, other, own)?;
    if matches!(answer, Answer::CouldNotAsk { .. })
        && git.holds_object(git_dir, other)? == Answer::No
        && git.holds_object(git_dir, own)? == Answer::Yes
    {
        return Ok(Answer::No);
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every standing id, as the exact string a script matches on. The second copy is on
    /// purpose, so an edit to `Standing::id` takes two edits to ship.
    #[test]
    fn standing_ids_are_pinned_because_scripts_match_on_them() {
        for (standing, spelled) in [
            (Standing::NothingSaysOtherwise, "nothing-reported-otherwise"),
            (Standing::NewerCopy, "newer-copy-restored"),
            (Standing::Ahead, "ahead"),
            (Standing::Split, "at-risk"),
            (Standing::NothingToCompare, "nothing-to-compare"),
            (Standing::NotChecked, "not-checked"),
        ] {
            assert_eq!(standing.id(), spelled);
        }
    }

    /// Runs `choose` over copies written as `<own work>/<a peer's work>`, each a path in one
    /// tree, so `ab` holds `a`, and `ab` and `ac` have split. `?` is a copy git cannot read, and
    /// nothing before the slash is no work of the user's. Returns the place of the copy
    /// installed, the standing, and the places of the copies kept.
    fn chosen(copies: &[(Place, &str)], is_answered: bool) -> (Place, Standing, Vec<Place>) {
        let parts: Vec<(&str, &str)> = copies
            .iter()
            .map(|(_, held)| held.split_once('/').unwrap_or((held, "")))
            .collect();
        let copies: Vec<Copy> = copies
            .iter()
            .zip(&parts)
            .map(|((place, _), (own, _))| Copy {
                place: *place,
                head: (!own.is_empty()).then(|| (*own).to_string()),
            })
            .collect();
        let choice = choose(&copies, is_answered, false, |question, one, other| {
            let ((own, peer), (other_own, other_peer)) = (parts[one], parts[other]);
            let holds = own.starts_with(other_own)
                && (question == Question::OwnWork || peer.starts_with(other_peer));
            Ok(match holds {
                _ if own == "?" || other_own == "?" => Answer::CouldNotAsk {
                    said: String::new(),
                },
                true => Answer::Yes,
                false => Answer::No,
            })
        })
        .expect("nothing here fails");
        (
            copies[choice.winner].place,
            choice.standing,
            choice.keep.iter().map(|i| copies[*i].place).collect(),
        )
    }

    /// An archive over newer or split work costs the user's history, and a copy that is neither
    /// installed nor kept is gone.
    #[test]
    fn the_newest_copy_is_installed_and_what_it_lacks_is_kept() {
        use Place::{Archive, Home, Network};
        for (copies, expected) in [
            // The archive and the network agree
            (
                vec![(Network, "a"), (Archive, "a")],
                (Archive, Standing::NothingSaysOtherwise, vec![]),
            ),
            (
                vec![(Network, "ab"), (Archive, "a")],
                (Network, Standing::NewerCopy, vec![]),
            ),
            // A lagging node answers first and a current one second
            (
                vec![(Network, "a"), (Network, "abc"), (Archive, "ab")],
                (Network, Standing::NewerCopy, vec![]),
            ),
            // One node agrees, so the lagging one does not matter
            (
                vec![(Network, "a"), (Network, "ab"), (Archive, "ab")],
                (Archive, Standing::NothingSaysOtherwise, vec![]),
            ),
            // The only answer lags, or has none of the user's work
            (
                vec![(Network, "a"), (Archive, "ab")],
                (Archive, Standing::Ahead, vec![]),
            ),
            (
                vec![(Network, ""), (Archive, "a")],
                (Archive, Standing::Ahead, vec![]),
            ),
            (
                vec![(Network, "ab"), (Archive, "ac")],
                (Network, Standing::Split, vec![Archive]),
            ),
            // No node holds it
            (
                vec![(Archive, "a")],
                (Archive, Standing::NothingToCompare, vec![]),
            ),
            (
                vec![(Network, "?"), (Archive, "a")],
                (Network, Standing::NotChecked, vec![Archive]),
            ),
            // Under `--force` the home holds a copy too
            (
                vec![(Home, "ab"), (Archive, "a")],
                (Home, Standing::NothingToCompare, vec![]),
            ),
            (
                vec![(Home, "a"), (Archive, "ab")],
                (Archive, Standing::NothingToCompare, vec![]),
            ),
            (
                vec![(Home, "ab"), (Archive, "ac")],
                (Home, Standing::Split, vec![Archive]),
            ),
            (
                vec![(Network, "ab"), (Home, "ab"), (Archive, "a")],
                (Network, Standing::NewerCopy, vec![]),
            ),
            (
                vec![(Network, "a"), (Home, "ab"), (Archive, "a")],
                (Home, Standing::Ahead, vec![]),
            ),
            // A peer wrote since the backup
            (
                vec![(Network, "a/xy"), (Archive, "a/x")],
                (Network, Standing::NothingSaysOtherwise, vec![]),
            ),
            (
                vec![(Home, "a/xy"), (Archive, "a/x")],
                (Home, Standing::NothingToCompare, vec![]),
            ),
            // The user's work is equal, and each copy has peers' work the other lacks
            (
                vec![(Home, "a/xy"), (Archive, "a/xz")],
                (Archive, Standing::NothingToCompare, vec![Home]),
            ),
            // The newer copy of the user's work lacks a peer's
            (
                vec![(Network, "ab/x"), (Home, "a/xy"), (Archive, "a/x")],
                (Network, Standing::NewerCopy, vec![Home]),
            ),
            // The user first wrote in it after the backup
            (
                vec![(Network, "a/x"), (Archive, "/x")],
                (Network, Standing::NewerCopy, vec![]),
            ),
        ] {
            assert_eq!(chosen(&copies, true), expected, "{copies:?}");
        }
    }

    /// The all-clear is what tells a user to start the node, and a node that never answered may
    /// be the one with the newer work.
    #[test]
    fn without_an_answer_from_every_node_no_standing_says_all_is_well() {
        use Place::{Archive, Home, Network};
        for (copies, expected) in [
            (vec![(Network, "a"), (Archive, "a")], Standing::NotChecked),
            (vec![(Network, "ab"), (Archive, "a")], Standing::NotChecked),
            (vec![(Archive, "a")], Standing::NotChecked),
            (vec![(Home, "ab"), (Archive, "a")], Standing::NotChecked),
            (vec![(Network, "a"), (Archive, "ab")], Standing::Ahead),
            (vec![(Network, "ab"), (Archive, "ac")], Standing::Split),
        ] {
            assert_eq!(chosen(&copies, false).1, expected, "{copies:?}");
        }
        assert!(!Fetched::default().is_answered("rad:z1"));
    }

    /// Lines rad 1.10.3 prints for a seed that lacks the repository, and for one whose copy is
    /// damaged. Taking the second for the first gives the all-clear over a node nobody heard.
    #[test]
    fn only_a_node_that_closed_the_fetch_at_once_says_it_has_none() {
        let closed = "\
✗ Target not met: could not fetch from [z6MkSeed], and required 1 more seed(s)
✗ Error: z6MkSeed: an I/O error occurred during the fetch handshake (connection reset)";
        let busy = "\
✗ Error: z6MkSeed: an I/O error occurred during the fetch handshake (channel timed out)";
        let damaged = "\
✗ Target not met: could not fetch from [z6MkSeed], and required 2 more seed(s)
✗ Error: z6MkSeed: gix fetch error: Could not decode server reply";
        assert!(says_it_has_none(closed, "z6MkSeed"));
        assert!(!says_it_has_none(closed, "z6MkOther"));
        assert!(!says_it_has_none(busy, "z6MkSeed"));
        assert!(!says_it_has_none(damaged, "z6MkSeed"));
        assert!(!says_it_has_none("", "z6MkSeed"));
        assert_eq!(
            why_it_failed(&format!("{damaged}\n🌱 Fetched from z6MkOther"), "z6MkSeed"),
            "gix fetch error: Could not decode server reply"
        );
    }

    /// `git merge-base` gives one exit code for a commit that is absent and a repository that is
    /// broken. Only the first is a reason to call the histories split.
    #[test]
    fn a_commit_missing_from_a_history_is_told_from_a_repository_git_cannot_read() {
        let git = Git::new();
        assert!(git.is_available(), "these tests drive the real git");
        let scratch = crate::key::tests::TestScratch::create("history-holds");
        let (git_dir, first, second) = crate::git::tests::two_commits(&scratch);
        let absent = "b".repeat(40);
        let asked =
            |dir: &Path, other: &str| history_holds(&git, dir, &second, other).expect("git runs");

        assert_eq!(asked(&git_dir, &first), Answer::Yes);
        assert_eq!(asked(&git_dir, &absent), Answer::No);
        assert!(matches!(
            asked(&git_dir, "--all"),
            Answer::CouldNotAsk { .. }
        ));
        let nowhere = scratch.path_of("nowhere");
        assert!(matches!(
            asked(&nowhere, &first),
            Answer::CouldNotAsk { .. }
        ));
    }

    /// Lines rad 1.10.3 prints. Reading a node that went away as connected ends the wait for it,
    /// and what it holds is never fetched.
    #[test]
    fn only_a_ticked_node_other_than_this_one_counts_as_connected() {
        let status = "\
✓ Node is running with Node ID z6MkOwn and not configured to listen for inbound connections.
│ z6MkUp     127.0.0.1:8776   ✓   ↗   420 millisecond(s) │
│ z6MkDown   127.0.0.1:8777   ✗   ↗   420 millisecond(s) │
       ✓ … connected    ✗ … disconnected
2026-12-22T03:28:46+01:00 INFO  service  Disconnected from z6MkDown (connection reset)";
        assert_eq!(
            connected_nodes(status, "z6MkOwn"),
            BTreeSet::from(["z6MkUp"])
        );
    }
}
