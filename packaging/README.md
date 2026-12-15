# Packaging

What ships, how it is built, and what is not wired up yet.

| Channel | State | Built by |
|---|---|---|
| `.deb` (amd64, arm64) | Working | `just deb` locally, the `packages` job on every push to master and on a tag |
| Signed apt repository | Working | `packaging/apt/publish.sh`, run by the `apt` job |
| Tarballs (linux musl, macOS, x86_64 and aarch64) | Working | the `binaries` job |
| Windows `.zip` (x86_64-msvc) | Working, with the caveats in the README | the `binaries` job |
| FreeBSD tarball (x86_64) | Working | the `binaries` job |
| Signed `sha256sums.txt` | Working | `packaging/release/sign.sh`, run by the `release` job |
| Nix flake | Working | `nix build`, checked twice by the `nix` job |
| crates.io | Working | the `crate` job |
| `.rpm` | Metadata written, needs `cargo generate-rpm` in CI | `just rpm` locally |
| Homebrew | Template only, needs a tap repository | `packaging/homebrew/render.sh` |
| AUR | Template only, needs an AUR account and repository | `packaging/aur/render.sh` |

## The generated files

`packaging/generated/` holds the man pages, the shell completions, the `rad-restore` symlink and the Debian changelog. They are built by `just generated` and never committed, so a completion file cannot go stale against the binary.

## The apt repository

A static tree in a Cloudflare R2 bucket, served at <https://apt.radicle.tools>, signed with a key held in the `APT_GPG_PRIVATE_KEY` secret. `Origin` and `Label` are both `radicle-tools`, which is what lets `unattended-upgrades` target it without also targeting everything else a machine has configured. `publish.sh` explains how it builds the indexes and why it uploads them in the order it does.

To judge a tree, let apt read it. Nothing else exercises the signature and the hashes the way a client will:

```sh
tree=<a directory holding pubkey.asc, dists/ and pool/>
d=$(mktemp -d) && mkdir -p "$d/lists/partial" "$d/cache"
echo "deb [signed-by=$tree/pubkey.asc] file://$tree stable main" > "$d/sources.list"
apt-get update -o Dir::Etc::sourcelist="$d/sources.list" \
               -o Dir::Etc::sourceparts=/dev/null \
               -o Dir::State::Lists="$d/lists" \
               -o Dir::Cache="$d/cache"
```

It exits 0 having fetched `InRelease` and `Packages`. It exits 100 on a signature from a key the source does not name, and on an index whose hashes do not match the signed `Release`. For the published tree, save <https://apt.radicle.tools/pubkey.asc> to a file, point `signed-by` at that file and the source at the URL.

## Release signatures

Every release ships `sha256sums.txt` and `sha256sums.txt.sig`, an ssh signature made by the key in `packaging/release/allowed_signers` under the namespace `radicle.tools`. ssh rather than GPG, because every Radicle user already has an ssh key.

```sh
./packaging/release/sign.sh   <directory holding sha256sums.txt>   # RELEASE_SIGNING_KEY, or the agent
./packaging/release/verify.sh <directory holding both files>       # what a downloader runs
```

`verify.sh` fails on an unlisted signer and on a tampered file.

The signing keys live as CI secrets, and neither is a Radicle identity key: both are read unattended, and a Radicle identity cannot be reissued. A release missing them still builds and publishes every artifact they do not sign or host, and the run says which it skipped.

## Reproducible builds

`just repro` builds twice from a clean tree and compares the hashes. CI does the same in the `reproducible` job, and the `nix` job builds the flake twice and compares store paths. What makes it hold: a pinned toolchain in `rust-toolchain.toml`, `codegen-units = 1` and fat LTO, `SOURCE_DATE_EPOCH` taken from the commit, and `--remap-path-prefix` for the checkout, the cargo registry and the std source (which a toolchain with the `rust-src` component would otherwise name by the builder's rustup path). The remapping goes through `CARGO_ENCODED_RUSTFLAGS` rather than `RUSTFLAGS`, because `RUSTFLAGS` splits on whitespace and a checkout path may contain a space.

The release binaries for the cross targets are built by `just build-cross`. cross mounts the host toolchain into its container and, on any run after the one that installed the target, adds the `rust-src` component to it. With that component present rustc names std's source `/rust/lib/rustlib/src/...` where a fresh toolchain writes `/rustc/<hash>/library/...`, so the build that installs the target and every later one differ, and removing the component first does not help, because cross adds it again. The recipe remaps the first path to the second.

`just repro-musl` builds the x86_64 musl binary twice through that recipe, the second with its own `CARGO_HOME`, and fails on a hash mismatch or if either binary still names `/rust/lib/rustlib/src` or the checkout's path. On a fresh toolchain (target and `rust-src` absent, as on a CI runner) it printed one hash for both builds. Only the x86_64 musl target was built twice. The aarch64 musl and FreeBSD targets go through the same recipe but were not rebuilt. No CI job runs `just repro-musl` yet.

The v0.6.0 binaries came from a plain `cross build --release --locked --target <target>` with the commit's time as `SOURCE_DATE_EPOCH`. A fresh-toolchain run of that command on the v0.6.0 source gave the published x86_64 musl binary. The recipe's binary from the same source and epoch has a different hash. Run the plain command with cross 0.2.5, with `RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS` unset, on a toolchain that has neither the target nor `rust-src` installed, such as a fresh `RUSTUP_HOME`, because cross adds `rust-src` on any run where the target is already there. Releases before v0.6.0 did not pin the build image, and releases before v0.4.1 did not pin the toolchain, so they may not rebuild to the published bytes.
