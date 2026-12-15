# rad backup on NixOS

For a node that nixpkgs' `services.radicle` runs, the flake's NixOS module backs it up as `services.radicle.backup`. It needs nixpkgs 26.05 or later.

```nix
{
  inputs.rad-backup.url = "github:maninak/radicle-backup"; # add /v<version> to pin a release

  outputs = { nixpkgs, rad-backup, ... }: {
    nixosConfigurations.seed = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        rad-backup.nixosModules.default
        {
          services.radicle.backup = {
            enable = true;
            directory = "/mnt/backups/radicle"; # must exist, owned by the radicle user
            recipients = [ "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p" ];
          };
        }
      ];
    };
  };
}
```

Set exactly one of `recipients`, `passphraseFile` (a path outside the Nix store, read as a systemd credential) and `plaintext`. `tier` and `keep` work as in the README, `startAt` takes a systemd calendar event like `--every` does, and `environment` takes the variables under "Configuration" there, except a passphrase, which the module refuses because the unit file is readable by every user. Use `passphraseFile`. `--stop-node` in `extraArgs` is refused too, because rad-backup would restart the node outside its unit.

## How a run works

`rad-backup.service` runs as the `radicle` user once the timer fires, after `radicle-node.service`. The node reads its private key from a systemd credential, never from its home, so the run is handed the same credential and finds the key where it expects it. The run can read the node's storage and write only the node's `node/` directory (its databases and control socket), `directory` and its own state record in `/var/lib/rad-backup`. It has no network. Its working files, which hold every repository unencrypted, go to the unit's private `/var/tmp`, which goes when the unit stops.

If the backup disk is listed in `fileSystems`, the run waits for it to mount and fails if it cannot. Point `directory` at a folder on the disk, not at its mount point, so a missing disk leaves no folder to write into. `systemctl start rad-backup` runs one now, `journalctl -u rad-backup` shows each run's report, and a configuration switch does not interrupt a run.

## Restoring onto such a node

`rad backup restore` does not restore into a node whose key is a credential, so use the archive's own script. It needs `age`, `zstd`, `git` and `jq` (the last optional), none of which the module installs, and the `radicle` user must own what it unpacks:

```sh
sudo systemctl stop radicle-node
d=$(sudo -u radicle mktemp -d) && cd "$d"
nix shell nixpkgs#age nixpkgs#zstd nixpkgs#git nixpkgs#jq -c sh -c '
  age -d -i <your identity file> /mnt/backups/radicle/<archive>.tar.zst.age | zstd -dc | sudo -u radicle tar -x &&
  sudo -u radicle env PATH="$PATH" sh restore.sh /var/lib/radicle'
```

(For a passphrase-encrypted archive, leave out `-i` and `age` asks for the passphrase.) The script puts the repositories and databases in the home and the private key at `/var/lib/radicle/keys/radicle`. A node on NixOS reads neither the key nor `config.json` nor `keys/radicle.pub` from there. Its settings come from `services.radicle.settings`, so copy what you want back from the archive's `config.json` into it, and set `publicKey` to the archive's `keys/radicle.pub`. Give the node the key the way it gets one now:

- `services.radicle.privateKey` is a path outside the Nix store: replace the file it names with this key.
- It is a path in the Nix store, or unset: change it, or put the key in the credential `dev.radicle.node.secret`: `sudo install -m 0400 -o root keys/radicle /etc/credstore/dev.radicle.node.secret`. If you keep credentials encrypted, use `systemd-creds encrypt --name=dev.radicle.node.secret keys/radicle /etc/credstore.encrypted/dev.radicle.node.secret` instead.
- It is a credential name: the key goes to `/etc/credstore/<name>` or `/etc/credstore.encrypted/<name>` the same way.

Then delete what holds the key in the clear, because `/tmp` is on disk and survives reboots: `sudo rm /var/lib/radicle/keys/radicle` and the directory `$d` and its contents. Start the node. A key that has a passphrase needs that passphrase handed over as `services.radicle.privateKeyPassphrase` says. Never run two nodes with this key at once.
