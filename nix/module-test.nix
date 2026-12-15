# Boots a node run by nixpkgs' `services.radicle`, backs it up with `services.radicle.backup`, and
# checks the archive carries the node's key, which that node holds only as a systemd credential,
# both with the key given as a file and with it, passphrase-protected, in the host's credstore.
{ pkgs, module }:
let
  # A throwaway identity for this test alone, made at build time
  keys = pkgs.runCommand "radicle-test-keys" { nativeBuildInputs = [ pkgs.openssh ]; } ''
    mkdir $out
    ssh-keygen -q -t ed25519 -N "" -C "" -f $out/radicle
    cut -d ' ' -f 1,2 $out/radicle.pub > $out/radicle.pub.bare
    # The same kind of identity, with its key encrypted
    ssh-keygen -q -t ed25519 -N "${keyPassphrase}" -C "" -f $out/radicle-locked
    cut -d ' ' -f 1,2 $out/radicle-locked.pub > $out/radicle-locked.pub.bare
  '';
  keyPassphrase = "correct horse battery";
  archivePassphrase = "correct horse battery staple";
  base =
    { ... }:
    {
      imports = [ module ];
      services.radicle.enable = true;
      services.radicle.backup = {
        enable = true;
        directory = "/var/backup/radicle";
        passphraseFile = "/etc/rad-backup-passphrase";
      };

      # Root-only, so the run can read it only through its credential
      environment.etc."rad-backup-passphrase" = {
        text = archivePassphrase;
        mode = "0400";
      };
      systemd.tmpfiles.rules = [ "d /var/backup/radicle 0700 radicle radicle -" ];
    };
in
pkgs.testers.runNixOSTest {
  name = "rad-backup-module";

  nodes.machine =
    { ... }:
    {
      imports = [ base ];
      services.radicle = {
        privateKey = "${keys}/radicle";
        publicKey = "${keys}/radicle.pub.bare";
        settings.node.alias = "backup-test";
      };
    };

  # A node whose key is not given as an option but found in the host's credstore, where
  # `services.radicle` imports it by default, and whose key has a passphrase
  nodes.locked =
    { ... }:
    {
      imports = [ base ];
      services.radicle = {
        publicKey = "${keys}/radicle-locked.pub.bare";
        settings.node.alias = "backup-locked";
      };
      environment.etc."credstore/dev.radicle.node.secret" = {
        source = "${keys}/radicle-locked";
        mode = "0400";
      };
      environment.etc."credstore/dev.radicle.node.passphrase" = {
        text = keyPassphrase;
        mode = "0400";
      };
    };

  testScript = ''
    import json

    start_all()

    def backs_up(node):
        node.wait_for_unit("radicle-node.service")
        node.wait_for_file("/var/lib/radicle/node/control.sock")

        node.succeed("systemctl start rad-backup.service")
        archive = node.succeed("ls /var/backup/radicle/*.age").strip()
        assert "\n" not in archive, f"one archive expected, got {archive!r}"

        # The key was mounted for the run alone, not left in the node's home as an empty file
        node.fail("test -e /var/lib/radicle/keys/radicle")
        # The run's working files, which hold every repository unencrypted, go to the unit's
        # private /var/tmp and not to the directory the archives are kept in. This checks the
        # setting, since a run that finishes removes its working files either way.
        node.succeed("systemctl show -P Environment rad-backup.service | grep -qF RAD_BACKUP_SCRATCH_DIR=/var/tmp")
        # Each run's report reaches the journal
        node.succeed(f"journalctl -u rad-backup -o cat --no-pager | grep -qF {archive.rsplit('/', 1)[-1]}")

        # --deep unpacks it and checks the private key belongs to the identity on record, and
        # that identity must be the node's own. The JSON report goes to stdout, the text one
        # to stderr.
        env = "RAD_BACKUP_PASSPHRASE_FILE=/etc/rad-backup-passphrase"
        report = json.loads(node.succeed(f"{env} rad-backup verify --deep --json {archive}"))
        assert report["passed"], report
        assert any(c["checkId"] == "private-key" and c["passed"] for c in report["checks"]), report
        did = node.succeed("rad-system self --did").strip()
        assert report["identity"] == did, f"{did} != {report['identity']}"

    backs_up(machine)
    # The run held the key without its passphrase, which the archive keeps encrypted
    backs_up(locked)
  '';
}
