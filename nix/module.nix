# A daily backup of the node that nixpkgs' `services.radicle` runs, as `services.radicle.backup`
# beside its `ci`, `httpd` and `node`.
self:
{
  config,
  lib,
  options,
  pkgs,
  utils,
  ...
}:
let
  cfg = config.services.radicle.backup;
  node = config.systemd.services.radicle-node.serviceConfig;
  radHome = "/var/lib/radicle";
  # The name `services.radicle` gives the private key's credential
  keyCredential = "dev.radicle.node.secret";
  # An ImportCredential, LoadCredential or LoadCredentialEncrypted entry that yields the key:
  # `name` or `name:source`
  isKeyCredential =
    entry:
    entry == keyCredential
    || lib.hasPrefix "${keyCredential}:" entry
    || lib.hasSuffix ":${keyCredential}" entry;
  # Where `directory` lies if it is under a home that ProtectHome hides
  underHome = lib.any (p: lib.hasPrefix p cfg.directory) [
    "/home/"
    "/root/"
    "/run/user/"
  ];
  encryptions = lib.count (on: on) [
    (cfg.recipients != [ ])
    (cfg.passphraseFile != null)
    cfg.plaintext
  ];
in
{
  options.services.radicle.backup = {
    enable = lib.mkEnableOption "a scheduled backup of the node `services.radicle` runs";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.rad-backup;
      defaultText = lib.literalMD "rad-backup from this flake";
      description = "The rad-backup package.";
    };

    directory = lib.mkOption {
      type = lib.types.pathWith {
        absolute = true;
        inStore = false;
      };
      example = "/mnt/backups/radicle";
      description = ''
        Where archives go. It must exist and be writable by the `radicle` user. Put it on
        another disk, or in a directory something already copies off this machine, because an
        archive on the disk it protects does not survive that disk.
      '';
    };

    tier = lib.mkOption {
      type = lib.types.enum [
        "identity"
        "state"
        "full"
      ];
      default = "state";
      description = "How much to include. See the README's \"What gets backed up\".";
    };

    keep = lib.mkOption {
      type = lib.types.nullOr lib.types.ints.positive;
      default = 14;
      description = "Keep this many of the node's archives in `directory`, deleting older ones. `null` keeps all.";
    };

    recipients = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p" ];
      description = ''
        Public keys to encrypt each archive to: `age1...` or ssh. This machine then holds
        nothing that can open its own archives. Set this, `passphraseFile` or `plaintext`.
      '';
    };

    passphraseFile = lib.mkOption {
      type = lib.types.nullOr (
        lib.types.pathWith {
          absolute = true;
          inStore = false;
        }
      );
      default = null;
      example = "/etc/secrets/radicle-backup-passphrase";
      description = ''
        A file holding the archive passphrase, as an absolute path outside the Nix store. The
        run reads it as a systemd credential, so the `radicle` user need not be able to read
        it. Set this, `recipients` or `plaintext`.
      '';
    };

    plaintext = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Write unencrypted archives, which hold the node's private key in the clear. Only for a
        `directory` that something else encrypts. Set this, `recipients` or `passphraseFile`.
      '';
    };

    startAt = lib.mkOption {
      type = lib.types.str;
      default = "daily";
      example = "*-*-* 03:00:00";
      description = "When to run, as a systemd calendar event. Each run starts up to an hour later, so many machines do not back up at once.";
    };

    extraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "More command-line arguments.";
    };

    environment = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      description = ''
        More settings, which rad-backup reads from the environment (see "Configuration" in its
        README). The options above win over the same variable here. Never put a passphrase here,
        because the unit file is readable by every user. Use `passphraseFile`.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        # nixpkgs 25.11 and older have `privateKeyFile` and no credential names, which this
        # module's key hand-over depends on
        assertion = options.services.radicle ? privateKey;
        message = "services.radicle.backup needs nixpkgs 26.05 or later, whose services.radicle has privateKey and loads the key as the credential dev.radicle.node.secret. Older releases have privateKeyFile instead.";
      }
      {
        assertion = config.services.radicle.enable;
        message = "services.radicle.backup backs up the node services.radicle runs, so it needs services.radicle.enable.";
      }
      {
        assertion = encryptions == 1;
        message = "services.radicle.backup needs exactly one of recipients, passphraseFile and plaintext.";
      }
      {
        assertion =
          !(cfg.environment ? RAD_BACKUP_PASSPHRASE)
          && !(cfg.environment ? RAD_BACKUP_IDENTITY_PASSPHRASE)
          && !(cfg.environment ? RAD_PASSPHRASE);
        message = "services.radicle.backup.environment must not hold RAD_BACKUP_PASSPHRASE, RAD_BACKUP_IDENTITY_PASSPHRASE or RAD_PASSPHRASE: use passphraseFile for the archive, because a value here is world-readable in the Nix store.";
      }
      {
        assertion = !(lib.elem "--stop-node" cfg.extraArgs);
        message = "services.radicle.backup.extraArgs must not hold --stop-node: stop radicle-node.service around the run instead, because rad-backup would restart the node outside its unit.";
      }
    ];

    environment.systemPackages = [ cfg.package ];

    systemd.services.rad-backup = {
      description = "Back up the Radicle node";
      documentation = [ "man:rad-backup(1)" ];
      after = [ "radicle-node.service" ];
      # A switch to a new configuration during a run must not kill it and start it over
      restartIfChanged = false;
      # An unmounted backup disk would leave an empty directory on the disk being protected,
      # and the archive would end up there
      unitConfig.RequiresMountsFor = [ cfg.directory ];
      path = [ pkgs.gitMinimal ];
      environment =
        cfg.environment
        // {
          RAD = lib.getExe' config.services.radicle.package "rad";
          RAD_HOME = radHome;
          HOME = radHome;
          RAD_BACKUP_DIR = cfg.directory;
          RAD_BACKUP_TIER = cfg.tier;
          # The run's working files hold every repository unencrypted, and a run that is killed
          # can leave them behind. The default puts them beside the Radicle home, which this unit
          # cannot write to. Here they are in its private /var/tmp, which goes when it stops.
          RAD_BACKUP_TEMP_DIR = "/var/tmp";
          # Where rad-backup keeps its record of the last archive
          XDG_STATE_HOME = "/var/lib/rad-backup";
        }
        // lib.optionalAttrs (cfg.keep != null) { RAD_BACKUP_KEEP = toString cfg.keep; }
        // lib.optionalAttrs (cfg.passphraseFile != null) {
          RAD_BACKUP_PASSPHRASE_FILE = "%d/passphrase";
        };
      serviceConfig = {
        Type = "oneshot";
        User = config.users.users.radicle.name;
        Group = config.users.groups.radicle.name;
        ExecStart = utils.escapeSystemdExecArgs (
          [
            (lib.getExe cfg.package)
            "--yes"
          ]
          ++ lib.concatMap (key: [
            "--recipient"
            key
          ]) cfg.recipients
          ++ lib.optional cfg.plaintext "--plaintext"
          ++ cfg.extraArgs
        );
        # The node gets its private key as a credential and never finds it in its home, so the
        # run takes the same credential and mounts it where rad-backup reads the key. Only that
        # one, not the key's passphrase the node also imports, which a backup never needs.
        ImportCredential = lib.filter isKeyCredential (node.ImportCredential or [ ]);
        LoadCredentialEncrypted = lib.filter isKeyCredential (node.LoadCredentialEncrypted or [ ]);
        LoadCredential =
          lib.filter isKeyCredential (node.LoadCredential or [ ])
          ++ lib.optional (cfg.passphraseFile != null) "passphrase:${cfg.passphraseFile}";
        # A tmpfs under keys/, so the mount point for the key is made there and not as an empty
        # file in the node's home, where `rad` would take it for a broken key
        TemporaryFileSystem = [ "${radHome}/keys" ];
        # `services.radicle` mounts config.json and the public key into the node's own
        # namespace only, so without the same mounts the archive would include neither. Its
        # other mounts are for the node's chroot and stay behind.
        BindReadOnlyPaths =
          lib.filter (
            e: lib.hasSuffix ":${radHome}/config.json" e || lib.hasSuffix ":${radHome}/keys/radicle.pub" e
          ) (node.BindReadOnlyPaths or [ ])
          ++ [
            # The leading `-` lets the run start without the credential, so rad-backup's own
            # message for a missing key shows and not systemd's mount error
            "-/run/credentials/rad-backup.service/${keyCredential}:${radHome}/keys/radicle"
          ];
        # Reading storage and compressing it is never more urgent than serving
        Nice = 10;
        IOSchedulingClass = "idle";
        # `/var/lib/rad-backup`, which holds the record of the last archive
        StateDirectory = "rad-backup";
        UMask = "0077";
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        # Nothing here touches the network. `rad` reaches the node over its control socket,
        # which a path on the filesystem names, so it needs no network namespace's help.
        PrivateNetwork = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        CapabilityBoundingSet = "";
        SystemCallFilter = [ "@system-service" ];
        SystemCallArchitectures = "native";
        LockPersonality = true;
        RestrictNamespaces = true;
        RestrictSUIDSGID = true;
        RestrictRealtime = true;
        ProtectSystem = "strict";
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        # A `directory` under a home is reached through a bind mount, as radicle-seed-prune does
        ProtectHome = if underHome then "tmpfs" else true;
        BindPaths = lib.optional underHome cfg.directory;
        # Storage is only read. Writes go to the two places below and to `directory`.
        ReadOnlyPaths = [ "${radHome}/storage" ];
        ReadWritePaths = [
          # Opening the node's databases takes their write-ahead log's shared memory file
          "${radHome}/node"
          cfg.directory
        ];
      };
    };

    systemd.timers.rad-backup = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = cfg.startAt;
        # A machine that was off at the appointed hour backs up when it comes back
        Persistent = true;
        RandomizedDelaySec = "1h";
      };
    };
  };
}
