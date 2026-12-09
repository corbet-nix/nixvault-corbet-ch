# nixvault

nixvault is a Nix flake that builds a passphrase-only, per-host disaster-recovery
vault and the tools that maintain it. A vault is a LUKS2 container holding a
compressed, read-write f2fs filesystem. It is created on the host that carries
it, assembled from a manifest of recovery material, and updated by syncing that
manifest into the container. The container is opened only with an operator
passphrase: there is no TPM seal, no keyfile, and no binding to the machine that
created it, so it can be opened on a replacement mainboard or on another machine.

The flake also exports a cluster-plane module for archives that have to keep a
copy of content that may not survive its original, such as web pages and videos.
That module defines declarations into the nixk3s app grammar; it renders no
Kubernetes objects of its own.

This repository is one of the nix* repositories that each own one concern of a
NixOS fleet. The host module consumes [nixfs](#integration-with-family-repositories)
for filesystem facts and [nixhost](#integration-with-family-repositories) for
defensive option reads. The cluster plane is built with nixk3s's consumer
factory.

## Tools

The module installs the host tools below. `nixvault-export-offsite` is
installed unless `nixvault.exportTool.enable` is set to `false`. One
header-pull tool is installed per `nixvault.headerBackupPull` entry.

| Tool | What it does |
|---|---|
| `nixvault-create` | Formats the target with a random, disposable master key, adds the operator's passphrase with `luksAddKey`, opens the container, runs `mkfs.f2fs` on it, closes it, and removes the temporary key slot. Refuses to reformat an existing LUKS container. Never installed as a systemd unit. |
| `nixvault-assemble` | Builds the manifest tree in a scratch sibling of the staging directory and renames it into place. It runs `cryptsetup luksHeaderBackup` against `nixvault.luksVolumes`, copies or imports header backups, and copies the configured `nixvault.sources.*` paths. It does not touch the LUKS container and needs no passphrase. |
| `nixvault-update` | The only tool that writes into the container. It refuses to run unless the staging tree matches `staged-hash`, adopts an already-open mapper or prompts for the passphrase, mounts the f2fs filesystem, runs `rsync --delete --checksum` from the staging tree, releases the reserved compressed blocks that the write allocated, and closes only what it opened. |
| `nixvault-verify` | Compares the two timestamps that need no passphrase (`last-assembled-timestamp`, `last-written-timestamp`) against `nixvault.staleness.maxAgeDays`, and compares `staged-hash` with `committed-hash`. It logs warnings, invokes `nixvault.staleness.alertCommand` if set, and exits 0 whether or not it found warnings. |
| `nixvault-export-offsite` | Copies a vault container, adds a fresh random keyslot to the copy, writes that key to `<destination>.key` with mode 0600, and removes the passphrase keyslot from the copy. The source container is not modified. Refuses to overwrite an existing destination. |
| `nixvault-header-pull-<name>` | One per `nixvault.headerBackupPull` entry. Pulls a remote directory with `rsync` over `ssh` into the entry's `localPath`. |

Neither `nixvault-create` nor `nixvault-update` is exposed as a systemd unit
under its own name. `nixvault-update` can still be run by
`nixvault-commit.service` when `nixvault.commit.enable` is set; that unit
provides no passphrase and only succeeds where the mapper is already open.
`nixvault-assemble` and `nixvault-verify` are driven by systemd timers by
default, and `nixvault-commit` by its timer when enabled; see
[Scheduling](#scheduling-and-tools).

## Flake outputs

The flake supports `x86_64-linux` and `aarch64-linux`.

| Output | Contents |
|---|---|
| `nixosModules.default`, `nixosModules.nixvault` | The host module, for NixOS. Both names refer to the same module value. |
| `systemManagerModules.default`, `systemManagerModules.nixvault` | The same host module file, for system-manager. |
| `nixidyModules.default`, `nixidyModules.nixvault` | The cluster-plane module, built with `nixk3s.lib.mkConsumerModule`, namespace `nixvault`, catalogue `self.lib.applications`. |
| `lib.manifest` | The result of `lib/manifest.nix`: categories, tiers, tier category lists and budgets. |
| `lib.applications` | The `archives` attribute of `lib/archives.nix`: the archive catalogue. |
| `checks.<system>.<name>` | The checks described under [Checks and tests](#checks-and-tests). |
| `formatter.<system>` | `nixfmt-rfc-style`. |

The host module takes `pkgs` from the consuming evaluation. Its `nixfs`
catalogue and `nixhost` probe functions are partially applied in `flake.nix`
before either backend's module system sees the result, so they never enter
`_module.args`. `nixk3s` is used at flake evaluation time to construct
`nixidyModules`; a consumer that imports the resulting module does not itself
need the `nixk3s` input. `nixidy` and `system-manager` are used by `checks`
only.

## Host module options

All host options live under `nixvault`. The module is evaluated unchanged as
both `nixosModules.default` and `systemManagerModules.default`.

### General

| Option | Type | Default | Purpose |
|---|---|---|---|
| `nixvault.enable` | boolean | `false` | Enables the module. Every service, timer, assertion, and package below is gated on this option. |
| `nixvault.tier` | null or one of `"small"`, `"medium"` | `null` (no default) | Selects the manifest tier. Enabling the module with this unset fails the build. |
| `nixvault.device` | null or string | the `/dev/disk/by-partlabel/<name>` path of `deviceFromLayout`'s `luks`-role partition, otherwise `null` | The block device or pre-sized regular file that holds, or will hold, the vault's LUKS container. |
| `nixvault.deviceFromLayout` | null or string | `null` | Name of a `nixstorage.layout.images.<name>` entry whose `luks`-role partition is the vault's medium; `device` derives from it. Read through `nixhost`'s `probeFact`. |
| `nixvault.mapperName` | string | `"vault"` | The `/dev/mapper/<name>` used while a tool has the container open. `nixvault-create` uses `<name>-create` for its one-time formatting pass. |
| `nixvault.mountPoint` | null or path | `null` | A stable path where the vault's f2fs filesystem is kept mounted, instead of a private temporary mount. Arms a systemd automount; `nixvault-update` adopts the mount if `mountpoint -q` reports it mounted or armed. |
| `nixvault.stateDirectory` | string | `"/var/lib/nixvault"` | Holds the staged tree, `last-assembled-timestamp`, `last-written-timestamp`, `staged-hash`, and `committed-hash`. Created with mode 0700. |

### LUKS volumes

`nixvault.luksVolumes` lists every encrypted volume for which the vault should
carry a header backup, including volumes on other hosts.

| Option | Type | Default | Purpose |
|---|---|---|---|
| `nixvault.luksVolumes` | list of submodule | `[ ]` | Header-backup sources. Mutually exclusive with a non-empty `nixvault.importHeaderBackups`. |
| `nixvault.luksVolumes.*.name` | string | required | Label used for the header-backup filename and the device-role map row; must be unique in the list. |
| `nixvault.luksVolumes.*.fromDisk` | null or string | `null` | Name of a `nixstorage.disks.<name>` entry to resolve `device` from. Read through `nixhost`'s `probeFact`. |
| `nixvault.luksVolumes.*.device` | null or string | the `fromDisk` entry's `device` from `nixstorage.disks`, otherwise `null` | The whole disk from which `cryptsetup luksHeaderBackup` is taken. Must resolve to a value; an entry with neither `device` nor a resolvable `fromDisk` fails the build. |

### Header backup import and transport

| Option | Type | Default | Purpose |
|---|---|---|---|
| `nixvault.importHeaderBackups` | list of path | `[ ]` | Directories of already-generated header backups to copy into the `luksHeaderBackups` category. Mutually exclusive with a non-empty `nixvault.luksVolumes`. `nixvault-assemble` fails if an import directory is missing or contains no `*.img` files. |
| `nixvault.headerBackupPull` | list of submodule | `[ ]` | One-way pulls of published header backups from remote hosts. Each entry produces a `nixvault-header-pull-<name>` tool and a systemd service and timer. |
| `nixvault.headerBackupPull.*.name` | string | required | Identifier used in the tool and unit names; must be unique in the list. |
| `nixvault.headerBackupPull.*.remoteHost` | string | required | Host that ssh resolves and connects to. |
| `nixvault.headerBackupPull.*.remoteUser` | string | `"root"` | Remote user for the ssh connection. |
| `nixvault.headerBackupPull.*.remotePath` | string | required | Remote directory to pull, passed to rsync verbatim. A trailing slash changes rsync's nesting behaviour. |
| `nixvault.headerBackupPull.*.sshKeyFile` | path | required | Private key already present on disk, used for the pull. |
| `nixvault.headerBackupPull.*.localPath` | path | required | Local directory that receives the pulled files. List the same path in `nixvault.importHeaderBackups` to stage them into the vault. |
| `nixvault.headerBackupPull.*.schedule` | string | `"daily"` | `OnCalendar=` cadence for this entry's timer. The service is ordered before `nixvault-assemble.service` when that unit is enabled. |

### Source categories

`nixvault.sources.<category>` exists for each of the nine static categories
below. Each option is a list of strings naming paths that already exist on the
host, and each defaults to `[ ]`. `nixvault-assemble` copies them with rsync,
skipping transient git lock files (`.git/*.lock` and `.git/**/*.lock`). If a
category's list is non-empty but the selected tier
does not include that category, the module emits a warning.

| Option | Type | Default | Purpose |
|---|---|---|---|
| `nixvault.sources.knowledgeTree` | list of string | `[ ]` | A curated slice of the operator's own notes. |
| `nixvault.sources.overlayIdentity` | list of string | `[ ]` | The host's overlay-network identity state. |
| `nixvault.sources.recoveryKeys` | list of string | `[ ]` | Standalone disk-encryption recovery keys issued outside the normal keyslot path. |
| `nixvault.sources.repoDocs` | list of string | `[ ]` | Rendered or generated documentation to keep offline-legible. |
| `nixvault.sources.repoSources` | list of string | `[ ]` | Checked-out source of the operator's infrastructure-as-code repositories. |
| `nixvault.sources.runbook` | list of string | `[ ]` | A plain-text recovery runbook. |
| `nixvault.sources.secureBootPki` | list of string | `[ ]` | Secure Boot signing keys (PK/KEK/db) for re-signing after a board swap. |
| `nixvault.sources.sopsAgeKeys` | list of string | `[ ]` | The age private keys that decrypt sops-encrypted secrets. |
| `nixvault.sources.sshHostKeys` | list of string | `[ ]` | The host's SSH server host private keys. |

The two remaining categories are generated from `nixvault.luksVolumes` and have
no source option: `luksHeaderBackups` (one `cryptsetup luksHeaderBackup` file per
volume) and `deviceRoleMap` (a plain-text table mapping each header backup to its
device).

### Scheduling and tools

| Option | Type | Default | Purpose |
|---|---|---|---|
| `nixvault.schedule.onCalendar` | string | `"daily"` | `OnCalendar=` cadence for the `nixvault-assemble`, `nixvault-commit`, and `nixvault-verify` timers. Header-pull timers use their own `schedule` value. |
| `nixvault.assemble.enable` | boolean | `true` | Creates `nixvault-assemble.service` and its timer. The service is also wanted by `multi-user.target`. |
| `nixvault.commit.enable` | boolean | `false` | Creates `nixvault-commit.service` and its timer, which run `nixvault-update` unattended. Only usable where the mapper is already open; the unit supplies no passphrase and fails if a prompt is required. |
| `nixvault.staleness.maxAgeDays` | positive integer | `30` | Age limit used by `nixvault-verify` for the staged manifest and the last commit. |
| `nixvault.staleness.alertCommand` | null or string | `null` | Command invoked with one argument (the warning message) when `nixvault-verify` reports a warning. |
| `nixvault.exportTool.enable` | boolean | `true` | Installs `nixvault-export-offsite`. When `false`, that tool is not installed; the other tools are unaffected. |

### Read-only

| Option | Type | Default | Purpose |
|---|---|---|---|
| `nixvault.manifestCategories` | read-only list of category names | computed from `nixvault.tier` | The categories the selected tier packs, in manifest order. |
| `nixvault.budgetMiB` | read-only positive integer | computed from `nixvault.tier` | The selected tier's budget in MiB. Used by `nixvault-assemble` for a post-staging size warning; not enforced at evaluation time. |

## Manifest categories and tiers

The category and tier definitions are in `lib/manifest.nix`.

| Tier | Budget | Categories |
|---|---|---|
| `small` | 500 MiB | `luksHeaderBackups`, `deviceRoleMap`, `sopsAgeKeys`, `recoveryKeys`, `overlayIdentity`, `sshHostKeys`, `secureBootPki`, `runbook` |
| `medium` | 4096 MiB | All `small` categories, plus `knowledgeTree`, `repoSources`, `repoDocs` |

`nixvault.tier` has no default. Enabling the module without it, or without a
resolvable `nixvault.device`, fails the build.

## Assertions and warnings

When `nixvault.enable` is true, the module adds these assertions:

- `nixvault.luksVolumes` and `nixvault.importHeaderBackups` are not both non-empty.
- `nixvault.tier` is set.
- `nixvault.device` is set.
- `nixvault.luksVolumes` names are unique.
- `nixvault.headerBackupPull` names are unique.
- Every `nixvault.luksVolumes` entry has a resolvable `device`.

Warnings are emitted for a non-empty source category that the selected tier does
not include, and by `nixhost`'s `probeFact` when `nixstorage` is composed but the
`nixstorage.layout.images` or `nixstorage.disks` table under a read is missing or
renamed.

At runtime, `nixvault-create` and `nixvault-update` check the running kernel
against the floor recorded in the f2fs compression recipe obtained from nixfs,
and refuse to format or write if the running kernel is older.

## The cluster plane

`nixidyModules.default` is built from `nixk3s.lib.mkConsumerModule` with
namespace `nixvault` and catalogue `lib.applications`. The catalogue defines two
archives, `archivebox` and `tubearchivist`: their image, port, state
directories, which directories grow, required environment variables,
credentials, self-URL variable, root-start behaviour, hardening classes,
readiness budget, and whether the workload may idle.

The catalogue holds only facts that are true wherever the software runs. A
declaration supplies the deployment-specific half: which directories back the
state, what URLs and Secret names are used, and which namespace and project the
objects belong to. The option paths below are created by the nixk3s consumer
factory, and their types and defaults are declared there rather than in this
repository. The rows list the paths and constraints that this repository's
example and checks exercise.

| Path | Shape used here | Purpose |
|---|---|---|
| `nixvault.clusterPlatform.namespace` | string | Namespace for rendered objects. |
| `nixvault.clusterPlatform.project` | string | Project value passed to the grammar. |
| `nixvault.applications.<name>` | submodule | One archive declaration. An empty set renders no archives. |
| `nixvault.applications.<name>.app` | one of the catalogue keys, `"archivebox"` or `"tubearchivist"` | Selects the archive. A name not in the catalogue fails evaluation. |
| `nixvault.applications.<name>.version` | string | Used as the image tag when `image` is not set. Required. |
| `nixvault.applications.<name>.image` | string | A whole image reference. Overrides the version-derived tag; the grammar warns that `version` then selects nothing. |
| `nixvault.applications.<name>.createNamespace` | boolean | Creates the shared namespace. Only one workload may set it. |
| `nixvault.applications.<name>.exposure` | `"nb"` in the example | Exposure selector. |
| `nixvault.applications.<name>.slot` | integer | Slot assignment; two workloads may not claim one slot. |
| `nixvault.applications.<name>.identity` | identity name or `"root"` | Names a `nixk3s.appPlatform.identities` entry whose uid/gid are delivered as environment, or uses the grammar's `root` identity for images that must start as uid 0. |
| `nixvault.applications.<name>.publicUrl` | URL string or `null` | The URL the workload is reached at. Required when the catalogue names a self-URL variable, refused when it does not, and refused if it is a literal IP address. |
| `nixvault.applications.<name>.scaling` | `"always"` by default; `"scale-to-zero"` is refused for these archives | Scaling mode. |
| `nixvault.applications.<name>.adopt` | boolean | Renders server-side apply and server-side diff options so existing objects are adopted. |
| `nixvault.applications.<name>.state.<directory>` | submodule | One vault directory from the catalogue, keyed by the catalogue's own name. |
| `nixvault.applications.<name>.state.<directory>.hostPath` | string | Node path backing the directory. Exactly one of `hostPath` and `claim` is required. |
| `nixvault.applications.<name>.state.<directory>.claim` | string | PersistentVolumeClaim backing the directory. Exactly one of `hostPath` and `claim` is required. |
| `nixvault.applications.<name>.state.<directory>.ownership` | `"kubelet"` or `"site-curated"` | Who owns the directory. `"kubelet"` is refused for a directory the catalogue marks as growing. |
| `nixvault.applications.<name>.state.<directory>.volumeName` | string | Volume name; defaults to the catalogue's directory name. Two directories may not be renamed onto one volume name. |
| `nixvault.applications.<name>.state.<directory>.hostPathType` | string | `hostPath` type, `"Directory"` in the rendered examples. |
| `nixvault.applications.<name>.requires.<companion>` | submodule | A workload this archive needs but does not render. |
| `nixvault.applications.<name>.requires.<companion>.endpoint` | URL string | Endpoint of the companion. The protocol must match the catalogue's scheme, and a literal IP address is refused. |
| `nixvault.applications.<name>.credentials` | submodule | Credential references for environment variables the catalogue marks as credentials. |
| `nixvault.applications.<name>.credentials.secret` | string or `null` | Shared Secret name for all credential variables. |
| `nixvault.applications.<name>.credentials.secrets.<VAR>` | string | Per-variable Secret name override. |
| `nixvault.applications.<name>.credentials.keys.<VAR>` | string | Key inside the Secret for that variable. |

The rendered objects are checked by `cluster-eval` and `cluster-render`; see
[Checks and tests](#checks-and-tests).

## Usage

### NixOS

```nix
{
  inputs.nixvault.url = "git+https://git.corbet.ch/corbet-nix/nixvault-corbet-ch.git?allRefs=1";

  outputs = { self, nixpkgs, nixvault, ... }: {
    nixosConfigurations.host-a = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        nixvault.nixosModules.default

        {
          nixvault = {
            enable = true;
            tier = "small";
            device = "/dev/disk/by-id/example-vault-partition";

            luksVolumes = [
              {
                name = "host-a-root";
                device = "/dev/disk/by-id/example-root-disk";
              }
            ];

            sources.sopsAgeKeys = [ "/var/lib/sops/keys.txt" ];
            sources.runbook = [ "/etc/nixvault/runbook.md" ];
          };
        }
      ];
    };
  };
}
```

Then, on that host:

```console
# once, per device
$ sudo nixvault-create

# after the manifest changes
$ sudo nixvault-assemble
$ sudo nixvault-update

# compare staged and committed content, and check timestamps
$ sudo nixvault-verify
```

`nixvault-assemble` runs on a timer by default (`nixvault.schedule.onCalendar`,
default `daily`). `nixvault-update` is not automated unless
`nixvault.commit.enable` is set, and even then it only works where the mapper is
already open.

### system-manager

```nix
imports = [ inputs.nixvault.systemManagerModules.default ];
```

The option surface is the same as on NixOS.

### Cluster declarations

```nix
imports = [ inputs.nixvault.nixidyModules.default ];
```

The declarations are placed under `nixvault.applications.<name>`; see the
cluster-plane option table above and `examples/all/values.nix` for a complete
surface.

### Header backup import from another host

```nix
nixvault.headerBackupPull = [
  {
    name = "host-b";
    remoteHost = "host-b.example.org";
    remotePath = "/var/lib/luks-headers/";
    sshKeyFile = "/root/.ssh/id_ed25519_headerpull";
    localPath = "/var/lib/nixvault-pulled-headers";
  }
];

nixvault.importHeaderBackups = [ "/var/lib/nixvault-pulled-headers" ];
```

`nixvault-header-pull-host-b` copies the remote directory to `localPath`;
`nixvault-assemble` then stages it into the vault.

## Integration with family repositories

Flake inputs that are family repositories or other non-nixpkgs inputs:

| Input | Used for | Used by |
|---|---|---|
| `nixfs` | `lib.catalogue`, including `filesystems.f2fs.compression` (mkfs features, mount options, required kernel floor). The recipe is passed to the host module as a partially-applied argument. | Host module |
| `nixhost` | `lib.probeFact` and `lib.collectProbes` from `lib/facts.nix`, used for the defensive reads of `nixstorage.layout.images` and `nixstorage.disks`. | Host module |
| `nixk3s` | `lib.mkConsumerModule` to construct the cluster module, and `nixidyModules.apps` to render it in checks. | Flake outputs and checks |
| `nixidy` | The renderer used by the cluster checks. | Checks only |
| `system-manager` | `lib.makeSystemConfig`, used by the backend-parity checks. | Checks only |

`nixstorage` is read through `nixhost`'s probe functions but is not a flake
input; composing nixstorage is optional, and the reads fall back to `null` or an
empty table when it is absent. Neither `nixfs` nor `nixhost` is added to
`_module.args`; the values are partially applied in `flake.nix` before either
backend's module system runs.

No sibling nix* repository lists nixvault as a flake input. nixvault does not
take nixram, nixboot, or nixnas as inputs.

## Checks and tests

| Check | Systems | What it verifies |
|---|---|---|
| `checks.<system>.eval-tests` | `x86_64-linux`, `aarch64-linux` | Evaluation-time properties: enabling without `tier` or `device` fails the build; a disabled module needs neither; each tier resolves to the categories and budget in `lib/manifest.nix`; `luksVolumes` and `headerBackupPull` names must be unique; all five tools are installed by default; `exportTool.enable = false` removes only the export tool; `enable = false` installs no tool; no `nixvault-create` or `nixvault-update` unit exists; `assemble.enable` removes only the assemble unit; the verify unit remains when assembly is disabled; an out-of-tier source warns; `probeFact` distinguishes absent nixstorage from renamed `layout.images` or `disks`; and the NixOS and system-manager evaluations agree on manifest categories, budget, installed tools, and units. |
| `checks.<system>.lifecycle-vm-test` | `x86_64-linux`, `aarch64-linux` | A `pkgs.testers.nixosTest` against a real LUKS2 container on a loopback file. It formats a container with `nixvault-create` and checks the reformat refusal; stages generated and static categories with `nixvault-assemble`; verifies that an uncommitted vault is reported and alerts; commits with the passphrase; reopens the container cold and compares content; checks that a wrong passphrase fails and leaves no mapper; tests the age check; detects drift and clears it after a commit; measures that a second commit of one changed file writes materially less than the first full commit; checks that a failed assemble leaves the previous staging tree intact; and checks that `nixvault-update` refuses a tree that does not match `staged-hash`. |
| `checks.x86_64-linux.cluster-eval` | `x86_64-linux` | Renders the example surface through `nixidy.lib.mkEnv` with the real nixk3s app grammar. It checks that an empty surface renders no archives and that the declared surface renders both; that catalogue-supplied values reach the grammar and declaration-supplied values arrive on the correct objects; that every refusal guard fires with its expected message (unbacked or doubly backed directories, kubelet ownership of a growing directory, missing or invalid companions, literal addresses, unsourced credentials, missing or invalid public URLs, identity conflicts, scale-to-zero, duplicate namespaces, duplicate slots); that an unknown catalogue name, a declaration with no `version`, and a declaration with no namespace fail as type or required-option errors; and that the non-refusal warnings fire. |
| `checks.x86_64-linux.cluster-render` | `x86_64-linux` | Reads the rendered YAML back with `yq`. It checks the two Deployments and their ports, `Recreate` strategy and one replica, mount order for the nested directory, volume names and hostPath backing, image tag and digest references, PUID/PGID environment and security context, seccomp and privilege-escalation settings, companion URLs and the self URL, credential `secretKeyRef` entries with no plain values, absence of readiness and liveness probes, `ClusterIP` Services without pinned addresses, server-side apply/diff options only on the adopted archive, and exactly one rendered namespace. |

Run all checks with:

```console
$ nix flake check
```

Run one check directly with:

```console
$ nix build .#checks.x86_64-linux.eval-tests
$ nix build .#checks.x86_64-linux.lifecycle-vm-test
$ nix build .#checks.x86_64-linux.cluster-eval
$ nix build .#checks.x86_64-linux.cluster-render
```

The cluster checks are defined for `x86_64-linux` only. The other two are
defined for both supported systems.

CI selection is declared in `.ci/ccid.toml`. The `verify` job selects the
`native` and `list` checks; the manually dispatched `heavy` job selects
`all-systems`. `.ci/run-cached.sh` runs each selected check through the ccid
runner with cached results; the workflow files under `.forgejo/workflows/` are
generated from that configuration.

## Repository layout

| Path | Purpose |
|---|---|
| `flake.nix` | Flake inputs and outputs: host modules, cluster module, `lib`, checks, formatter. |
| `modules/nixvault.nix` | The host module: options, assertions, warnings, systemd units, and the lifecycle tools. |
| `lib/manifest.nix` | Categories, tiers, tier budgets, and the generated/static split. |
| `lib/archives.nix` | The archive catalogue used by the cluster module. |
| `checks/default.nix` | Evaluation-time tests and the wiring for `lifecycle-vm-test`. |
| `checks/lifecycle-vm-test.nix` | The `pkgs.testers.nixosTest` lifecycle harness. |
| `checks/cluster-eval.nix` | The cluster module's evaluation and refusal checks. |
| `checks/cluster-render.nix` | Checks of the rendered cluster manifests. |
| `examples/all/values.nix` | Placeholder values for the cluster checks. |
| `docs/index.md` | The design walkthrough. |
| `.ci/` | CI check selection (`ccid.toml`), job definitions, and the cached check runner. |
| `.forgejo/workflows/` | Generated Forgejo workflow adapters for `ci` and `heavy`. |

## Design direction

Design decisions for the system this repository is part of. Items under "Planned" are not built yet.

- Secrets are kept in sops and served at runtime by OpenBao through External Secrets.
- Every credential has two independent copies.
- Data leaves for third-party storage only client-side encrypted.

Planned:

- Disk encryption is handled by nixluks and nixvault.

## Licence

Outbound licence is `MIT OR Apache-2.0`. See `LICENSE-MIT` and `LICENSE-APACHE`; every source file carries `SPDX-License-Identifier: MIT OR Apache-2.0`.
