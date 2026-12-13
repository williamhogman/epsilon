---
name: vm-bootstrap
description: Provision and bootstrap a single NixOS VM for epsilon using user-local ~/.epsilon/ settings, nixos-anywhere, services.epsilon, optional GCP OS Login, and explicit owner spend approval.
---

# Single-VM NixOS Bootstrap (`epsilon`)

Use this skill for infrequent single-VM provisioning and remote NixOS bootstrap
with `epsilon` (`[D8]`, `[D50]`, `[D59]`, `[D60]`, ADR 0006, ADR 0018). Automated
VM autoscaling is intentionally out of scope.

## 1. Mandatory Owner Approval and Budget Gate (`[D8]`, `[D50]`)

External compute spend is strictly fail-closed (`owner_approved = false` by default).

Before running any cloud creation or remote bootstrap command:

1. Read user-local settings from `~/.epsilon/` (for example `~/.epsilon/compute.toml`
   or the user's private Nix flake directory). Never expect cloud project IDs,
   hostnames, SSH keys, or rendezvous URLs inside the `epsilon` repository (`[D59]`).
2. Confirm the `ComputeBudget` limits (`max_instances`, `max_spend_cents`) and
   present the target machine type, region/zone, and `estimated_cost_cents` to
   the owner.
3. Obtain explicit owner approval (`owner_approved = true`) before calling any
   cloud API or provisioning command.

## 2. User NixOS Flake Configuration (`nixosModules.default`, `[D60]`)

Keep the target VM configuration in the user's own private Nix flake outside the
`epsilon` repository. Import `epsilon.nixosModules.default` and configure
`services.epsilon` to read runtime secrets from mode `0600` paths strictly
outside `/nix/store`:

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    epsilon.url = "github:<owner-or-fork>/epsilon";
  };

  outputs = { nixpkgs, epsilon, ... }: {
    nixosConfigurations.<vm-name> = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        epsilon.nixosModules.default
        {
          services.epsilon = {
            enable = true;
            # Runtime files must be mode 0600 outside /nix/store (PR-08).
            environmentFile = "/etc/epsilon/epsilon.env";
            joinCertFile = "/var/lib/epsilon/join-cert.json";
          };
        }
      ];
    };
  };
}
```

Never place API keys, SSH private keys, daemon configs, or swarm join
certificates inside `/nix/store` derivations (`PR-08`).

## 3. Optional GCP VM Creation with OS Login (`[D60]`)

When provisioning on GCP with OS Login enabled, validate that `<vm-name>`,
`<zone>`, and `<machine-type>` are safe slugs (no leading `-`, whitespace, or
control characters) and run:

```bash
gcloud compute instances create <vm-name> \
  --zone <zone> \
  --machine-type <machine-type> \
  --metadata=enable-oslogin=TRUE
```

Confirm the SSH private key on the operator host has strict `0600` permissions
before connecting:

```bash
chmod 600 <ssh-key-path>
```

## 4. Stage Runtime Secrets Outside `/nix/store` (`PR-08`)

Create a private temporary staging directory (`chmod 700`) mirroring the target
runtime paths outside `/nix/store`, and copy the short-lived swarm join
certificate and runtime environment file with mode `0600`:

```bash
EXTRA_DIR="$(mktemp -d)"
chmod 700 "$EXTRA_DIR"
mkdir -p "$EXTRA_DIR/var/lib/epsilon" "$EXTRA_DIR/etc/epsilon"
install -m 600 ~/.epsilon/staging/join-cert.json "$EXTRA_DIR/var/lib/epsilon/join-cert.json"
install -m 600 ~/.epsilon/staging/epsilon.env "$EXTRA_DIR/etc/epsilon/epsilon.env"
```

Remove `$EXTRA_DIR` immediately after bootstrap finishes or fails.

## 5. Run `nixos-anywhere` with Fail-Closed SSH Flags (`[D60]`)

Execute `nixos-anywhere` non-interactively using argv arguments (never shell
string interpolation from untrusted inputs) with `BatchMode=yes`,
`IdentitiesOnly=yes`, and an explicit `-i <ssh-key-path>`:

```bash
nixos-anywhere \
  --flake <user-flake-ref> \
  --build-on remote \
  --extra-files "$EXTRA_DIR" \
  --ssh-option BatchMode=yes \
  --ssh-option IdentitiesOnly=yes \
  -i <ssh-key-path> \
  <ssh-user>@<target-host>
```

## 6. Verification and Teardown

1. Verify `services.epsilon` is running on the VM and joined the target swarm
   using its short-lived join certificate.
2. Delete the local `$EXTRA_DIR` staging directory (`rm -rf "$EXTRA_DIR"`).
3. When the VM is no longer needed, destroy it through the configured provider
   to release the `active_instances` slot. Destroying a VM does not refund
   `spent_cents` in `ComputeBudget`.
