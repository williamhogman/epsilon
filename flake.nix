{
  description = "epsilon: native Rust coding-agent harness";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs = { self, nixpkgs, ... }:
    let
      systems = [ "aarch64-darwin" "aarch64-linux" "x86_64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
      packages = forAll (pkgs:
        let
          epsilon = pkgs.rustPlatform.buildRustPackage {
            pname = "epsilon";
            version = "0.1.0";
            src = ./.;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            nativeBuildInputs = [
              pkgs.pkg-config
              pkgs.lld
            ];

            buildInputs = pkgs.lib.optionals pkgs.stdenv.hostPlatform.isDarwin [
              pkgs.libiconv
            ];

            cargoBuildFlags = [ "-p" "epsilon-cli" "--bin" "epsilon" ];

            postBuild = ''
              cargo build \
                -j "$NIX_BUILD_CORES" \
                --offline \
                --frozen \
                -p epsilon-web-ui \
                --target wasm32-unknown-unknown \
                --release
            '';

            postInstall = ''
              install -Dm0644 \
                "''${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/epsilon_web_ui.wasm" \
                "$out/share/epsilon/epsilon_web_ui.wasm"
            '';

            # Full workspace verification (including Unix-socket and subprocess
            # E2E suites) runs via `tools/verify full` outside the Nix sandbox.
            doCheck = false;

            meta = {
              description = "Native Rust coding-agent harness";
              license = with pkgs.lib.licenses; [ mit asl20 ];
              mainProgram = "epsilon";
              platforms = systems;
            };
          };
        in {
          inherit epsilon;
          default = epsilon;
        });

      nixosModules =
        let
          epsilonModule = { config, lib, pkgs, utils, ... }:
            let
              cfg = config.services.epsilon;
              storeDirNormalized =
                let
                  segs = builtins.filter (seg: seg != "" && seg != ".") (lib.splitString "/" builtins.storeDir);
                in
                "/" + lib.concatStringsSep "/" segs;
              isRuntimeAbsPath = p:
                let
                  rawSegments = lib.splitString "/" (lib.removePrefix "/" p);
                  hasCanonicalSegments =
                    rawSegments != [ ]
                    && builtins.all (seg: seg != "" && seg != "." && seg != "..") rawSegments;
                  normSegments = builtins.filter (seg: seg != "" && seg != ".") rawSegments;
                  normalized = "/" + lib.concatStringsSep "/" normSegments;
                in
                builtins.isString p
                && !(builtins.hasContext p)
                && !(lib.hasInfix "\n" p)
                && !(lib.hasInfix "\r" p)
                && lib.hasPrefix "/" p
                && !(lib.hasSuffix "/" p)
                && !(lib.hasInfix "//" p)
                && !(lib.hasInfix "/./" p)
                && !(lib.hasSuffix "/." p)
                && !(lib.hasInfix "/../" p)
                && !(lib.hasSuffix "/.." p)
                && hasCanonicalSegments
                && normalized != storeDirNormalized
                && !(lib.hasPrefix "${storeDirNormalized}/" normalized);
              stateDirectory =
                let
                  rel = lib.removePrefix "/var/lib/" cfg.homeDir;
                in
                if
                  isRuntimeAbsPath cfg.homeDir
                  && lib.hasPrefix "/var/lib/" cfg.homeDir
                  && rel != ""
                  && !(lib.hasInfix " " rel)
                  && !(lib.hasInfix "\t" rel)
                  && !(lib.hasInfix ":" rel)
                then
                  rel
                else
                  null;
            in {
              options.services.epsilon = {
                enable = lib.mkEnableOption "epsilon persistent coding-agent daemon";

                package = lib.mkOption {
                  type = lib.types.package;
                  default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
                  defaultText = lib.literalExpression "self.packages.\${pkgs.stdenv.hostPlatform.system}.default";
                  description = "The epsilon package providing the daemon binary.";
                };

                user = lib.mkOption {
                  type = lib.types.nonEmptyStr;
                  default = "epsilon";
                  description = "System user account under which the epsilon daemon runs.";
                };

                group = lib.mkOption {
                  type = lib.types.nonEmptyStr;
                  default = "epsilon";
                  description = "System group under which the epsilon daemon runs.";
                };

                createUser = lib.mkOption {
                  type = lib.types.bool;
                  default = true;
                  description = "Whether to automatically create the configured system user and group.";
                };

                homeDir = lib.mkOption {
                  type = lib.types.nonEmptyStr;
                  default = "/var/lib/epsilon";
                  description = "Runtime state directory for the epsilon daemon (must be an absolute path outside /nix/store).";
                };

                socketPath = lib.mkOption {
                  type = lib.types.nullOr lib.types.nonEmptyStr;
                  default = null;
                  description = "Optional Unix socket path for the daemon (defaults to <homeDir>/daemon.sock when null).";
                };

                model = lib.mkOption {
                  type = lib.types.nullOr lib.types.nonEmptyStr;
                  default = null;
                  description = "Optional default model identifier passed to the epsilon daemon.";
                };

                environmentFile = lib.mkOption {
                  type = lib.types.nullOr lib.types.nonEmptyStr;
                  default = null;
                  description = "Optional runtime path outside /nix/store to a systemd EnvironmentFile (e.g. for API keys). Never store secrets in /nix/store.";
                };

                joinCertFile = lib.mkOption {
                  type = lib.types.nullOr lib.types.nonEmptyStr;
                  default = null;
                  description = "Optional runtime mode 0600 path outside /nix/store to a swarm join certificate exported as EPSILON_JOIN_CERT_FILE. Never store secrets in /nix/store.";
                };

                extraArgs = lib.mkOption {
                  type = lib.types.listOf lib.types.str;
                  default = [ ];
                  description = "Additional command-line arguments appended to the epsilon daemon invocation.";
                };
              };

              config = lib.mkIf cfg.enable {
                assertions = [
                  {
                    assertion = isRuntimeAbsPath cfg.homeDir;
                    message = "services.epsilon.homeDir must be a canonical single-line absolute runtime path outside ${builtins.storeDir} (got: ${cfg.homeDir}).";
                  }
                  {
                    assertion = cfg.socketPath == null || isRuntimeAbsPath cfg.socketPath;
                    message = "services.epsilon.socketPath must be null or a canonical single-line absolute runtime path outside ${builtins.storeDir}.";
                  }
                  {
                    assertion = cfg.environmentFile == null || isRuntimeAbsPath cfg.environmentFile;
                    message = "services.epsilon.environmentFile must be null or a canonical single-line absolute runtime path outside ${builtins.storeDir}; never bake secrets into the Nix store.";
                  }
                  {
                    assertion = cfg.joinCertFile == null || isRuntimeAbsPath cfg.joinCertFile;
                    message = "services.epsilon.joinCertFile must be null or a canonical single-line absolute runtime path (mode 0600) outside ${builtins.storeDir}; never bake swarm join certs into the Nix store.";
                  }
                ];

                users.users = lib.mkIf cfg.createUser {
                  ${cfg.user} = {
                    isSystemUser = true;
                    group = cfg.group;
                    home = cfg.homeDir;
                    description = "epsilon daemon service user";
                  };
                };

                users.groups = lib.mkIf cfg.createUser {
                  ${cfg.group} = { };
                };

                systemd.services.epsilon = {
                  description = "epsilon persistent coding-agent daemon";
                  after = [ "network-online.target" ];
                  wants = [ "network-online.target" ];
                  wantedBy = [ "multi-user.target" ];

                  path = [
                    cfg.package
                    pkgs.bash
                    pkgs.git
                  ];

                  environment = {
                    EPSILON_HOME = cfg.homeDir;
                  } // lib.optionalAttrs (cfg.joinCertFile != null) {
                    EPSILON_JOIN_CERT_FILE = cfg.joinCertFile;
                  };

                  serviceConfig = {
                    Type = "simple";
                    User = cfg.user;
                    Group = cfg.group;
                    ExecStart = utils.escapeSystemdExecArgs (
                      [
                        "${cfg.package}/bin/epsilon"
                        "daemon"
                        "--home"
                        cfg.homeDir
                      ]
                      ++ lib.optionals (cfg.socketPath != null) [ "--socket" cfg.socketPath ]
                      ++ lib.optionals (cfg.model != null) [ "--model" cfg.model ]
                      ++ cfg.extraArgs
                    );
                    Restart = "on-failure";
                    RestartSec = "5s";
                    UMask = "0077";
                  } // lib.optionalAttrs (stateDirectory != null) {
                    StateDirectory = stateDirectory;
                    StateDirectoryMode = "0700";
                  } // lib.optionalAttrs (cfg.environmentFile != null) {
                    EnvironmentFile = cfg.environmentFile;
                  };
                };
              };
            };
        in {
          default = epsilonModule;
          epsilon = epsilonModule;
        };

      devShells = forAll (pkgs:
        let
          coreutils = "${pkgs.coreutils}/bin";
          emptyCargoBin = "${pkgs.emptyDirectory}";
        in {
          default = pkgs.mkShell {
            packages = with pkgs; [
              rustc
              cargo
              clippy
              rustfmt
              cargo-nextest
              lld
              python3
              just
              git
              pkg-config
            ] ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isDarwin [
              libiconv
            ];

            # Cargo searches $CARGO_HOME/bin before $PATH for external subcommands
            # (e.g. `cargo nextest`) and reads $CARGO_HOME/config.toml. Isolate
            # CARGO_HOME with an immutable empty bin/ symlink so host ~/.cargo
            # cannot shadow Nix-pinned tools or leak host cache/config state.
            shellHook = ''
              _epsilon_setup_cargo_home() {
                local cache_base="''${XDG_CACHE_HOME:-''${HOME:+''${HOME%/}/.cache}}"
                local cargo_home=""
                if [ -n "$cache_base" ] \
                  && "${coreutils}/mkdir" -p -- "''${cache_base%/}/epsilon/cargo-home" 2>/dev/null \
                  && [ -w "''${cache_base%/}/epsilon/cargo-home" ] \
                  && [ -x "''${cache_base%/}/epsilon/cargo-home" ]; then
                  cargo_home="''${cache_base%/}/epsilon/cargo-home"
                elif [ -n "''${NIX_BUILD_TOP:-}" ]; then
                  cargo_home="$NIX_BUILD_TOP/epsilon-cargo-home"
                  "${coreutils}/mkdir" -p -- "$cargo_home" || return 1
                else
                  cargo_home="$("${coreutils}/mktemp" -d -- "''${TMPDIR:-/tmp}/epsilon-cargo-home.XXXXXX")" || return 1
                fi
                case "$cargo_home" in
                  /*) ;;
                  *) cargo_home="$(CDPATH= cd -- "$cargo_home" && "${coreutils}/pwd" -P)" || return 1 ;;
                esac

                if [ ! -L "$cargo_home/bin" ] \
                  || [ "$("${coreutils}/readlink" -- "$cargo_home/bin" 2>/dev/null || true)" != "${emptyCargoBin}" ]; then
                  local tmp_dir=""
                  local ok=0
                  local attempt
                  tmp_dir="$("${coreutils}/mktemp" -d -- "$cargo_home/.bin.XXXXXX")" || return 1
                  for attempt in 1 2 3 4 5; do
                    if [ -L "$cargo_home/bin" ] \
                      && [ "$("${coreutils}/readlink" -- "$cargo_home/bin" 2>/dev/null || true)" = "${emptyCargoBin}" ]; then
                      ok=1
                      break
                    fi
                    "${coreutils}/ln" -sf -- "${emptyCargoBin}" "$tmp_dir/bin" || break
                    if "${coreutils}/mv" -Tf -- "$tmp_dir/bin" "$cargo_home/bin" 2>/dev/null; then
                      ok=1
                      break
                    fi
                    if [ -d "$cargo_home/bin" ] && [ ! -L "$cargo_home/bin" ]; then
                      "${coreutils}/mv" -T -- "$cargo_home/bin" "$tmp_dir.stale" 2>/dev/null || true
                    fi
                    if "${coreutils}/mv" -Tf -- "$tmp_dir/bin" "$cargo_home/bin" 2>/dev/null; then
                      ok=1
                      break
                    fi
                  done
                  if [ -d "$tmp_dir.stale" ] && [ ! -L "$tmp_dir.stale" ]; then
                    "${coreutils}/chmod" -R u+w -- "$tmp_dir.stale" 2>/dev/null || true
                  fi
                  "${coreutils}/rm" -rf -- "$tmp_dir.stale" "$tmp_dir" 2>/dev/null || true
                  [ "$ok" -eq 1 ] || return 1
                fi

                export CARGO_HOME="$cargo_home" || return 1
              }
              if _epsilon_setup_cargo_home; then
                unset -f _epsilon_setup_cargo_home
              else
                unset -f _epsilon_setup_cargo_home
                echo "epsilon devShell: failed to isolate CARGO_HOME" >&2
                exit 1
              fi
            '';
          };
        });
    };
}
