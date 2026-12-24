{
  description = "epsilon: native Rust coding-agent harness";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs = { self, nixpkgs, ... }:
    let
      lib = nixpkgs.lib;
      systems = [ "aarch64-darwin" "aarch64-linux" "x86_64-linux" ];
      forAll = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # Normalized Nix store prefix (typically "/nix/store").
      storeDirNormalized =
        let
          segs = builtins.filter (seg: seg != "" && seg != ".") (lib.splitString "/" builtins.storeDir);
        in
        "/" + lib.concatStringsSep "/" segs;

      # Canonical single-line absolute runtime path strictly outside /nix/store,
      # rejecting string context, control characters, relative segments, and trailing slashes.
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
        && builtins.match ".*[[:cntrl:]].*" p == null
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

      # Valid iroh relay mode: "public", "local", or single-line http(s):// URL with host.
      isValidIrohRelayMode = mode:
        builtins.isString mode
        && !(builtins.hasContext mode)
        && (
          mode == "public"
          || mode == "local"
          || builtins.match "^https?://([^[:space:][:cntrl:]/:]+|\\[[0-9A-Fa-f:.]+])(:[0-9]+)?(/[^[:space:][:cntrl:]]*)?$" mode != null
        );

      # systemd EnvironmentFile= does not accept outer quotes and treats trailing '\'
      # as line continuation, so reject whitespace, control chars, quotes, and backslashes.
      isSafeSystemdEnvFilePath = p:
        isRuntimeAbsPath p
        && builtins.match ".*[[:space:][:cntrl:]\"'\\].*" p == null;

      # Reject empty, leading '-' (option injection), whitespace, control chars, or store context.
      isValidModel = m:
        builtins.isString m
        && !(builtins.hasContext m)
        && m != ""
        && builtins.match "^[^[:space:][:cntrl:]-][^[:space:][:cntrl:]]*$" m != null;

      isValidLogLevel = s:
        builtins.isString s
        && !(builtins.hasContext s)
        && s != ""
        && builtins.match ".*[[:space:][:cntrl:]].*" s == null;

      isValidEnvKey = k:
        builtins.isString k
        && !(builtins.hasContext k)
        && builtins.match "^[A-Za-z_][A-Za-z0-9_]*$" k != null;

      isSafeEnvValue = v:
        builtins.isString v
        && !(lib.hasInfix "\n" v)
        && !(lib.hasInfix "\r" v)
        && builtins.match ".*[[:cntrl:]].*" v == null;

      isSafeTmpfilesToken = s:
        builtins.isString s
        && !(builtins.hasContext s)
        && s != ""
        && builtins.match ".*[[:space:][:cntrl:]\"'\\].*" s == null;

      isSafeTmpfilesOwner = s:
        isSafeTmpfilesToken s && s != "-";

      # Pure-lib systemd escaping helpers (no NixOS `utils` dependency so Home Manager can reuse them).
      escapeSystemdExecArg = arg:
        builtins.replaceStrings [ "%" "$" ] [ "%%" "$$" ] (builtins.toJSON (toString arg));

      escapeSystemdExecArgs = args:
        lib.concatMapStringsSep " " escapeSystemdExecArg args;

      escapeSystemdUnquotedPath = p:
        builtins.replaceStrings [ "%" ] [ "%%" ] p;

      escapeSystemdEnvPair = k: v:
        builtins.replaceStrings [ "%" ] [ "%%" ] (builtins.toJSON "${k}=${toString v}");

      mkDaemonArgs = cfg:
        [
          "${cfg.package}/bin/epsilon"
          "--home"
          cfg.homeDir
        ]
        ++ lib.optionals (cfg.socketPath != null) [ "--sock" cfg.socketPath ]
        ++ [ "daemon" ]
        ++ lib.optionals (cfg.model != null) [ "--model" cfg.model ]
        ++ [ "--iroh-relay" cfg.iroh.relayMode ]
        ++ lib.optionals (cfg.iroh.port != null) [ "--iroh-port" (toString cfg.iroh.port) ]
        ++ [ "--direnv" cfg.direnvMode ]
        ++ cfg.extraArgs;

      mkWebArgs = cfg:
        [
          "${cfg.package}/bin/epsilon"
          "--no-autostart"
          "--home"
          cfg.homeDir
        ]
        ++ lib.optionals (cfg.socketPath != null) [ "--sock" cfg.socketPath ]
        ++ [
          "web"
          "--port"
          (toString cfg.web.port)
        ]
        ++ lib.optionals (cfg.web.wasmPath != null) [ "--wasm" "${cfg.web.wasmPath}" ]
        ++ cfg.web.extraArgs;

      mkDaemonEnv = cfg:
        cfg.extraEnvironment
        // lib.optionalAttrs (cfg.homeDir != null) {
          EPSILON_HOME = cfg.homeDir;
        }
        // lib.optionalAttrs (cfg.socketPath != null) {
          EPSILON_SOCK = cfg.socketPath;
        }
        // {
          EPSILON_IROH_RELAY = cfg.iroh.relayMode;
          EPSILON_DIRENV = cfg.direnvMode;
        }
        // lib.optionalAttrs (cfg.iroh.port != null) {
          EPSILON_IROH_PORT = toString cfg.iroh.port;
        }
        // lib.optionalAttrs (!cfg.autoReflect) {
          EPSILON_AUTO_REFLECT = "0";
        }
        // lib.optionalAttrs (cfg.logLevel != null) {
          RUST_LOG = cfg.logLevel;
        }
        // lib.optionalAttrs (cfg.joinCertFile != null) {
          EPSILON_JOIN_CERT_FILE = cfg.joinCertFile;
        };

      mkWebEnv = cfg:
        cfg.extraEnvironment
        // lib.optionalAttrs (cfg.homeDir != null) {
          EPSILON_HOME = cfg.homeDir;
        }
        // lib.optionalAttrs (cfg.socketPath != null) {
          EPSILON_SOCK = cfg.socketPath;
        }
        // lib.optionalAttrs (cfg.logLevel != null) {
          RUST_LOG = cfg.logLevel;
        };

      # Hardened launchd wrapper taking ONLY runtime paths (zero secrets baked into /nix/store or .plist).
      mkLaunchdStartScript = pkgs: cfg:
        let
          daemonExecArgs =
            lib.optionals (cfg.socketPath != null) [ "--sock" cfg.socketPath ]
            ++ [ "daemon" ]
            ++ lib.optionals (cfg.model != null) [ "--model" cfg.model ]
            ++ [ "--iroh-relay" cfg.iroh.relayMode ]
            ++ lib.optionals (cfg.iroh.port != null) [ "--iroh-port" (toString cfg.iroh.port) ]
            ++ [ "--direnv" cfg.direnvMode ]
            ++ cfg.extraArgs;
        in
        pkgs.writeShellScript "epsilon-launchd-start" ''
          set -euo pipefail
          umask 077

          ${if cfg.homeDir != null then ''
            resolved_home=${lib.escapeShellArg cfg.homeDir}
          '' else ''
            resolved_home="''${HOME:?HOME must be set}/.epsilon"
          ''}
          ${pkgs.coreutils}/bin/mkdir -p "$resolved_home" "$resolved_home/logs"
          ${pkgs.coreutils}/bin/chmod 0700 "$resolved_home" "$resolved_home/logs"

          ${lib.optionalString (cfg.environmentFile != null) ''
            env_file=${lib.escapeShellArg cfg.environmentFile}
            if [ ! -f "$env_file" ] || [ ! -r "$env_file" ]; then
              printf 'epsilon: environmentFile %s is missing, unreadable, or not a regular file\n' "$env_file" >&2
              exit 1
            fi
            mode="$(${pkgs.coreutils}/bin/stat -L -c '%a' "$env_file")"
            mode_oct=$(( 8#$mode ))
            if (( (mode_oct & 8#7007) != 0 || (mode_oct & 8#0022) != 0 )); then
              printf 'epsilon: environmentFile %s has unsafe permissions %s (special bits, world access, and group/world write are forbidden)\n' "$env_file" "$mode" >&2
              exit 1
            fi
            while IFS= read -r line || [ -n "$line" ]; do
              line="''${line%$'\r'}"
              trimmed="''${line#"''${line%%[![:space:]]*}"}"
              if [ -z "$trimmed" ] || [[ "$trimmed" == \#* ]]; then
                continue
              fi
              if [[ "$trimmed" != *=* ]]; then
                printf 'epsilon: invalid line in environmentFile %s (expected KEY=VALUE)\n' "$env_file" >&2
                exit 1
              fi
              key="''${trimmed%%=*}"
              val="''${trimmed#*=}"
              if [[ ! "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
                printf 'epsilon: invalid variable name in environmentFile %s\n' "$env_file" >&2
                exit 1
              fi
              if [ "''${#val}" -ge 2 ]; then
                first_char="''${val:0:1}"
                last_char="''${val: -1}"
                if [ "$first_char" = '"' ] && [ "$last_char" = '"' ]; then
                  val="''${val:1:''${#val}-2}"
                elif [ "$first_char" = "'" ] && [ "$last_char" = "'" ]; then
                  val="''${val:1:''${#val}-2}"
                fi
              fi
              export -- "$key=$val"
            done < "$env_file"
          ''}

          export EPSILON_HOME="$resolved_home"
          exec ${lib.escapeShellArg "${cfg.package}/bin/epsilon"} --home "$resolved_home" ${lib.escapeShellArgs daemonExecArgs}
        '';

      # Hardened launchd wrapper for the loopback WebUI companion service.
      mkLaunchdWebScript = pkgs: cfg:
        let
          webExecArgs =
            lib.optionals (cfg.socketPath != null) [ "--sock" cfg.socketPath ]
            ++ [
              "web"
              "--port"
              (toString cfg.web.port)
            ]
            ++ lib.optionals (cfg.web.wasmPath != null) [ "--wasm" "${cfg.web.wasmPath}" ]
            ++ cfg.web.extraArgs;
        in
        pkgs.writeShellScript "epsilon-launchd-web" ''
          set -euo pipefail
          umask 077

          ${if cfg.homeDir != null then ''
            resolved_home=${lib.escapeShellArg cfg.homeDir}
          '' else ''
            resolved_home="''${HOME:?HOME must be set}/.epsilon"
          ''}
          ${pkgs.coreutils}/bin/mkdir -p "$resolved_home" "$resolved_home/logs"
          ${pkgs.coreutils}/bin/chmod 0700 "$resolved_home" "$resolved_home/logs"

          export EPSILON_HOME="$resolved_home"
          exec ${lib.escapeShellArg "${cfg.package}/bin/epsilon"} --no-autostart --home "$resolved_home" ${lib.escapeShellArgs webExecArgs}
        '';

      # Thin ShellCheck-verified bootstrap wrapper shared by apps.<sys>.bootstrap and checks.
      mkBootstrapApp = pkgs: epsilonPkg:
        pkgs.writeShellApplication {
          name = "epsilon-bootstrap";
          runtimeInputs = [
            pkgs.coreutils
            pkgs.gnugrep
          ];
          text = ''
            ${lib.optionalString pkgs.stdenv.hostPlatform.isDarwin ''
              # Ensure macOS system directories (for /bin/launchctl) are appended after
              # runtimeInputs and user PATH without shadowing anything.
              for sys_dir in /bin /usr/bin; do
                case ":''${PATH:-}:" in
                  *":$sys_dir:"*) ;;
                  *) export PATH="''${PATH:+$PATH:}$sys_dir" ;;
                esac
              done
            ''}
            store_pkg=${lib.escapeShellArg "${epsilonPkg}"}
            install_profile=1
            skip_profile_mutation=0
            service_scope="user"
            has_binary=0
            has_local=0
            expect_service_val=0
            expect_binary_val=0
            end_of_opts=0
            forward_args=()

            for arg in "$@"; do
              if [ "$end_of_opts" -eq 1 ]; then
                forward_args+=("$arg")
                continue
              fi
              if [ "$expect_service_val" -eq 1 ]; then
                service_scope="$arg"
                expect_service_val=0
                forward_args+=("$arg")
                continue
              fi
              if [ "$expect_binary_val" -eq 1 ]; then
                expect_binary_val=0
                forward_args+=("$arg")
                continue
              fi
              case "$arg" in
                --)
                  end_of_opts=1
                  forward_args+=("$arg")
                  ;;
                --no-profile)
                  install_profile=0
                  ;;
                -h|--help|--dry-run)
                  skip_profile_mutation=1
                  forward_args+=("$arg")
                  ;;
                --local)
                  has_local=1
                  forward_args+=("$arg")
                  ;;
                --binary)
                  has_binary=1
                  expect_binary_val=1
                  forward_args+=("$arg")
                  ;;
                --binary=*)
                  has_binary=1
                  forward_args+=("$arg")
                  ;;
                --service)
                  expect_service_val=1
                  forward_args+=("$arg")
                  ;;
                --service=*)
                  service_scope="''${arg#--service=}"
                  forward_args+=("$arg")
                  ;;
                *)
                  forward_args+=("$arg")
                  ;;
              esac
            done

            install_to_profile() {
              local nix_flags=(--extra-experimental-features "nix-command flakes")
              local subcmd="install"
              if nix "''${nix_flags[@]}" profile add --help >/dev/null 2>&1; then
                subcmd="add"
              fi

              local err_file
              err_file="$(mktemp)"
              if nix "''${nix_flags[@]}" profile "$subcmd" "''${profile_args[@]}" "$store_pkg" 2>"$err_file"; then
                rm -f "$err_file"
                return 0
              fi

              # Only on a package/file conflict, replace exact `epsilon` entry and retry.
              # Real non-conflict errors fail closed without touching an existing profile.
              if grep -Eiq 'conflict|already|priority' "$err_file"; then
                rm -f "$err_file"
                nix "''${nix_flags[@]}" profile remove "''${profile_args[@]}" epsilon >/dev/null 2>&1 \
                  || nix "''${nix_flags[@]}" profile remove "''${profile_args[@]}" --regex '^epsilon(-[0-9].*)?$' >/dev/null 2>&1 \
                  || nix "''${nix_flags[@]}" profile remove "''${profile_args[@]}" '^epsilon(-[0-9].*)?$' >/dev/null 2>&1 \
                  || true
                nix "''${nix_flags[@]}" profile "$subcmd" "''${profile_args[@]}" "$store_pkg"
                return $?
              fi

              cat "$err_file" >&2
              rm -f "$err_file"
              return 1
            }

            profile_installed=0
            profile_args=()
            if [ "$install_profile" -eq 1 ] && [ "$skip_profile_mutation" -eq 0 ]; then
              if command -v nix >/dev/null 2>&1; then
                if [ "$service_scope" = "system" ]; then
                  if [ -w /nix/var/nix/profiles/default ] || [ -w /nix/var/nix/profiles ]; then
                    profile_args=(--profile /nix/var/nix/profiles/default)
                    install_to_profile
                    profile_installed=1
                  fi
                else
                  profile_args=()
                  install_to_profile
                  profile_installed=1
                fi
              else
                printf 'epsilon-bootstrap: nix not found on PATH; skipping profile install\n' >&2
              fi
            fi

            # Lexically validate & normalize a user profile base directory without
            # dereferencing symlinks (preserving upgrade-stable Nix profile paths).
            # Mirrors `service.rs:validate_binary_abs_path` (`PR-08`): rejects empty,
            # relative, root `/`, `//`, `.`/`..` segments, and ASCII control/DEL bytes;
            # strips a single trailing `/` so joining `/nix/...` never produces `//`.
            canonical_dir=""
            canonicalize_profile_base_dir() {
              local p="$1"
              canonical_dir=""
              case "$p" in
                /*) ;;
                *) return 1 ;;
              esac
              case "$p" in
                *[$'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f']*) return 1 ;;
              esac
              case "$p" in
                *//*) return 1 ;;
              esac
              p="''${p%/}"
              if [ -z "$p" ]; then
                return 1
              fi
              case "$p" in
                */./*|*/../*|*/.|*/..) return 1 ;;
              esac
              canonical_dir="$p"
            }

            safe_home=""
            if canonicalize_profile_base_dir "''${HOME:-}"; then
              safe_home="$canonical_dir"
            fi

            xdg_profile_bin=""
            if [ -n "''${XDG_STATE_HOME:-}" ]; then
              if canonicalize_profile_base_dir "$XDG_STATE_HOME"; then
                xdg_profile_bin="$canonical_dir/nix/profiles/profile/bin/epsilon"
              elif [ -n "$safe_home" ]; then
                xdg_profile_bin="$safe_home/.local/state/nix/profiles/profile/bin/epsilon"
              fi
            elif [ -n "$safe_home" ]; then
              xdg_profile_bin="$safe_home/.local/state/nix/profiles/profile/bin/epsilon"
            fi

            if [ "$service_scope" = "system" ]; then
              # Never select user-scoped profiles ($HOME/.nix-profile or XDG state profile)
              # in system mode (often under 0700 /root or user $HOME).
              if [ "$profile_installed" -eq 1 ] && [ -x "/nix/var/nix/profiles/default/bin/epsilon" ]; then
                epsilon_bin="/nix/var/nix/profiles/default/bin/epsilon"
              else
                epsilon_bin="$store_pkg/bin/epsilon"
              fi
            elif [ "$profile_installed" -eq 1 ] && [ -n "$safe_home" ] && [ -x "$safe_home/.nix-profile/bin/epsilon" ]; then
              epsilon_bin="$safe_home/.nix-profile/bin/epsilon"
            elif [ "$profile_installed" -eq 1 ] && [ -n "$xdg_profile_bin" ] && [ -x "$xdg_profile_bin" ]; then
              epsilon_bin="$xdg_profile_bin"
            elif [ "$profile_installed" -eq 1 ] && [ -x "/nix/var/nix/profiles/default/bin/epsilon" ]; then
              epsilon_bin="/nix/var/nix/profiles/default/bin/epsilon"
            else
              epsilon_bin="$store_pkg/bin/epsilon"
            fi

            cmd_args=(mesh bootstrap)
            if [ "$has_local" -eq 0 ]; then
              cmd_args+=(--local)
            fi
            if [ "$has_binary" -eq 0 ]; then
              cmd_args+=(--binary "$epsilon_bin")
            fi

            exec "$epsilon_bin" "''${cmd_args[@]}" "''${forward_args[@]}"
          '';
        };

      # Shared services.epsilon options across NixOS, nix-darwin, and Home Manager.
      mkCommonOptions = { lib, pkgs, defaultHomeDir, homeDirType, extraIrohOptions ? { } }: {
        enable = lib.mkEnableOption "epsilon persistent coding-agent daemon";

        package = lib.mkOption {
          type = lib.types.package;
          default = pkgs.epsilon or self.packages.${pkgs.stdenv.hostPlatform.system}.default;
          defaultText = lib.literalExpression "pkgs.epsilon or self.packages.\${pkgs.stdenv.hostPlatform.system}.default";
          description = "The epsilon package providing the daemon binary and WASM WebUI asset.";
        };

        installPackage = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Whether to install the epsilon package (and hyperrepo when enabled) into the environment PATH.";
        };

        homeDir = lib.mkOption {
          type = homeDirType;
          default = defaultHomeDir;
          description = "Runtime state directory for the epsilon daemon (must be a canonical absolute path outside /nix/store).";
        };

        socketPath = lib.mkOption {
          type = lib.types.nullOr lib.types.nonEmptyStr;
          default = null;
          description = "Optional Unix socket path for the daemon passed via --sock (defaults to <homeDir>/daemon.sock when null).";
        };

        model = lib.mkOption {
          type = lib.types.nullOr lib.types.nonEmptyStr;
          default = null;
          description = "Optional default model identifier passed to the epsilon daemon via --model.";
        };

        autoReflect = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Whether automatic background reflection is enabled (sets EPSILON_AUTO_REFLECT=0 when false).";
        };

        logLevel = lib.mkOption {
          type = lib.types.nullOr lib.types.nonEmptyStr;
          default = null;
          description = "Optional RUST_LOG filter directive for the epsilon daemon and WebUI services.";
        };

        environmentFile = lib.mkOption {
          type = lib.types.nullOr lib.types.nonEmptyStr;
          default = null;
          description = "Optional runtime path outside /nix/store to an environment file (mode 0600/0400/0440 recommended, e.g. for API keys). Never store secrets in /nix/store.";
        };

        joinCertFile = lib.mkOption {
          type = lib.types.nullOr lib.types.nonEmptyStr;
          default = null;
          description = "Optional runtime mode 0600 path outside /nix/store to a swarm join certificate exported as EPSILON_JOIN_CERT_FILE. Never store secrets in /nix/store.";
        };

        extraEnvironment = lib.mkOption {
          type = lib.types.attrsOf lib.types.str;
          default = { };
          description = "Additional non-secret environment variables passed to the epsilon daemon.";
        };

        extraPackages = lib.mkOption {
          type = lib.types.listOf lib.types.package;
          default = [ ];
          description = "Additional packages appended to the epsilon daemon runtime PATH.";
        };

        extraArgs = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ ];
          description = "Additional command-line arguments appended to the epsilon daemon invocation.";
        };

        iroh = {
          relayMode = lib.mkOption {
            type = lib.types.str;
            default = "public";
            description = "iroh relay mode for the live peer bus (\"public\", \"local\", or an explicit http(s):// relay URL).";
          };

          port = lib.mkOption {
            type = lib.types.nullOr lib.types.port;
            default = null;
            description = "Optional fixed UDP port (1..65535) for the live iroh peer bus.";
          };
        } // extraIrohOptions;

        web = {
          enable = lib.mkEnableOption "epsilon loopback Rust/WASM WebUI companion service";

          port = lib.mkOption {
            type = lib.types.port;
            default = 8787;
            description = "Loopback TCP port bound on 127.0.0.1 by epsilon web.";
          };

          wasmPath = lib.mkOption {
            type = lib.types.nullOr lib.types.path;
            default = null;
            description = "Optional explicit path to epsilon_web_ui.wasm passed via --wasm.";
          };

          extraArgs = lib.mkOption {
            type = lib.types.listOf lib.types.str;
            default = [ ];
            description = "Additional command-line arguments appended to the epsilon web invocation.";
          };
        };

        hyperrepo = {
          enable = lib.mkEnableOption "hyperrepo copy-on-write worktree tooling on the epsilon daemon PATH";

          package = lib.mkOption {
            type = lib.types.nullOr lib.types.package;
            default = pkgs.hyperrepo or null;
            defaultText = lib.literalExpression "pkgs.hyperrepo or null";
            description = "Package providing the hyperrepo CLI when services.epsilon.hyperrepo.enable is true.";
          };
        };

        direnv = {
          enable = lib.mkEnableOption "direnv on the epsilon daemon PATH";

          package = lib.mkOption {
            type = lib.types.package;
            default = pkgs.direnv;
            defaultText = lib.literalExpression "pkgs.direnv";
            description = "Package providing direnv when services.epsilon.direnv.enable is true.";
          };
        };

        direnvMode = lib.mkOption {
          type = lib.types.enum [ "auto" "on" "off" ];
          default = "auto";
          description = "Daemon-wide automatic direnv loading mode passed via --direnv and EPSILON_DIRENV.";
        };
      };

      mkCommonAssertions = { cfg, requireSystemdSafeEnvFile }: [
        {
          assertion = cfg.socketPath == null || isRuntimeAbsPath cfg.socketPath;
          message = "services.epsilon.socketPath must be null or a canonical single-line absolute runtime path outside ${builtins.storeDir}.";
        }
        {
          assertion = cfg.model == null || isValidModel cfg.model;
          message = "services.epsilon.model must be null or a non-empty model identifier without leading '-', whitespace, or control characters.";
        }
        {
          assertion = cfg.logLevel == null || isValidLogLevel cfg.logLevel;
          message = "services.epsilon.logLevel must be null or a single-line RUST_LOG directive without whitespace or control characters.";
        }
        {
          assertion =
            cfg.environmentFile == null
            || (if requireSystemdSafeEnvFile then isSafeSystemdEnvFilePath cfg.environmentFile else isRuntimeAbsPath cfg.environmentFile);
          message =
            if requireSystemdSafeEnvFile then
              "services.epsilon.environmentFile must be null or a canonical single-line absolute runtime path outside ${builtins.storeDir} without whitespace, quotes, or backslashes; never bake secrets into the Nix store."
            else
              "services.epsilon.environmentFile must be null or a canonical single-line absolute runtime path outside ${builtins.storeDir}; never bake secrets into the Nix store.";
        }
        {
          assertion = cfg.joinCertFile == null || isRuntimeAbsPath cfg.joinCertFile;
          message = "services.epsilon.joinCertFile must be null or a canonical single-line absolute runtime path (mode 0600) outside ${builtins.storeDir}; never bake swarm join certs into the Nix store.";
        }
        {
          assertion = isValidIrohRelayMode cfg.iroh.relayMode;
          message = "services.epsilon.iroh.relayMode must be \"public\", \"local\", or a single-line http(s):// URL with a host.";
        }
        {
          assertion = cfg.iroh.port == null || cfg.iroh.port != 0;
          message = "services.epsilon.iroh.port must be null or in 1..65535 (0 is not allowed).";
        }
        {
          assertion = !cfg.hyperrepo.enable || cfg.hyperrepo.package != null;
          message = "services.epsilon.hyperrepo.package must be set (non-null) when services.epsilon.hyperrepo.enable is true.";
        }
        {
          assertion = builtins.all (k: isValidEnvKey k && isSafeEnvValue cfg.extraEnvironment.${k}) (builtins.attrNames cfg.extraEnvironment);
          message = "services.epsilon.extraEnvironment keys must match ^[A-Za-z_][A-Za-z0-9_]*$ and values must not contain control characters or newlines.";
        }
      ];
    in {
      overlays =
        let
          epsilonOverlay = final: prev: {
            epsilon = self.packages.${final.stdenv.hostPlatform.system}.epsilon;
            epsilon-coord = self.packages.${final.stdenv.hostPlatform.system}.epsilon-coord;
            epsilon-web-pwa = self.packages.${final.stdenv.hostPlatform.system}.epsilon-web-pwa;
          } // lib.optionalAttrs ((self.packages.${prev.stdenv.hostPlatform.system} or { }) ? epsilon-macos) {
            epsilon-macos = self.packages.${final.stdenv.hostPlatform.system}.epsilon-macos;
          };
        in {
          default = epsilonOverlay;
          epsilon = epsilonOverlay;
        };

      packages = forAll (pkgs:
        let
          epsilon-web-ui-wasm = pkgs.rustPlatform.buildRustPackage {
            pname = "epsilon-web-ui-wasm";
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

            buildPhase = ''
              runHook preBuild

              cargo build \
                -j "$NIX_BUILD_CORES" \
                --offline \
                --frozen \
                -p epsilon-web-ui \
                --target wasm32-unknown-unknown \
                --release

              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall

              wasm="''${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/epsilon_web_ui.wasm"
              if [ ! -f "$wasm" ]; then
                echo "error: compiled WASM artifact not found at $wasm" >&2
                exit 1
              fi
              install -Dm0644 "$wasm" "$out/epsilon_web_ui.wasm"

              runHook postInstall
            '';

            doCheck = false;

            meta = {
              description = "WebAssembly UI kernel for epsilon web PWA";
              license = with pkgs.lib.licenses; [ mit asl20 ];
              platforms = systems;
            };
          };

          epsilon-web-pwa =
            let
              assetsDir = ./crates/epsilon-web/assets;
              faviconSvg = ''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none" stroke="#e5e7eb" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><rect x="2.2" y="2.2" width="15.6" height="15.6" rx="4.5" fill="#111318"/><path d="M13.4 5.8H8.5a2.1 2.1 0 0 0 0 4.2h3.4M8.5 10a2.1 2.1 0 0 0 0 4.2h4.9"/></svg>'';
              faviconIcoB64 = "AAABAAEAEBAAAAEAIACMAAAAFgAAAIlQTkcNChoKAAAADUlIRFIAAAAQAAAAEAgGAAAAH/P/YQAAAFNJREFUeNpjYIACE2uv/6RgBmQAEhAUliAJww0hRzOKIbgMePr8NVZMlAG4NKMbgtUAXLYR7QViNZPlBfoYQLEXKA5EiqORKgmJLvkBa44kJzsDAHn5wbY1gTPGAAAAAElFTkSuQmCC";
            in
            pkgs.runCommand "epsilon-web-pwa-0.1.0" {
              pname = "epsilon-web-pwa";
              version = "0.1.0";
              meta = {
                description = "Static PWA bundle for epsilon-coord --serve-ui";
                license = with pkgs.lib.licenses; [ mit asl20 ];
                platforms = systems;
              };
            } ''
              mkdir -p "$out/icons"

              install -Dm0644 "${assetsDir}/index.html" "$out/index.html"
              install -Dm0644 "${assetsDir}/app.js" "$out/app.js"
              install -Dm0644 "${assetsDir}/manifest.webmanifest" "$out/manifest.webmanifest"
              install -Dm0644 "${assetsDir}/sw.js" "$out/sw.js"
              install -Dm0644 "${assetsDir}/icons/icon-192.png" "$out/icons/icon-192.png"
              install -Dm0644 "${assetsDir}/icons/icon-512.png" "$out/icons/icon-512.png"
              install -Dm0644 "${assetsDir}/icons/apple-touch-icon.png" "$out/icons/apple-touch-icon.png"

              {
                cat "${assetsDir}/styles/tokens.css"
                printf '\n'
                cat "${assetsDir}/styles/layout.css"
                printf '\n'
                cat "${assetsDir}/styles/canvas.css"
                printf '\n'
                cat "${assetsDir}/styles/swarm_inbox.css"
                printf '\n'
                cat "${assetsDir}/styles/diagnostics.css"
              } > "$out/style.css"
              chmod 0644 "$out/style.css"

              printf '%s' ${lib.escapeShellArg faviconSvg} > "$out/favicon.svg"
              chmod 0644 "$out/favicon.svg"

              printf '%s' ${lib.escapeShellArg faviconIcoB64} | base64 -d > "$out/favicon.ico"
              chmod 0644 "$out/favicon.ico"
              ico_size="$(wc -c < "$out/favicon.ico" | tr -d '[:space:]')"
              ico_magic="$(od -An -tx1 -N4 "$out/favicon.ico" | tr -d ' \n')"
              if [ "$ico_size" != "162" ] || [ "$ico_magic" != "00000100" ]; then
                echo "error: favicon.ico invalid (size=$ico_size, magic=$ico_magic)" >&2
                exit 1
              fi

              install -Dm0644 "${epsilon-web-ui-wasm}/epsilon_web_ui.wasm" "$out/epsilon_web_ui.wasm"
              wasm_magic="$(od -An -tx1 -N4 "$out/epsilon_web_ui.wasm" | tr -d ' \n')"
              if [ "$wasm_magic" != "0061736d" ]; then
                echo "error: epsilon_web_ui.wasm missing \\0asm magic header (got: $wasm_magic)" >&2
                exit 1
              fi
            '';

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

            postInstall = ''
              install -Dm0644 \
                "${epsilon-web-ui-wasm}/epsilon_web_ui.wasm" \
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

          epsilon-coord = pkgs.rustPlatform.buildRustPackage {
            pname = "epsilon-coord";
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

            cargoBuildFlags = [ "-p" "epsilon-coord" "--bin" "epsilon-coord" ];

            doCheck = false;

            meta = {
              description = "Trustless global coordinator for epsilon Personal Mesh and multiplayer swarms";
              license = with pkgs.lib.licenses; [ mit asl20 ];
              mainProgram = "epsilon-coord";
              platforms = systems;
            };
          };

          darwinPackages = lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin (
            let
              epsilon-mobile-ffi = pkgs.rustPlatform.buildRustPackage {
                pname = "epsilon-mobile-ffi";
                version = "0.1.0";
                src = ./.;

                cargoLock = {
                  lockFile = ./Cargo.lock;
                };

                nativeBuildInputs = [
                  pkgs.pkg-config
                  pkgs.lld
                ];

                buildInputs = [
                  pkgs.libiconv
                ];

                MACOSX_DEPLOYMENT_TARGET = "14.0";

                cargoBuildFlags = [ "-p" "epsilon-mobile-ffi" "--lib" ];

                # Verified outside the Nix sandbox via `tools/verify full`.
                doCheck = false;

                installPhase = ''
                  runHook preInstall

                  target_dir="''${CARGO_TARGET_DIR:-target}/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release"
                  static_lib="$target_dir/libepsilon_mobile_ffi.a"
                  if [ ! -f "$static_lib" ]; then
                    echo "error: compiled static library not found at $static_lib" >&2
                    exit 1
                  fi

                  xcf="$out/Frameworks/EpsilonMobileFFI.xcframework"
                  slice="$xcf/macos-arm64"
                  mkdir -p "$slice/Headers"

                  install -Dm0644 "$static_lib" "$slice/libepsilon_mobile_ffi.a"
                  install -Dm0644 crates/epsilon-mobile-ffi/include/epsilon_mobile_ffi.h "$slice/Headers/epsilon_mobile_ffi.h"
                  install -Dm0644 crates/epsilon-mobile-ffi/include/module.modulemap "$slice/Headers/module.modulemap"

                  cat > "$xcf/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AvailableLibraries</key>
	<array>
		<dict>
			<key>BinaryPath</key>
			<string>libepsilon_mobile_ffi.a</string>
			<key>HeadersPath</key>
			<string>Headers</string>
			<key>LibraryIdentifier</key>
			<string>macos-arm64</string>
			<key>LibraryPath</key>
			<string>libepsilon_mobile_ffi.a</string>
			<key>SupportedArchitectures</key>
			<array>
				<string>arm64</string>
			</array>
			<key>SupportedPlatform</key>
			<string>macos</string>
		</dict>
	</array>
	<key>CFBundlePackageType</key>
	<string>XFWK</string>
	<key>XCFrameworkFormatVersion</key>
	<string>1.0</string>
</dict>
</plist>
PLIST

                  runHook postInstall
                '';

                meta = {
                  description = "Rust C-ABI XCFramework for epsilon Apple native surfaces";
                  license = with pkgs.lib.licenses; [ mit asl20 ];
                  platforms = [ "aarch64-darwin" ];
                };
              };

              epsilon-macos = pkgs.stdenv.mkDerivation {
                pname = "epsilon-macos";
                version = "0.1.0";

                src = lib.fileset.toSource {
                  root = ./mobile/ios;
                  fileset = lib.fileset.unions [
                    ./mobile/ios/Package.swift
                    ./mobile/ios/Sources/EpsilonShared
                    ./mobile/ios/Sources/EpsilonMac
                    ./mobile/ios/Sources/EpsilonCompanion
                    ./mobile/ios/Tests/EpsilonSharedTests
                  ];
                };

                nativeBuildInputs = [
                  pkgs.rcodesign
                  pkgs.swift
                  pkgs.swiftpm
                ];

                buildInputs = [
                  pkgs.apple-sdk_15
                ];

                # Bundle signing is performed in postFixup with rcodesign after
                # rpath fixup and stripping so Info.plist and CodeResources are sealed.
                darwinDontCodeSign = true;

                # Use SwiftPM's native build system because Swift 6.4's default
                # swiftbuild engine invokes nixpkgs' sigtool `codesign` to verify
                # XCFramework signatures, and sigtool only implements signing.
                swiftpmFlags = [
                  "--build-system"
                  "native"
                  "--product"
                  "EpsilonMac"
                ];

                # Stage the pure offline Rust XCFramework before SwiftPM configures
                # Package.swift so hasXCFramework evaluates true and links real FFI.
                postPatch = ''
                  mkdir -p Frameworks
                  cp -R "${epsilon-mobile-ffi}/Frameworks/EpsilonMobileFFI.xcframework" Frameworks/
                  chmod -R u+w Frameworks
                '';

                # Swift 6.4.0 in nixpkgs propagates apple-sdk_27 where SwiftUI @State
                # requires Apple's closed-source SwiftUIMacros plugin. Pin SDKROOT to
                # apple-sdk_15 (macOS 15.5 SDK) where SwiftUI.State is a standard
                # property wrapper so pure offline Nix sandbox builds succeed.
                preBuild = ''
                  export DEVELOPER_DIR="${pkgs.apple-sdk_15}"
                  export SDKROOT="${pkgs.apple-sdk_15}/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
                  export NIX_APPLE_SDK_VERSION=150500
                '';

            # Render the macOS Retina AppIcon.icns purely inside the sandbox via
            # headless CoreGraphics + ImageIO (no WindowServer or /usr/bin/iconutil).
            postBuild = ''
              cat > gen_icon.swift <<'SWIFT'
import CoreGraphics
import Foundation
import ImageIO

let specs: [(osType: String, pixels: Int)] = [
    ("icp4", 16),
    ("ic11", 32),
    ("icp5", 32),
    ("ic12", 64),
    ("ic07", 128),
    ("ic13", 256),
    ("ic08", 256),
    ("ic14", 512),
    ("ic09", 512),
    ("ic10", 1024),
]

let colorSpace = CGColorSpaceCreateDeviceRGB()

func cgColor(_ hex: UInt32, alpha: CGFloat = 1.0) -> CGColor {
    let r = CGFloat((hex >> 16) & 0xFF) / 255.0
    let g = CGFloat((hex >> 8) & 0xFF) / 255.0
    let b = CGFloat(hex & 0xFF) / 255.0
    return CGColor(colorSpace: colorSpace, components: [r, g, b, alpha])!
}

func renderIcon(pixels: Int) -> Data {
    let size = CGFloat(pixels)
    guard let ctx = CGContext(
        data: nil,
        width: pixels,
        height: pixels,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
        fputs("error: failed to allocate CGContext for \(pixels)px\n", stderr)
        exit(1)
    }

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high

    let inset = size * 0.088
    let tileRect = CGRect(x: inset, y: inset, width: size - inset * 2.0, height: size - inset * 2.0)
    let u = tileRect.width
    let cx = tileRect.midX
    let cy = tileRect.midY
    let cornerRadius = u * 0.225
    let squircle = CGPath(
        roundedRect: tileRect,
        cornerWidth: cornerRadius,
        cornerHeight: cornerRadius,
        transform: nil
    )

    if pixels >= 64 {
        ctx.saveGState()
        ctx.setShadow(
            offset: CGSize(width: 0, height: -size * 0.018),
            blur: size * 0.036,
            color: cgColor(0x000000, alpha: 0.38)
        )
        ctx.setFillColor(cgColor(0x0E0F16, alpha: 1.0))
        ctx.addPath(squircle)
        ctx.fillPath()
        ctx.restoreGState()
    }

    ctx.saveGState()
    ctx.addPath(squircle)
    ctx.clip()

    if let bgGradient = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            cgColor(0x0E0F16, alpha: 1.0),
            cgColor(0x141A33, alpha: 1.0),
            cgColor(0x1C254A, alpha: 1.0),
        ] as CFArray,
        locations: [0.0, 0.55, 1.0]
    ) {
        ctx.drawLinearGradient(
            bgGradient,
            start: CGPoint(x: cx, y: tileRect.minY),
            end: CGPoint(x: cx, y: tileRect.maxY),
            options: []
        )
    }

    if let radialGlow = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            cgColor(0x6C9CFF, alpha: 0.20),
            cgColor(0x6C9CFF, alpha: 0.0),
        ] as CFArray,
        locations: [0.0, 1.0]
    ) {
        let glowCenter = CGPoint(x: cx, y: cy + u * 0.22)
        ctx.drawRadialGradient(
            radialGlow,
            startCenter: glowCenter,
            startRadius: 0,
            endCenter: glowCenter,
            endRadius: u * 0.62,
            options: []
        )
    }

    let borderWidth = max(1.0, size * 0.014)
    let innerRect = tileRect.insetBy(dx: borderWidth * 0.5, dy: borderWidth * 0.5)
    let innerSquircle = CGPath(
        roundedRect: innerRect,
        cornerWidth: max(1.0, cornerRadius - borderWidth * 0.5),
        cornerHeight: max(1.0, cornerRadius - borderWidth * 0.5),
        transform: nil
    )
    ctx.addPath(innerSquircle)
    ctx.setStrokeColor(cgColor(0x6C9CFF, alpha: 0.28))
    ctx.setLineWidth(borderWidth)
    ctx.strokePath()

    let glyphPath = CGMutablePath()
    let gx = cx + u * 0.012

    glyphPath.move(to: CGPoint(x: gx + u * 0.155, y: cy + u * 0.185))
    glyphPath.addCurve(
        to: CGPoint(x: gx - u * 0.162, y: cy + u * 0.125),
        control1: CGPoint(x: gx + u * 0.075, y: cy + u * 0.278),
        control2: CGPoint(x: gx - u * 0.166, y: cy + u * 0.268)
    )
    glyphPath.addCurve(
        to: CGPoint(x: gx + u * 0.012, y: cy + u * 0.002),
        control1: CGPoint(x: gx - u * 0.160, y: cy + u * 0.036),
        control2: CGPoint(x: gx - u * 0.088, y: cy + u * 0.002)
    )

    glyphPath.move(to: CGPoint(x: gx - u * 0.078, y: cy + u * 0.002))
    glyphPath.addLine(to: CGPoint(x: gx + u * 0.105, y: cy + u * 0.002))

    glyphPath.move(to: CGPoint(x: gx + u * 0.012, y: cy + u * 0.002))
    glyphPath.addCurve(
        to: CGPoint(x: gx - u * 0.178, y: cy - u * 0.135),
        control1: CGPoint(x: gx - u * 0.095, y: cy + u * 0.002),
        control2: CGPoint(x: gx - u * 0.182, y: cy - u * 0.040)
    )
    glyphPath.addCurve(
        to: CGPoint(x: gx + u * 0.172, y: cy - u * 0.178),
        control1: CGPoint(x: gx - u * 0.174, y: cy - u * 0.278),
        control2: CGPoint(x: gx + u * 0.090, y: cy - u * 0.282)
    )

    let strokeWidth = max(1.6, u * 0.094)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)

    if pixels >= 32 {
        ctx.saveGState()
        ctx.setShadow(
            offset: .zero,
            blur: u * 0.075,
            color: cgColor(0x6C9CFF, alpha: 0.55)
        )
        ctx.addPath(glyphPath)
        ctx.setStrokeColor(cgColor(0xA8C5FF, alpha: 0.45))
        ctx.setLineWidth(strokeWidth * 1.12)
        ctx.strokePath()
        ctx.restoreGState()
    }

    ctx.addPath(glyphPath)
    ctx.setStrokeColor(cgColor(0xF3F6FF, alpha: 1.0))
    ctx.setLineWidth(strokeWidth)
    ctx.strokePath()

    ctx.restoreGState()

    guard let image = ctx.makeImage(),
          let destData = CFDataCreateMutable(nil, 0),
          let dest = CGImageDestinationCreateWithData(destData, "public.png" as CFString, 1, nil) else {
        fputs("error: failed to encode PNG for \(pixels)px\n", stderr)
        exit(1)
    }
    CGImageDestinationAddImage(dest, image, nil)
    guard CGImageDestinationFinalize(dest) else {
        fputs("error: failed to finalize PNG for \(pixels)px\n", stderr)
        exit(1)
    }
    return destData as Data
}

func appendUInt32BE(_ data: inout Data, _ value: UInt32) {
    var be = value.bigEndian
    withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
}

guard CommandLine.arguments.count >= 2 else {
    fputs("error: missing AppIcon.icns output path\n", stderr)
    exit(1)
}

var body = Data()
for spec in specs {
    let png = renderIcon(pixels: spec.pixels)
    let typeBytes = Array(spec.osType.utf8)
    precondition(typeBytes.count == 4)
    body.append(contentsOf: typeBytes)
    appendUInt32BE(&body, UInt32(8 + png.count))
    body.append(png)
}

var icns = Data("icns".utf8)
appendUInt32BE(&icns, UInt32(8 + body.count))
icns.append(body)

try icns.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
SWIFT
              swiftc -O -target arm64-apple-macos14.0 gen_icon.swift -o gen_icon
              ./gen_icon AppIcon.icns
              test -s AppIcon.icns
            '';

            dontUseSwiftpmInstall = true;

            installPhase = ''
              runHook preInstall

              bin_dir="$(swiftpmBinPath)"
              binary_path="$bin_dir/EpsilonMac"
              if [ ! -f "$binary_path" ]; then
                echo "error: compiled EpsilonMac binary not found at $binary_path" >&2
                exit 1
              fi

              app_bundle="$out/Applications/Epsilon.app"
              mkdir -p "$app_bundle/Contents/MacOS" "$app_bundle/Contents/Resources" "$out/bin"

              install -Dm0755 "$binary_path" "$app_bundle/Contents/MacOS/EpsilonMac"
              install -Dm0644 AppIcon.icns "$app_bundle/Contents/Resources/AppIcon.icns"

              shopt -s nullglob
              for resource_bundle in "$bin_dir"/*.bundle; do
                cp -R "$resource_bundle" "$app_bundle/Contents/Resources/"
              done
              shopt -u nullglob

              cat > "$app_bundle/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleDisplayName</key>
	<string>Epsilon</string>
	<key>CFBundleExecutable</key>
	<string>EpsilonMac</string>
	<key>CFBundleIconFile</key>
	<string>AppIcon</string>
	<key>CFBundleIdentifier</key>
	<string>dev.epsilon.macos</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>Epsilon</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>0.1.0</string>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>LSMinimumSystemVersion</key>
	<string>14.0</string>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>NSPrincipalClass</key>
	<string>NSApplication</string>
	<key>NSSupportsAutomaticTermination</key>
	<true/>
</dict>
</plist>
PLIST

              cat > "$out/bin/epsilon-macos" <<SH
#!/bin/sh
exec "$out/Applications/Epsilon.app/Contents/MacOS/EpsilonMac" "\$@"
SH
              chmod 0755 "$out/bin/epsilon-macos"

              runHook postInstall
            '';

            postFixup = ''
              rcodesign sign "$out/Applications/Epsilon.app"
            '';

                meta = {
                  description = "Native macOS SwiftUI client for epsilon (Epsilon.app)";
                  license = with pkgs.lib.licenses; [ mit asl20 ];
                  mainProgram = "epsilon-macos";
                  platforms = [ "aarch64-darwin" ];
                };
              };
            in {
              inherit epsilon-macos;
            }
          );
        in {
          inherit epsilon epsilon-coord epsilon-web-pwa;
          default = epsilon;
        } // darwinPackages);

      apps = forAll (pkgs:
        let
          epsilonPkg = self.packages.${pkgs.stdenv.hostPlatform.system}.epsilon;
          bootstrapApp = mkBootstrapApp pkgs epsilonPkg;
        in {
          default = {
            type = "app";
            program = "${epsilonPkg}/bin/epsilon";
            meta = {
              description = "Run the epsilon native Rust coding-agent CLI";
            };
          };
          bootstrap = {
            type = "app";
            program = "${bootstrapApp}/bin/epsilon-bootstrap";
            meta = {
              description =
                if pkgs.stdenv.hostPlatform.isDarwin then
                  "Install epsilon into the Nix profile and bootstrap the local launchd daemon"
                else
                  "Install epsilon into the Nix profile and bootstrap the local systemd daemon";
            };
          };
        } // lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
          epsilon-macos = {
            type = "app";
            program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.epsilon-macos}/bin/epsilon-macos";
            meta = {
              description = "Launch the native macOS Epsilon.app client";
            };
          };
        });

      nixosModules =
        let
          epsilonModule = { config, lib, pkgs, ... }:
            let
              cfg = config.services.epsilon;
              stateDirectory =
                let
                  rel = lib.removePrefix "/var/lib/" cfg.homeDir;
                in
                if
                  isRuntimeAbsPath cfg.homeDir
                  && lib.hasPrefix "/var/lib/" cfg.homeDir
                  && rel != ""
                  && builtins.match "^[A-Za-z0-9._/-]+$" rel != null
                then
                  rel
                else
                  null;
            in {
              options.services.epsilon = (mkCommonOptions {
                inherit lib pkgs;
                defaultHomeDir = "/var/lib/epsilon";
                homeDirType = lib.types.nonEmptyStr;
                extraIrohOptions = {
                  openFirewall = lib.mkOption {
                    type = lib.types.bool;
                    default = false;
                    description = "Whether to open services.epsilon.iroh.port in networking.firewall.allowedUDPPorts (requires iroh.port != null and iroh.relayMode != \"local\").";
                  };
                };
              }) // {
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
              };

              config = lib.mkIf cfg.enable {
                assertions = [
                  {
                    assertion = isRuntimeAbsPath cfg.homeDir;
                    message = "services.epsilon.homeDir must be a canonical single-line absolute runtime path outside ${builtins.storeDir} (got: ${cfg.homeDir}).";
                  }
                  {
                    assertion = stateDirectory != null || (isSafeTmpfilesToken cfg.homeDir && isSafeTmpfilesOwner cfg.user && isSafeTmpfilesOwner cfg.group);
                    message = "services.epsilon.homeDir, user, and group must not contain whitespace, quotes, backslashes, or control characters (and user/group must not be \"-\") when managed via systemd.tmpfiles.rules.";
                  }
                  {
                    assertion = !cfg.iroh.openFirewall || (cfg.iroh.port != null && cfg.iroh.relayMode != "local");
                    message = "services.epsilon.iroh.openFirewall requires services.epsilon.iroh.port != null and services.epsilon.iroh.relayMode != \"local\".";
                  }
                ] ++ mkCommonAssertions {
                  inherit cfg;
                  requireSystemdSafeEnvFile = true;
                };

                environment.systemPackages = lib.mkIf cfg.installPackage (
                  [ cfg.package ]
                  ++ lib.optionals (cfg.hyperrepo.enable && cfg.hyperrepo.package != null) [ cfg.hyperrepo.package ]
                );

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

                networking.firewall.allowedUDPPorts = lib.mkIf (cfg.iroh.openFirewall && cfg.iroh.port != null) [
                  cfg.iroh.port
                ];

                systemd.tmpfiles.rules = lib.mkIf (stateDirectory == null) [
                  "d ${escapeSystemdUnquotedPath cfg.homeDir} 0700 ${escapeSystemdUnquotedPath cfg.user} ${escapeSystemdUnquotedPath cfg.group} -"
                ];

                systemd.services.epsilon = {
                  description = "epsilon persistent coding-agent daemon";
                  after = [ "network-online.target" ];
                  wants = [ "network-online.target" ];
                  wantedBy = [ "multi-user.target" ];

                  path =
                    [
                      cfg.package
                      pkgs.bash
                      pkgs.coreutils
                      pkgs.git
                      pkgs.openssh
                    ]
                    ++ lib.optionals cfg.direnv.enable [ cfg.direnv.package ]
                    ++ lib.optionals (cfg.hyperrepo.enable && cfg.hyperrepo.package != null) [
                      cfg.hyperrepo.package
                      pkgs.util-linux
                    ]
                    ++ cfg.extraPackages;

                  environment = mkDaemonEnv cfg;

                  serviceConfig = {
                    Type = "simple";
                    User = cfg.user;
                    Group = cfg.group;
                    ExecStart = escapeSystemdExecArgs (mkDaemonArgs cfg);
                    Restart = "on-failure";
                    RestartSec = "5s";
                    TimeoutStopSec = "35s";
                    UMask = "0077";
                  } // lib.optionalAttrs (stateDirectory != null) {
                    StateDirectory = stateDirectory;
                    StateDirectoryMode = "0700";
                  } // lib.optionalAttrs (cfg.environmentFile != null) {
                    EnvironmentFile = escapeSystemdUnquotedPath cfg.environmentFile;
                  };
                };

                systemd.services.epsilon-web = lib.mkIf cfg.web.enable {
                  description = "epsilon loopback WebUI server";
                  after = [ "epsilon.service" ];
                  requires = [ "epsilon.service" ];
                  wantedBy = [ "multi-user.target" ];

                  path = [
                    cfg.package
                    pkgs.coreutils
                  ];

                  environment = mkWebEnv cfg;

                  serviceConfig = {
                    Type = "simple";
                    User = cfg.user;
                    Group = cfg.group;
                    ExecStart = escapeSystemdExecArgs (mkWebArgs cfg);
                    Restart = "on-failure";
                    RestartSec = "3s";
                    UMask = "0077";
                  };
                };
              };
            };
        in {
          default = epsilonModule;
          epsilon = epsilonModule;
          epsilon-coord = import ./nix/epsilon-coord-module.nix {
            packageForSystem = system: self.packages.${system}.epsilon-coord;
            pwaPackageForSystem = system: self.packages.${system}.epsilon-web-pwa;
          };
        };

      darwinModules =
        let
          epsilonDarwinModule = { config, lib, pkgs, ... }:
            let
              cfg = config.services.epsilon;
              runtimePackages =
                [
                  cfg.package
                  pkgs.bash
                  pkgs.coreutils
                  pkgs.git
                  pkgs.openssh
                ]
                ++ lib.optionals cfg.direnv.enable [ cfg.direnv.package ]
                ++ lib.optionals (cfg.hyperrepo.enable && cfg.hyperrepo.package != null) [ cfg.hyperrepo.package ]
                ++ cfg.extraPackages;
              daemonPath = "${lib.makeBinPath runtimePackages}:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin:/usr/sbin:/sbin";
              webPath = "${lib.makeBinPath [ cfg.package pkgs.coreutils ]}:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin:/usr/sbin:/sbin";
              daemonServiceConfig = {
                ProgramArguments = [ "${mkLaunchdStartScript pkgs cfg}" ];
                RunAtLoad = true;
                KeepAlive = {
                  SuccessfulExit = false;
                };
                ThrottleInterval = 5;
                ProcessType = "Standard";
                Umask = 63;
                EnvironmentVariables = (mkDaemonEnv cfg) // {
                  PATH = daemonPath;
                };
              } // lib.optionalAttrs (cfg.homeDir != null) {
                StandardOutPath = "${cfg.homeDir}/logs/daemon.log";
                StandardErrorPath = "${cfg.homeDir}/logs/daemon.err.log";
              };
              webServiceConfig = {
                ProgramArguments = [ "${mkLaunchdWebScript pkgs cfg}" ];
                RunAtLoad = true;
                KeepAlive = {
                  SuccessfulExit = false;
                };
                ThrottleInterval = 5;
                ProcessType = "Standard";
                Umask = 63;
                EnvironmentVariables = (mkWebEnv cfg) // {
                  PATH = webPath;
                };
              } // lib.optionalAttrs (cfg.homeDir != null) {
                StandardOutPath = "${cfg.homeDir}/logs/web.log";
                StandardErrorPath = "${cfg.homeDir}/logs/web.err.log";
              };
            in {
              options.services.epsilon = (mkCommonOptions {
                inherit lib pkgs;
                defaultHomeDir = null;
                homeDirType = lib.types.nullOr lib.types.nonEmptyStr;
              }) // {
                launchdMode = lib.mkOption {
                  type = lib.types.enum [ "user-agent" "daemon" ];
                  default = "user-agent";
                  description = "Launchd service scope on macOS: \"user-agent\" (launchd.user.agents) or \"daemon\" (launchd.daemons, requires user and homeDir).";
                };

                user = lib.mkOption {
                  type = lib.types.nullOr lib.types.nonEmptyStr;
                  default = null;
                  description = "User account for launchd.daemons.epsilon when launchdMode = \"daemon\".";
                };

                group = lib.mkOption {
                  type = lib.types.nullOr lib.types.nonEmptyStr;
                  default = null;
                  description = "Optional group for launchd.daemons.epsilon when launchdMode = \"daemon\".";
                };

                installMacApp = lib.mkOption {
                  type = lib.types.bool;
                  default = false;
                  description = "Whether to install the native macOS Epsilon.app bundle (epsilon-macos) into environment.systemPackages.";
                };

                macAppPackage = lib.mkOption {
                  type = lib.types.nullOr lib.types.package;
                  default = pkgs.epsilon-macos or (self.packages.${pkgs.stdenv.hostPlatform.system}.epsilon-macos or null);
                  defaultText = lib.literalExpression "pkgs.epsilon-macos or (self.packages.\${pkgs.stdenv.hostPlatform.system}.epsilon-macos or null)";
                  description = "Package providing Epsilon.app when services.epsilon.installMacApp is true.";
                };
              };

              config = lib.mkIf cfg.enable {
                assertions = [
                  {
                    assertion = cfg.homeDir == null || isRuntimeAbsPath cfg.homeDir;
                    message = "services.epsilon.homeDir must be null or a canonical single-line absolute runtime path outside ${builtins.storeDir}.";
                  }
                  {
                    assertion = cfg.launchdMode != "daemon" || (cfg.user != null && cfg.homeDir != null);
                    message = "services.epsilon.launchdMode = \"daemon\" requires both services.epsilon.user and services.epsilon.homeDir to be set.";
                  }
                  {
                    assertion = !cfg.installMacApp || cfg.macAppPackage != null;
                    message = "services.epsilon.macAppPackage must be set (non-null) when services.epsilon.installMacApp is true.";
                  }
                ] ++ mkCommonAssertions {
                  inherit cfg;
                  requireSystemdSafeEnvFile = false;
                };

                environment.systemPackages = lib.mkIf (cfg.installPackage || cfg.installMacApp) (
                  lib.optionals cfg.installPackage (
                    [ cfg.package ]
                    ++ lib.optionals (cfg.hyperrepo.enable && cfg.hyperrepo.package != null) [ cfg.hyperrepo.package ]
                  )
                  ++ lib.optionals (cfg.installMacApp && cfg.macAppPackage != null) [ cfg.macAppPackage ]
                );

                launchd.user.agents = lib.mkIf (cfg.launchdMode == "user-agent") ({
                  epsilon = {
                    serviceConfig = daemonServiceConfig;
                  };
                } // lib.optionalAttrs cfg.web.enable {
                  epsilon-web = {
                    serviceConfig = webServiceConfig;
                  };
                });

                launchd.daemons = lib.mkIf (cfg.launchdMode == "daemon") (
                  let
                    ownerAttrs =
                      lib.optionalAttrs (cfg.user != null) { UserName = cfg.user; }
                      // lib.optionalAttrs (cfg.group != null) { GroupName = cfg.group; };
                  in {
                    epsilon = {
                      serviceConfig = daemonServiceConfig // ownerAttrs;
                    };
                  } // lib.optionalAttrs cfg.web.enable {
                    epsilon-web = {
                      serviceConfig = webServiceConfig // ownerAttrs;
                    };
                  }
                );
              };
            };
        in {
          default = epsilonDarwinModule;
          epsilon = epsilonDarwinModule;
        };

      homeManagerModules =
        let
          epsilonHomeModule = { config, lib, pkgs, ... }:
            let
              cfg = config.services.epsilon;
              defaultHomeDir = "${config.home.homeDirectory}/.epsilon";
              isLinux = pkgs.stdenv.hostPlatform.isLinux;
              isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
              runtimePackages =
                [
                  cfg.package
                  pkgs.bash
                  pkgs.coreutils
                  pkgs.git
                  pkgs.openssh
                ]
                ++ lib.optionals cfg.direnv.enable [ cfg.direnv.package ]
                ++ lib.optionals (cfg.hyperrepo.enable && cfg.hyperrepo.package != null) (
                  [ cfg.hyperrepo.package ]
                  ++ lib.optionals isLinux [ pkgs.util-linux ]
                )
                ++ cfg.extraPackages;
              linuxDaemonPath = "${lib.makeBinPath runtimePackages}:${config.home.homeDirectory}/.nix-profile/bin:/nix/var/nix/profiles/default/bin:/usr/local/bin:/usr/bin:/bin";
              linuxWebPath = "${lib.makeBinPath [ cfg.package pkgs.coreutils ]}:${config.home.homeDirectory}/.nix-profile/bin:/nix/var/nix/profiles/default/bin:/usr/local/bin:/usr/bin:/bin";
              darwinDaemonPath = "${lib.makeBinPath runtimePackages}:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin:/usr/sbin:/sbin";
              darwinWebPath = "${lib.makeBinPath [ cfg.package pkgs.coreutils ]}:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin:/usr/sbin:/sbin";
              linuxDaemonEnv = (mkDaemonEnv cfg) // { PATH = linuxDaemonPath; };
              linuxWebEnv = (mkWebEnv cfg) // { PATH = linuxWebPath; };
              envAttrsToSystemdList = env:
                map (k: escapeSystemdEnvPair k env.${k}) (builtins.attrNames env);
            in {
              options.services.epsilon = mkCommonOptions {
                inherit lib pkgs;
                inherit defaultHomeDir;
                homeDirType = lib.types.nonEmptyStr;
              };

              config = lib.mkIf cfg.enable {
                assertions = [
                  {
                    assertion = isRuntimeAbsPath cfg.homeDir;
                    message = "services.epsilon.homeDir must be a canonical single-line absolute runtime path outside ${builtins.storeDir} (got: ${cfg.homeDir}).";
                  }
                ] ++ mkCommonAssertions {
                  inherit cfg;
                  requireSystemdSafeEnvFile = isLinux;
                };

                home.packages = lib.mkIf cfg.installPackage (
                  [ cfg.package ]
                  ++ lib.optionals (cfg.hyperrepo.enable && cfg.hyperrepo.package != null) [ cfg.hyperrepo.package ]
                );

                home.sessionVariables =
                  lib.optionalAttrs (cfg.homeDir != defaultHomeDir) {
                    EPSILON_HOME = cfg.homeDir;
                  }
                  // lib.optionalAttrs (cfg.socketPath != null) {
                    EPSILON_SOCK = cfg.socketPath;
                  };

                systemd.user.services = lib.mkIf isLinux ({
                  epsilon = {
                    Unit = {
                      Description = "epsilon persistent coding-agent daemon";
                      After = [ "network-online.target" ];
                      Wants = [ "network-online.target" ];
                    };
                    Service = {
                      Type = "simple";
                      ExecStart = escapeSystemdExecArgs (mkDaemonArgs cfg);
                      Environment = envAttrsToSystemdList linuxDaemonEnv;
                      Restart = "on-failure";
                      RestartSec = 5;
                      TimeoutStopSec = 35;
                      UMask = "0077";
                    } // lib.optionalAttrs (cfg.environmentFile != null) {
                      EnvironmentFile = escapeSystemdUnquotedPath cfg.environmentFile;
                    };
                    Install = {
                      WantedBy = [ "default.target" ];
                    };
                  };
                } // lib.optionalAttrs cfg.web.enable {
                  epsilon-web = {
                    Unit = {
                      Description = "epsilon loopback WebUI server";
                      After = [ "epsilon.service" ];
                      Requires = [ "epsilon.service" ];
                    };
                    Service = {
                      Type = "simple";
                      ExecStart = escapeSystemdExecArgs (mkWebArgs cfg);
                      Environment = envAttrsToSystemdList linuxWebEnv;
                      Restart = "on-failure";
                      RestartSec = 3;
                      UMask = "0077";
                    };
                    Install = {
                      WantedBy = [ "default.target" ];
                    };
                  };
                });

                launchd.agents = lib.mkIf isDarwin ({
                  epsilon = {
                    enable = true;
                    config = {
                      ProgramArguments = [ "${mkLaunchdStartScript pkgs cfg}" ];
                      RunAtLoad = true;
                      KeepAlive = {
                        SuccessfulExit = false;
                      };
                      ThrottleInterval = 5;
                      ProcessType = "Standard";
                      Umask = 63;
                      EnvironmentVariables = (mkDaemonEnv cfg) // {
                        PATH = darwinDaemonPath;
                      };
                      StandardOutPath = "${cfg.homeDir}/logs/daemon.log";
                      StandardErrorPath = "${cfg.homeDir}/logs/daemon.err.log";
                    };
                  };
                } // lib.optionalAttrs cfg.web.enable {
                  epsilon-web = {
                    enable = true;
                    config = {
                      ProgramArguments = [ "${mkLaunchdWebScript pkgs cfg}" ];
                      RunAtLoad = true;
                      KeepAlive = {
                        SuccessfulExit = false;
                      };
                      ThrottleInterval = 5;
                      ProcessType = "Standard";
                      Umask = 63;
                      EnvironmentVariables = (mkWebEnv cfg) // {
                        PATH = darwinWebPath;
                      };
                      StandardOutPath = "${cfg.homeDir}/logs/web.log";
                      StandardErrorPath = "${cfg.homeDir}/logs/web.err.log";
                    };
                  };
                });
              };
            };
        in {
          default = epsilonHomeModule;
          epsilon = epsilonHomeModule;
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
              direnv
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

      checks = forAll (pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
          fakeEpsilon = pkgs.writeShellScriptBin "epsilon" ''
            exit 0
          '';
          fakeHyperrepo = pkgs.writeShellScriptBin "hyperrepo" ''
            exit 0
          '';
          fakeWasm = pkgs.writeText "epsilon_web_ui.wasm" "fake-wasm";
          contextSecret = "${pkgs.writeText "leaked.env" "GEMINI_API_KEY=bad"}";

          failedAssertions = evaled:
            map (a: a.message) (builtins.filter (a: !a.assertion) evaled.config.assertions);

          mkEvalCheck = name: ok:
            if ok then
              pkgs.runCommand "check-${name}" { } ''
                echo "PASS: ${name}" > "$out"
              ''
            else
              throw "flake check ${name} failed";

          # Schema stubs for nix-darwin and Home Manager (zero extra flake inputs).
          assertionType = lib.types.submodule {
            options = {
              assertion = lib.mkOption { type = lib.types.bool; };
              message = lib.mkOption { type = lib.types.str; };
            };
          };

          darwinStubModule = {
            options = {
              assertions = lib.mkOption {
                type = lib.types.listOf assertionType;
                default = [ ];
              };
              environment.systemPackages = lib.mkOption {
                type = lib.types.listOf lib.types.package;
                default = [ ];
              };
              launchd.user.agents = lib.mkOption {
                type = lib.types.attrsOf (lib.types.submodule {
                  options.serviceConfig = lib.mkOption {
                    type = lib.types.attrsOf lib.types.anything;
                    default = { };
                  };
                });
                default = { };
              };
              launchd.daemons = lib.mkOption {
                type = lib.types.attrsOf (lib.types.submodule {
                  options.serviceConfig = lib.mkOption {
                    type = lib.types.attrsOf lib.types.anything;
                    default = { };
                  };
                });
                default = { };
              };
            };
            config._module.args.pkgs = pkgs;
          };

          mkHmStubModule = targetPkgs: homeDir: {
            options = {
              assertions = lib.mkOption {
                type = lib.types.listOf assertionType;
                default = [ ];
              };
              home.homeDirectory = lib.mkOption {
                type = lib.types.str;
                default = homeDir;
              };
              home.packages = lib.mkOption {
                type = lib.types.listOf lib.types.package;
                default = [ ];
              };
              home.sessionVariables = lib.mkOption {
                type = lib.types.attrsOf lib.types.str;
                default = { };
              };
              systemd.user.services = lib.mkOption {
                type = lib.types.attrsOf (lib.types.submodule {
                  options = {
                    Unit = lib.mkOption {
                      type = lib.types.attrsOf lib.types.anything;
                      default = { };
                    };
                    Service = lib.mkOption {
                      type = lib.types.attrsOf lib.types.anything;
                      default = { };
                    };
                    Install = lib.mkOption {
                      type = lib.types.attrsOf lib.types.anything;
                      default = { };
                    };
                  };
                });
                default = { };
              };
              launchd.agents = lib.mkOption {
                type = lib.types.attrsOf (lib.types.submodule {
                  options = {
                    enable = lib.mkOption {
                      type = lib.types.bool;
                      default = false;
                    };
                    config = lib.mkOption {
                      type = lib.types.attrsOf lib.types.anything;
                      default = { };
                    };
                  };
                });
                default = { };
              };
            };
            config._module.args.pkgs = targetPkgs;
          };

          linuxMockPkgs = pkgs // {
            stdenv = pkgs.stdenv // {
              hostPlatform = pkgs.stdenv.hostPlatform // {
                isLinux = true;
                isDarwin = false;
              };
            };
          };

          darwinMockPkgs = pkgs // {
            stdenv = pkgs.stdenv // {
              hostPlatform = pkgs.stdenv.hostPlatform // {
                isLinux = false;
                isDarwin = true;
              };
            };
          };

          evalDarwin = serviceCfg:
            lib.evalModules {
              modules = [
                darwinStubModule
                self.darwinModules.default
                {
                  services.epsilon = {
                    enable = true;
                    package = fakeEpsilon;
                  } // serviceCfg;
                }
              ];
            };

          evalHm = targetPkgs: homeDir: serviceCfg:
            lib.evalModules {
              modules = [
                (mkHmStubModule targetPkgs homeDir)
                self.homeManagerModules.default
                {
                  services.epsilon = {
                    enable = true;
                    package = fakeEpsilon;
                  } // serviceCfg;
                }
              ];
            };

          fakeCoord = pkgs.writeShellScriptBin "epsilon-coord" ''
            exit 0
          '';

          fakePwa = pkgs.writeTextDir "index.html" "<!doctype html>";

          evalNixos = serviceCfg:
            lib.nixosSystem {
              inherit system;
              modules = [
                self.nixosModules.default
                {
                  system.stateVersion = "24.11";
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "/dev/null";
                    fsType = "ext4";
                  };
                  services.epsilon = {
                    enable = true;
                    package = fakeEpsilon;
                  } // serviceCfg;
                }
              ];
            };

          evalNixosCoord = serviceCfg:
            lib.nixosSystem {
              inherit system;
              modules = [
                self.nixosModules.epsilon-coord
                {
                  system.stateVersion = "24.11";
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "/dev/null";
                    fsType = "ext4";
                  };
                  services.epsilon-coord = {
                    enable = true;
                    package = fakeCoord;
                  } // serviceCfg;
                }
              ];
            };

          # Overlay evaluation check (pure eval, never builds Rust or Swift).
          overlayOk =
            let
              overlaidDefault = import nixpkgs {
                inherit system;
                overlays = [ self.overlays.default ];
              };
              overlaidNamed = import nixpkgs {
                inherit system;
                overlays = [ self.overlays.epsilon ];
              };
              expectedDrv = builtins.unsafeDiscardStringContext self.packages.${system}.epsilon.drvPath;
              expectedCoordDrv = builtins.unsafeDiscardStringContext self.packages.${system}.epsilon-coord.drvPath;
              expectedPwaDrv = builtins.unsafeDiscardStringContext self.packages.${system}.epsilon-web-pwa.drvPath;
              macAppOverlayOk =
                if pkgs.stdenv.hostPlatform.isDarwin then
                  let
                    expectedMacDrv = builtins.unsafeDiscardStringContext self.packages.${system}.epsilon-macos.drvPath;
                  in
                  overlaidDefault ? epsilon-macos
                  && overlaidNamed ? epsilon-macos
                  && overlaidDefault.epsilon-macos.pname == "epsilon-macos"
                  && overlaidDefault.epsilon-macos.meta.mainProgram == "epsilon-macos"
                  && builtins.unsafeDiscardStringContext overlaidDefault.epsilon-macos.drvPath == expectedMacDrv
                  && builtins.unsafeDiscardStringContext overlaidNamed.epsilon-macos.drvPath == expectedMacDrv
                else
                  !(overlaidDefault ? epsilon-macos) && !(overlaidNamed ? epsilon-macos);
            in
            overlaidDefault ? epsilon
            && overlaidNamed ? epsilon
            && overlaidDefault.epsilon.pname == "epsilon"
            && overlaidDefault.epsilon.meta.mainProgram == "epsilon"
            && builtins.unsafeDiscardStringContext overlaidDefault.epsilon.drvPath == expectedDrv
            && builtins.unsafeDiscardStringContext overlaidNamed.epsilon.drvPath == expectedDrv
            && overlaidDefault ? epsilon-coord
            && overlaidNamed ? epsilon-coord
            && overlaidDefault.epsilon-coord.pname == "epsilon-coord"
            && overlaidDefault.epsilon-coord.meta.mainProgram == "epsilon-coord"
            && builtins.unsafeDiscardStringContext overlaidDefault.epsilon-coord.drvPath == expectedCoordDrv
            && builtins.unsafeDiscardStringContext overlaidNamed.epsilon-coord.drvPath == expectedCoordDrv
            && overlaidDefault ? epsilon-web-pwa
            && overlaidNamed ? epsilon-web-pwa
            && overlaidDefault.epsilon-web-pwa.pname == "epsilon-web-pwa"
            && builtins.unsafeDiscardStringContext overlaidDefault.epsilon-web-pwa.drvPath == expectedPwaDrv
            && builtins.unsafeDiscardStringContext overlaidNamed.epsilon-web-pwa.drvPath == expectedPwaDrv
            && macAppOverlayOk;

          # NixOS module evaluation check (Linux only).
          nixosOk =
            let
              defaultEval = evalNixos { };
              fullEval = evalNixos {
                homeDir = "/var/lib/epsilon";
                socketPath = "/run/epsilon/daemon.sock";
                model = "gemini-2.5-pro";
                autoReflect = false;
                logLevel = "info";
                environmentFile = "/run/secrets/epsilon.env";
                joinCertFile = "/run/secrets/join.cert";
                extraEnvironment = { CUSTOM_FLAG = "1"; };
                extraPackages = [ pkgs.jq ];
                extraArgs = [ "--extra-arg" ];
                iroh = {
                  relayMode = "https://relay.example.com:8443/v1";
                  port = 11204;
                  openFirewall = true;
                };
                web = {
                  enable = true;
                  port = 8899;
                  wasmPath = fakeWasm;
                  extraArgs = [ "--json" ];
                };
                hyperrepo = {
                  enable = true;
                  package = fakeHyperrepo;
                };
                direnv = {
                  enable = true;
                };
                direnvMode = "on";
              };
              tmpfilesEval = evalNixos {
                homeDir = "/srv/epsilon";
              };
              pctTmpfilesEval = evalNixos {
                homeDir = "/srv/epsilon%m";
              };
              varLibPctTmpfilesEval = evalNixos {
                homeDir = "/var/lib/epsilon%m";
              };
              negCases = [
                (evalNixos { environmentFile = "/nix/store/fake-secret.env"; })
                (evalNixos { environmentFile = contextSecret; })
                (evalNixos { environmentFile = "/run/secrets/my epsilon.env"; })
                (evalNixos { environmentFile = "/run/secrets/\"epsilon\".env"; })
                (evalNixos { environmentFile = "/run/secrets/'epsilon'.env"; })
                (evalNixos { environmentFile = "/run/secrets/epsilon\\bad.env"; })
                (evalNixos { joinCertFile = "/nix/store/fake-join.cert"; })
                (evalNixos { homeDir = "/nix/store/fake-home"; })
                (evalNixos { homeDir = "/srv/bad home"; })
                (evalNixos { homeDir = "/srv/epsilon"; createUser = false; user = "-"; })
                (evalNixos { homeDir = "/srv/epsilon"; createUser = false; group = "-"; })
                (evalNixos { iroh.relayMode = "ftp://relay.example.com"; })
                (evalNixos { iroh.relayMode = "invalid-mode"; })
                (evalNixos { iroh.port = 0; })
                (evalNixos { iroh = { openFirewall = true; port = null; }; })
                (evalNixos { iroh = { openFirewall = true; port = 11204; relayMode = "local"; }; })
                (evalNixos { hyperrepo = { enable = true; package = null; }; })
                (evalNixos { model = "--injected"; })
              ];
              defaultSvc = defaultEval.config.systemd.services.epsilon;
              fullSvc = fullEval.config.systemd.services.epsilon;
              fullWebSvc = fullEval.config.systemd.services.epsilon-web;
            in
            failedAssertions defaultEval == [ ]
            && defaultSvc.serviceConfig.StateDirectory == "epsilon"
            && defaultSvc.serviceConfig.StateDirectoryMode == "0700"
            && defaultSvc.serviceConfig.UMask == "0077"
            && defaultSvc.serviceConfig.TimeoutStopSec == "35s"
            && defaultSvc.environment.EPSILON_HOME == "/var/lib/epsilon"
            && defaultSvc.environment.EPSILON_IROH_RELAY == "public"
            && defaultSvc.environment.EPSILON_DIRENV == "auto"
            && !(defaultEval.config.systemd.services ? epsilon-web)
            && builtins.elem fakeEpsilon defaultEval.config.environment.systemPackages
            && failedAssertions fullEval == [ ]
            && fullSvc.serviceConfig.EnvironmentFile == "/run/secrets/epsilon.env"
            && fullSvc.environment.EPSILON_AUTO_REFLECT == "0"
            && fullSvc.environment.RUST_LOG == "info"
            && fullSvc.environment.EPSILON_IROH_PORT == "11204"
            && fullSvc.environment.EPSILON_DIRENV == "on"
            && fullSvc.environment.EPSILON_JOIN_CERT_FILE == "/run/secrets/join.cert"
            && fullSvc.environment.CUSTOM_FLAG == "1"
            && lib.hasInfix "--sock" fullSvc.serviceConfig.ExecStart
            && lib.hasInfix "--model" fullSvc.serviceConfig.ExecStart
            && lib.hasInfix "--iroh-port" fullSvc.serviceConfig.ExecStart
            && lib.hasInfix "--direnv" fullSvc.serviceConfig.ExecStart
            && fullEval.config.networking.firewall.allowedUDPPorts == [ 11204 ]
            && lib.hasInfix "--no-autostart" fullWebSvc.serviceConfig.ExecStart
            && lib.hasInfix "8899" fullWebSvc.serviceConfig.ExecStart
            && lib.hasInfix "--wasm" fullWebSvc.serviceConfig.ExecStart
            && fullWebSvc.after == [ "epsilon.service" ]
            && fullWebSvc.requires == [ "epsilon.service" ]
            && builtins.elem fakeHyperrepo fullSvc.path
            && builtins.elem pkgs.util-linux fullSvc.path
            && builtins.elem pkgs.direnv fullSvc.path
            && builtins.elem pkgs.jq fullSvc.path
            && failedAssertions tmpfilesEval == [ ]
            && !(tmpfilesEval.config.systemd.services.epsilon.serviceConfig ? StateDirectory)
            && builtins.elem "d /srv/epsilon 0700 epsilon epsilon -" tmpfilesEval.config.systemd.tmpfiles.rules
            && failedAssertions pctTmpfilesEval == [ ]
            && !(pctTmpfilesEval.config.systemd.services.epsilon.serviceConfig ? StateDirectory)
            && builtins.elem "d /srv/epsilon%%m 0700 epsilon epsilon -" pctTmpfilesEval.config.systemd.tmpfiles.rules
            && failedAssertions varLibPctTmpfilesEval == [ ]
            && !(varLibPctTmpfilesEval.config.systemd.services.epsilon.serviceConfig ? StateDirectory)
            && builtins.elem "d /var/lib/epsilon%%m 0700 epsilon epsilon -" varLibPctTmpfilesEval.config.systemd.tmpfiles.rules
            && builtins.all (e: failedAssertions e != [ ]) negCases;

          # NixOS epsilon-coord module evaluation check (Linux only).
          nixosCoordOk =
            let
              privateEval = evalNixosCoord {
                mode = "private";
                accessTokenFile = "/run/agenix/coord-token";
                trustForwardedFor = true;
                maxMailboxBytes = 16777216;
                maxPinAttempts = 5;
                pinTtlSeconds = 180;
                maxConnections = 128;
                relayUrl = "https://relay.example.com:8443";
                allowNodes = [ "node-a:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" ];
                allowCas = [ "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210" ];
              };
              ipv6OpenEval = evalNixosCoord {
                mode = "open";
                listenAddress = "::1";
                port = 8777;
                powBits = 14;
              };
              serveUiEval = evalNixosCoord {
                mode = "open";
                serveUi = {
                  enable = true;
                  package = fakePwa;
                  loopbackPort = 29471;
                  allowRelays = [ "https://relay-b.example.com" ];
                  allowAnyWss = false;
                };
              };
              serveUiDefaultPkgEval = evalNixosCoord {
                mode = "open";
                serveUi.enable = true;
              };
              negCases = [
                (evalNixosCoord { mode = "private"; accessTokenFile = "/nix/store/fake-token"; })
                (evalNixosCoord { mode = "private"; accessTokenFile = contextSecret; })
                (evalNixosCoord { mode = "private"; accessTokenFile = "/run/secrets/bad:colon"; })
                (evalNixosCoord { mode = "private"; accessTokenFile = null; allowNodes = [ ]; allowCas = [ ]; })
                (evalNixosCoord { mode = "open"; stateDir = "/nix/store/fake-state"; })
                (evalNixosCoord { mode = "open"; stateDir = "/var/lib/../etc/coord"; })
                (evalNixosCoord { mode = "open"; stateDir = "/srv/coord"; })
                (evalNixosCoord { mode = "open"; listenAddress = "not-an-ip"; })
                (evalNixosCoord { mode = "open"; listenAddress = "[::1]"; })
                (evalNixosCoord { mode = "open"; relayUrl = "ftp://relay.example.com"; })
                (evalNixosCoord { mode = "open"; serveUi = { enable = true; package = fakePwa; uiDir = "/srv/epsilon-ui"; }; })
                (evalNixosCoord { mode = "open"; serveUi = { enable = true; package = null; uiDir = null; }; })
                (evalNixosCoord { mode = "open"; serveUi = { enable = true; package = fakePwa; allowRelays = [ "https://a;b" ]; }; })
                (evalNixosCoord { mode = "open"; serveUi = { enable = true; package = fakePwa; allowRelays = [ "https://*.evil.com" ]; }; })
              ];
              privSvc = privateEval.config.systemd.services.epsilon-coord.serviceConfig;
              openSvc = ipv6OpenEval.config.systemd.services.epsilon-coord.serviceConfig;
              serveUiSvc = serveUiEval.config.systemd.services.epsilon-coord.serviceConfig;
            in
            failedAssertions privateEval == [ ]
            && privSvc.DynamicUser == true
            && privSvc.StateDirectory == "epsilon-coord"
            && privSvc.StateDirectoryMode == "0700"
            && privSvc.UMask == "0077"
            && privSvc.NoNewPrivileges == true
            && privSvc.ProtectSystem == "strict"
            && privSvc.ProtectHome == true
            && privSvc.PrivateTmp == true
            && privSvc.CapabilityBoundingSet == ""
            && privSvc.LockPersonality == true
            && privSvc.RestrictAddressFamilies == [ "AF_INET" "AF_INET6" ]
            && privSvc.LoadCredential == [ "access-token:/run/agenix/coord-token" ]
            && lib.hasInfix "\"--access-token-file\" \"%d/access-token\"" privSvc.ExecStart
            && lib.hasInfix "\"--trust-forwarded-for\"" privSvc.ExecStart
            && lib.hasInfix "\"--bind\" \"127.0.0.1:7777\"" privSvc.ExecStart
            && lib.hasInfix "\"--state-dir\" \"/var/lib/epsilon-coord\"" privSvc.ExecStart
            && lib.hasInfix "\"--max-mailbox-bytes\" \"16777216\"" privSvc.ExecStart
            && lib.hasInfix "\"--max-pin-attempts\" \"5\"" privSvc.ExecStart
            && lib.hasInfix "\"--pin-ttl-seconds\" \"180\"" privSvc.ExecStart
            && lib.hasInfix "\"--max-connections\" \"128\"" privSvc.ExecStart
            && lib.hasInfix "\"--relay-url\" \"https://relay.example.com:8443\"" privSvc.ExecStart
            && failedAssertions ipv6OpenEval == [ ]
            && openSvc.LoadCredential == [ ]
            && !(lib.hasInfix "--access-token-file" openSvc.ExecStart)
            && lib.hasInfix "\"--bind\" \"[::1]:8777\"" openSvc.ExecStart
            && lib.hasInfix "\"--mode\" \"open\"" openSvc.ExecStart
            && lib.hasInfix "\"--pow-bits\" \"14\"" openSvc.ExecStart
            && failedAssertions serveUiEval == [ ]
            && lib.hasInfix "\"--serve-ui\" \"${builtins.unsafeDiscardStringContext "${fakePwa}"}\"" serveUiSvc.ExecStart
            && lib.hasInfix "\"--ui-loopback-port\" \"29471\"" serveUiSvc.ExecStart
            && lib.hasInfix "\"--ui-allow-relay\" \"https://relay-b.example.com\"" serveUiSvc.ExecStart
            && !(lib.hasInfix "--ui-allow-any-wss" serveUiSvc.ExecStart)
            && failedAssertions serveUiDefaultPkgEval == [ ]
            && builtins.unsafeDiscardStringContext serveUiDefaultPkgEval.config.services.epsilon-coord.serveUi.package.drvPath
               == builtins.unsafeDiscardStringContext self.packages.${system}.epsilon-web-pwa.drvPath
            && builtins.all (e: failedAssertions e != [ ]) negCases;

          # nix-darwin module evaluation check (all systems).
          darwinOk =
            let
              fakeMacApp = pkgs.writeShellScriptBin "epsilon-macos" ''
                exit 0
              '';
              userAgentEval = evalDarwin {
                launchdMode = "user-agent";
                web.enable = true;
              };
              daemonEval = evalDarwin {
                launchdMode = "daemon";
                user = "_epsilon";
                group = "_epsilon";
                homeDir = "/var/lib/epsilon";
                environmentFile = "/etc/epsilon/daemon.env";
                model = "gemini-2.5-pro";
                direnv.enable = true;
                direnvMode = "on";
                hyperrepo = {
                  enable = true;
                  package = fakeHyperrepo;
                };
                installMacApp = true;
                macAppPackage = fakeMacApp;
                web.enable = true;
              };
              macAppOnlyEval = evalDarwin {
                installPackage = false;
                installMacApp = true;
                macAppPackage = fakeMacApp;
              };
              negCases = [
                (evalDarwin { launchdMode = "daemon"; user = null; homeDir = "/var/lib/epsilon"; })
                (evalDarwin { launchdMode = "daemon"; user = "_epsilon"; homeDir = null; })
                (evalDarwin { environmentFile = "/nix/store/secret.env"; })
                (evalDarwin { environmentFile = contextSecret; })
                (evalDarwin { joinCertFile = "/nix/store/join.cert"; })
                (evalDarwin { homeDir = "/nix/store/home"; })
                (evalDarwin { iroh.relayMode = "invalid"; })
                (evalDarwin { iroh.port = 0; })
                (evalDarwin { hyperrepo = { enable = true; package = null; }; })
                (evalDarwin { installMacApp = true; macAppPackage = null; })
                (evalDarwin { model = "-bad"; })
              ];
              uaCfg = userAgentEval.config.launchd.user.agents.epsilon.serviceConfig;
              dmCfg = daemonEval.config.launchd.daemons.epsilon.serviceConfig;
              dmWebCfg = daemonEval.config.launchd.daemons.epsilon-web.serviceConfig;
            in
            failedAssertions userAgentEval == [ ]
            && userAgentEval.config.launchd.user.agents ? epsilon
            && userAgentEval.config.launchd.user.agents ? epsilon-web
            && !(userAgentEval.config.launchd.daemons ? epsilon)
            && builtins.elem fakeEpsilon userAgentEval.config.environment.systemPackages
            && !(builtins.elem fakeMacApp userAgentEval.config.environment.systemPackages)
            && uaCfg.Umask == 63
            && uaCfg.RunAtLoad == true
            && uaCfg.KeepAlive == { SuccessfulExit = false; }
            && uaCfg.ThrottleInterval == 5
            && uaCfg.ProcessType == "Standard"
            && !(uaCfg ? StandardOutPath)
            && failedAssertions daemonEval == [ ]
            && daemonEval.config.launchd.daemons ? epsilon
            && daemonEval.config.launchd.daemons ? epsilon-web
            && !(daemonEval.config.launchd.user.agents ? epsilon)
            && builtins.elem fakeEpsilon daemonEval.config.environment.systemPackages
            && builtins.elem fakeMacApp daemonEval.config.environment.systemPackages
            && failedAssertions macAppOnlyEval == [ ]
            && !(builtins.elem fakeEpsilon macAppOnlyEval.config.environment.systemPackages)
            && builtins.elem fakeMacApp macAppOnlyEval.config.environment.systemPackages
            && dmCfg.Umask == 63
            && dmCfg.UserName == "_epsilon"
            && dmCfg.GroupName == "_epsilon"
            && dmCfg.StandardOutPath == "/var/lib/epsilon/logs/daemon.log"
            && dmCfg.StandardErrorPath == "/var/lib/epsilon/logs/daemon.err.log"
            && dmWebCfg.StandardOutPath == "/var/lib/epsilon/logs/web.log"
            && builtins.all (e: failedAssertions e != [ ]) negCases;

          # Home Manager module evaluation checks (Linux + Darwin branches, all systems).
          hmLinuxOk =
            let
              defaultEval = evalHm linuxMockPkgs "/home/testuser" { };
              customEval = evalHm linuxMockPkgs "/home/testuser" {
                homeDir = "/home/testuser/.local/share/epsilon";
                socketPath = "/home/testuser/.local/share/epsilon/custom.sock";
                environmentFile = "/home/testuser/.config/epsilon/daemon.env";
                model = "gemini-2.5-pro";
                autoReflect = false;
                iroh = {
                  relayMode = "local";
                  port = 11204;
                };
                web = {
                  enable = true;
                  port = 8788;
                };
                direnv.enable = true;
                direnvMode = "on";
                hyperrepo = {
                  enable = true;
                  package = fakeHyperrepo;
                };
              };
              negCases = [
                (evalHm linuxMockPkgs "/home/testuser" { environmentFile = "/nix/store/secret.env"; })
                (evalHm linuxMockPkgs "/home/testuser" { environmentFile = contextSecret; })
                (evalHm linuxMockPkgs "/home/testuser" { environmentFile = "/home/testuser/my secret.env"; })
                (evalHm linuxMockPkgs "/home/testuser" { environmentFile = "/home/testuser/\"secret\".env"; })
                (evalHm linuxMockPkgs "/home/testuser" { joinCertFile = "/nix/store/join.cert"; })
                (evalHm linuxMockPkgs "/home/testuser" { homeDir = "/nix/store/home"; })
                (evalHm linuxMockPkgs "/home/testuser" { iroh.relayMode = "bad"; })
                (evalHm linuxMockPkgs "/home/testuser" { iroh.port = 0; })
                (evalHm linuxMockPkgs "/home/testuser" { hyperrepo = { enable = true; package = null; }; })
                (evalHm linuxMockPkgs "/home/testuser" { model = "-bad"; })
              ];
              svc = customEval.config.systemd.user.services.epsilon;
              webSvc = customEval.config.systemd.user.services.epsilon-web;
            in
            failedAssertions defaultEval == [ ]
            && defaultEval.config.home.sessionVariables == { }
            && defaultEval.config.systemd.user.services ? epsilon
            && !(defaultEval.config.launchd.agents ? epsilon)
            && failedAssertions customEval == [ ]
            && customEval.config.home.sessionVariables == {
              EPSILON_HOME = "/home/testuser/.local/share/epsilon";
              EPSILON_SOCK = "/home/testuser/.local/share/epsilon/custom.sock";
            }
            && builtins.isList svc.Service.Environment
            && builtins.any (s: lib.hasInfix "PATH=" s) svc.Service.Environment
            && builtins.any (s: lib.hasInfix "EPSILON_AUTO_REFLECT=0" s) svc.Service.Environment
            && svc.Service.EnvironmentFile == "/home/testuser/.config/epsilon/daemon.env"
            && svc.Service.UMask == "0077"
            && svc.Service.Restart == "on-failure"
            && svc.Service.RestartSec == 5
            && svc.Install.WantedBy == [ "default.target" ]
            && lib.hasInfix "--no-autostart" webSvc.Service.ExecStart
            && lib.hasInfix "8788" webSvc.Service.ExecStart
            && builtins.all (e: failedAssertions e != [ ]) negCases;

          hmDarwinOk =
            let
              defaultEval = evalHm darwinMockPkgs "/Users/testuser" {
                web.enable = true;
              };
              customEval = evalHm darwinMockPkgs "/Users/testuser" {
                homeDir = "/Users/testuser/.config/epsilon";
                socketPath = "/Users/testuser/.config/epsilon/daemon.sock";
                environmentFile = "/Users/testuser/.config/epsilon/daemon.env";
                direnv.enable = true;
                direnvMode = "auto";
              };
              negCases = [
                (evalHm darwinMockPkgs "/Users/testuser" { environmentFile = "/nix/store/secret.env"; })
                (evalHm darwinMockPkgs "/Users/testuser" { environmentFile = contextSecret; })
                (evalHm darwinMockPkgs "/Users/testuser" { joinCertFile = "/nix/store/join.cert"; })
                (evalHm darwinMockPkgs "/Users/testuser" { homeDir = "/nix/store/home"; })
                (evalHm darwinMockPkgs "/Users/testuser" { iroh.relayMode = "bad"; })
                (evalHm darwinMockPkgs "/Users/testuser" { iroh.port = 0; })
                (evalHm darwinMockPkgs "/Users/testuser" { hyperrepo = { enable = true; package = null; }; })
                (evalHm darwinMockPkgs "/Users/testuser" { model = "-bad"; })
              ];
              agent = defaultEval.config.launchd.agents.epsilon;
              webAgent = defaultEval.config.launchd.agents.epsilon-web;
            in
            failedAssertions defaultEval == [ ]
            && defaultEval.config.home.sessionVariables == { }
            && !(defaultEval.config.systemd.user.services ? epsilon)
            && agent.enable == true
            && agent.config.Umask == 63
            && agent.config.RunAtLoad == true
            && agent.config.KeepAlive == { SuccessfulExit = false; }
            && agent.config.ThrottleInterval == 5
            && agent.config.ProcessType == "Standard"
            && agent.config.StandardOutPath == "/Users/testuser/.epsilon/logs/daemon.log"
            && webAgent.enable == true
            && webAgent.config.StandardOutPath == "/Users/testuser/.epsilon/logs/web.log"
            && failedAssertions customEval == [ ]
            && customEval.config.home.sessionVariables == {
              EPSILON_HOME = "/Users/testuser/.config/epsilon";
              EPSILON_SOCK = "/Users/testuser/.config/epsilon/daemon.sock";
            }
            && builtins.all (e: failedAssertions e != [ ]) negCases;

          # Real runtime bash test executing mkLaunchdStartScript & mkLaunchdWebScript.
          wrapperTestRoot = "/tmp/epsilon-launchd-wrapper-test-${system}";
          echoEpsilon = pkgs.writeShellScriptBin "epsilon" ''
            printf 'ARGS:%s\n' "$*"
            printf 'EPSILON_HOME=%s\n' "''${EPSILON_HOME:-}"
            printf 'GEMINI_API_KEY=%s\n' "''${GEMINI_API_KEY:-}"
            printf 'BASE64_TOKEN=%s\n' "''${BASE64_TOKEN:-}"
            printf 'QUOTED_SINGLE=%s\n' "''${QUOTED_SINGLE:-}"
            printf 'QUOTED_DOUBLE=%s\n' "''${QUOTED_DOUBLE:-}"
            printf 'EMPTY_QUOTED=%s\n' "''${EMPTY_QUOTED-__UNSET__}"
            printf 'CMD_INJECT=%s\n' "''${CMD_INJECT:-}"
            printf 'BACKTICK_INJECT=%s\n' "''${BACKTICK_INJECT:-}"
            printf 'QUOTED_INJECT=%s\n' "''${QUOTED_INJECT:-}"
            printf 'NO_TRAILING_NL=%s\n' "''${NO_TRAILING_NL:-}"
          '';
          baseWrapperCfg = {
            package = echoEpsilon;
            homeDir = "${wrapperTestRoot}/home";
            socketPath = null;
            model = "gemini-2.5-pro";
            environmentFile = "${wrapperTestRoot}/daemon.env";
            iroh = {
              relayMode = "public";
              port = 11204;
            };
            direnvMode = "auto";
            extraArgs = [ ];
            web = {
              enable = true;
              port = 8787;
              wasmPath = null;
              extraArgs = [ ];
            };
          };
          wrapperWithEnv = mkLaunchdStartScript pkgs baseWrapperCfg;
          wrapperMissingEnv = mkLaunchdStartScript pkgs (baseWrapperCfg // {
            environmentFile = "${wrapperTestRoot}/missing.env";
          });
          wrapperNullHome = mkLaunchdStartScript pkgs (baseWrapperCfg // {
            homeDir = null;
            environmentFile = null;
          });
          wrapperWeb = mkLaunchdWebScript pkgs baseWrapperCfg;

          launchdEnvWrapperTest = pkgs.runCommand "check-launchd-env-wrapper" { } ''
            set -euo pipefail
            root=${lib.escapeShellArg wrapperTestRoot}
            cleanup() {
              rm -rf "$root"
            }
            trap cleanup EXIT
            rm -rf "$root"
            mkdir -p "$root"

            assert_eq() {
              local label="$1" got="$2" want="$3"
              if [ "$got" != "$want" ]; then
                printf 'FAIL [%s]: got %q, want %q\n' "$label" "$got" "$want" >&2
                exit 1
              fi
            }

            # 1. Mode 0600 dotenv with comments, quotes, base64 '=', injection payloads, no trailing newline.
            {
              printf '\n'
              printf '# leading comment\n'
              printf '  # indented comment\n'
              printf 'GEMINI_API_KEY=plain_secret_123\n'
              printf 'BASE64_TOKEN=abc=def==\n'
              printf "QUOTED_SINGLE='hello world = literal'\n"
              printf 'QUOTED_DOUBLE="quoted value"\n'
              printf 'EMPTY_QUOTED=""\n'
              printf 'CMD_INJECT=$(touch "%s/pwned1"; echo PWNED)\n' "$root"
              printf 'BACKTICK_INJECT=`touch "%s/pwned2"; echo PWNED`\n' "$root"
              printf 'QUOTED_INJECT="$(touch "%s/pwned3"; echo PWNED)"\n' "$root"
              printf 'NO_TRAILING_NL=ok_end'
            } > "$root/daemon.env"
            chmod 0600 "$root/daemon.env"

            captured_out="$("${wrapperWithEnv}")"
            [ ! -e "$root/pwned1" ] && [ ! -e "$root/pwned2" ] && [ ! -e "$root/pwned3" ]
            assert_eq "home-mode" "$(${pkgs.coreutils}/bin/stat -c '%a' "$root/home")" "700"
            assert_eq "logs-mode" "$(${pkgs.coreutils}/bin/stat -c '%a' "$root/home/logs")" "700"

            get_field() {
              printf '%s\n' "$captured_out" | ${pkgs.gnugrep}/bin/grep -m1 "^$1=" | ${pkgs.coreutils}/bin/cut -d= -f2-
            }
            assert_eq "GEMINI_API_KEY" "$(get_field GEMINI_API_KEY)" "plain_secret_123"
            assert_eq "BASE64_TOKEN" "$(get_field BASE64_TOKEN)" "abc=def=="
            assert_eq "QUOTED_SINGLE" "$(get_field QUOTED_SINGLE)" "hello world = literal"
            assert_eq "QUOTED_DOUBLE" "$(get_field QUOTED_DOUBLE)" "quoted value"
            assert_eq "EMPTY_QUOTED" "$(get_field EMPTY_QUOTED)" ""
            assert_eq "CMD_INJECT" "$(get_field CMD_INJECT)" "\$(touch \"$root/pwned1\"; echo PWNED)"
            assert_eq "BACKTICK_INJECT" "$(get_field BACKTICK_INJECT)" "\`touch \"$root/pwned2\"; echo PWNED\`"
            assert_eq "QUOTED_INJECT" "$(get_field QUOTED_INJECT)" "\$(touch \"$root/pwned3\"; echo PWNED)"
            assert_eq "NO_TRAILING_NL" "$(get_field NO_TRAILING_NL)" "ok_end"
            printf '%s\n' "$captured_out" | ${pkgs.gnugrep}/bin/grep -Fq "ARGS:--home $root/home daemon --model gemini-2.5-pro --iroh-relay public --iroh-port 11204 --direnv auto"

            # 2. Mode 0440 (sops-nix / agenix) and 0400 must succeed.
            chmod 0440 "$root/daemon.env"
            "${wrapperWithEnv}" >/dev/null
            chmod 0400 "$root/daemon.env"
            "${wrapperWithEnv}" >/dev/null

            # 3. Symlink to 0600 file must succeed; symlink to 0644 file must fail closed.
            chmod 0600 "$root/daemon.env"
            mv "$root/daemon.env" "$root/real.env"
            ln -s "$root/real.env" "$root/daemon.env"
            "${wrapperWithEnv}" >/dev/null
            chmod 0644 "$root/real.env"
            if "${wrapperWithEnv}" >/dev/null 2>&1; then
              echo "FAIL: symlink to 0644 file unexpectedly succeeded" >&2
              exit 1
            fi
            rm -f "$root/daemon.env" "$root/real.env"

            # 4. Mode 0644, 0660, and special bits (1600) must fail closed.
            printf 'GEMINI_API_KEY=ok\n' > "$root/daemon.env"
            chmod 0644 "$root/daemon.env"
            if "${wrapperWithEnv}" >/dev/null 2>&1; then
              echo "FAIL: 0644 env file unexpectedly succeeded" >&2
              exit 1
            fi
            chmod 0660 "$root/daemon.env"
            if "${wrapperWithEnv}" >/dev/null 2>&1; then
              echo "FAIL: 0660 env file unexpectedly succeeded" >&2
              exit 1
            fi
            chmod 1600 "$root/daemon.env"
            if "${wrapperWithEnv}" >/dev/null 2>&1; then
              echo "FAIL: 1600 (sticky bit) env file unexpectedly succeeded" >&2
              exit 1
            fi

            # 5. Missing file must fail closed.
            if "${wrapperMissingEnv}" >/dev/null 2>&1; then
              echo "FAIL: missing env file unexpectedly succeeded" >&2
              exit 1
            fi

            # 6. Invalid variable name 123BAD=x must fail closed.
            printf '123BAD=x\n' > "$root/daemon.env"
            chmod 0600 "$root/daemon.env"
            if "${wrapperWithEnv}" >/dev/null 2>&1; then
              echo "FAIL: invalid variable name unexpectedly succeeded" >&2
              exit 1
            fi

            # 7. Line without '=' must fail closed.
            printf 'NOT_A_PAIR\n' > "$root/daemon.env"
            chmod 0600 "$root/daemon.env"
            if "${wrapperWithEnv}" >/dev/null 2>&1; then
              echo "FAIL: line missing '=' unexpectedly succeeded" >&2
              exit 1
            fi

            # 8. Null homeDir resolves $HOME/.epsilon with 0700.
            mkdir -p "$root/fake-user-home"
            out_null="$(HOME="$root/fake-user-home" "${wrapperNullHome}")"
            assert_eq "null-home-mode" "$(${pkgs.coreutils}/bin/stat -c '%a' "$root/fake-user-home/.epsilon")" "700"
            printf '%s\n' "$out_null" | ${pkgs.gnugrep}/bin/grep -Fq "EPSILON_HOME=$root/fake-user-home/.epsilon"

            # 9. Web wrapper passes --no-autostart and prepares 0700 logs dir.
            out_web="$("${wrapperWeb}")"
            printf '%s\n' "$out_web" | ${pkgs.gnugrep}/bin/grep -Fq "ARGS:--no-autostart --home $root/home web --port 8787"

            echo "PASS: launchd-env-wrapper-test" > "$out"
          '';

          # Runtime bash test covering apps.<sys>.bootstrap argument parsing, --service system,
          # duplicate --binary/--local suppression, -- terminator, XDG profile fallback,
          # Darwin launchctl PATH handling, and non-destructive profile add.
          expectedBootstrapDesc =
            if pkgs.stdenv.hostPlatform.isDarwin then
              "Install epsilon into the Nix profile and bootstrap the local launchd daemon"
            else
              "Install epsilon into the Nix profile and bootstrap the local systemd daemon";
          bootstrapMetaOk =
            self.apps.${system}.bootstrap.meta.description == expectedBootstrapDesc
            && (
              if pkgs.stdenv.hostPlatform.isDarwin then
                lib.hasInfix "launchd" self.apps.${system}.bootstrap.meta.description
                && !(lib.hasInfix "systemd" self.apps.${system}.bootstrap.meta.description)
              else
                lib.hasInfix "systemd" self.apps.${system}.bootstrap.meta.description
                && !(lib.hasInfix "launchd" self.apps.${system}.bootstrap.meta.description)
            );
          fakeBootstrapEpsilon = pkgs.writeShellScriptBin "epsilon" ''
            printf 'BIN=%s\n' "$0"
            printf 'PATH=%s\n' "$PATH"
            printf 'ARGC=%s\n' "$#"
            for a in "$@"; do
              printf 'ARG=%s\n' "$a"
            done
          '';
          testBootstrapApp = mkBootstrapApp pkgs fakeBootstrapEpsilon;
          bootstrapWrapperTest =
            if !bootstrapMetaOk then
              throw "flake check bootstrap-wrapper-test failed: unexpected apps.${system}.bootstrap.meta.description"
            else
              pkgs.runCommand "check-bootstrap-wrapper" { } ''
            set -euo pipefail
            workdir="$(mktemp -d)"
            trap 'rm -rf "$workdir"' EXIT

            bootstrap_bin="${testBootstrapApp}/bin/epsilon-bootstrap"
            store_bin="${fakeBootstrapEpsilon}/bin/epsilon"

            # Create a fake $HOME/.nix-profile/bin/epsilon to verify user vs system selection.
            fake_home="$workdir/home"
            mkdir -p "$fake_home/.nix-profile/bin" "$workdir/fakebin"
            cat > "$fake_home/.nix-profile/bin/epsilon" <<'SH'
#!/bin/sh
printf 'BIN=%s\n' "$0"
for a in "$@"; do
  printf 'ARG=%s\n' "$a"
done
SH
            chmod +x "$fake_home/.nix-profile/bin/epsilon"

            # Helper to create a configurable fake `nix` binary logging all invocations.
            make_fake_nix() {
              local mode="$1"
              cat > "$workdir/fakebin/nix" <<SH
#!/bin/sh
printf '%s\n' "\$*" >> "$workdir/nix.log"
case "\$*" in
  *"profile add --help"*)
    if [ "$mode" = "old_nix" ]; then
      exit 1
    fi
    exit 0
    ;;
  *"profile add"*)
    if [ "$mode" = "conflict" ] && [ ! -f "$workdir/removed" ]; then
      echo "error: An existing package already provides bin/epsilon" >&2
      exit 1
    fi
    if [ "$mode" = "real_err" ]; then
      echo "error: disk full" >&2
      exit 1
    fi
    exit 0
    ;;
  *"profile remove"*)
    touch "$workdir/removed"
    exit 0
    ;;
  *"profile install"*)
    exit 0
    ;;
esac
exit 0
SH
              chmod +x "$workdir/fakebin/nix"
            }

            # 1. --service system and --service=system NEVER select $HOME/.nix-profile/bin/epsilon.
            make_fake_nix "ok"
            : > "$workdir/nix.log"
            out_sys="$(HOME="$fake_home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin" --service system)"
            printf '%s\n' "$out_sys" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$store_bin"
            printf '%s\n' "$out_sys" | ${pkgs.gnugrep}/bin/grep -Fq "ARG=$store_bin"
            if printf '%s\n' "$out_sys" | ${pkgs.gnugrep}/bin/grep -Fq ".nix-profile"; then
              echo "FAIL: --service system leaked .nix-profile path" >&2
              exit 1
            fi

            out_sys_eq="$(HOME="$fake_home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin" --service=system)"
            printf '%s\n' "$out_sys_eq" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$store_bin"
            if printf '%s\n' "$out_sys_eq" | ${pkgs.gnugrep}/bin/grep -Fq ".nix-profile"; then
              echo "FAIL: --service=system leaked .nix-profile path" >&2
              exit 1
            fi

            # 2. User mode: clean profile add succeeds without calling remove/install and selects ~/.nix-profile.
            : > "$workdir/nix.log"
            out_user="$(HOME="$fake_home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin")"
            printf '%s\n' "$out_user" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$fake_home/.nix-profile/bin/epsilon"
            if ${pkgs.gnugrep}/bin/grep -q "profile remove\|profile install" "$workdir/nix.log"; then
              echo "FAIL: clean user add called remove or install" >&2
              exit 1
            fi

            # 3. Conflict mode: tries add first, then removes exact `epsilon` (never .*epsilon.*), then retries add.
            rm -f "$workdir/removed"
            : > "$workdir/nix.log"
            make_fake_nix "conflict"
            HOME="$fake_home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin" >/dev/null
            ${pkgs.gnugrep}/bin/grep -Fq "profile remove epsilon" "$workdir/nix.log"
            if ${pkgs.gnugrep}/bin/grep -Fq ".*epsilon.*" "$workdir/nix.log"; then
              echo "FAIL: over-broad .*epsilon.* regex used" >&2
              exit 1
            fi

            # 4. Real non-conflict error fails closed without calling remove or profile install.
            : > "$workdir/nix.log"
            make_fake_nix "real_err"
            if err_out="$(HOME="$fake_home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin" 2>&1)"; then
              echo "FAIL: real profile add error unexpectedly succeeded" >&2
              exit 1
            fi
            printf '%s\n' "$err_out" | ${pkgs.gnugrep}/bin/grep -Fq "disk full"
            if ${pkgs.gnugrep}/bin/grep -q "profile remove\|profile install" "$workdir/nix.log"; then
              echo "FAIL: real error triggered remove or install fallback" >&2
              exit 1
            fi

            # 5. Older Nix (<2.20): profile add --help fails -> calls profile install directly.
            : > "$workdir/nix.log"
            make_fake_nix "old_nix"
            HOME="$fake_home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin" >/dev/null
            ${pkgs.gnugrep}/bin/grep -Fq "profile install ${fakeBootstrapEpsilon}" "$workdir/nix.log"

            # 6. Deduplicate --binary, --binary=..., and --local, and stop wrapper parsing at --.
            out_bin="$("$bootstrap_bin" --no-profile --dry-run --binary /usr/bin/true)"
            [ "$(printf '%s\n' "$out_bin" | ${pkgs.gnugrep}/bin/grep -c '^ARG=--binary$')" -eq 1 ]
            printf '%s\n' "$out_bin" | ${pkgs.gnugrep}/bin/grep -Fq "ARG=/usr/bin/true"

            out_bin_eq="$("$bootstrap_bin" --no-profile --dry-run --binary=/usr/bin/true)"
            [ "$(printf '%s\n' "$out_bin_eq" | ${pkgs.gnugrep}/bin/grep -c '^ARG=--binary')" -eq 1 ]

            out_local="$("$bootstrap_bin" --no-profile --dry-run --local)"
            [ "$(printf '%s\n' "$out_local" | ${pkgs.gnugrep}/bin/grep -c '^ARG=--local$')" -eq 1 ]

            out_eoo="$("$bootstrap_bin" --no-profile -- --no-profile --local)"
            printf '%s\n' "$out_eoo" | ${pkgs.gnugrep}/bin/grep -Fq "ARG=--"
            printf '%s\n' "$out_eoo" | ${pkgs.gnugrep}/bin/grep -Fq "ARG=--no-profile"

            # 7. XDG profile fallback in user mode (default ~/.local/state and explicit XDG_STATE_HOME),
            #    and --service system NEVER leaks either XDG profile path.
            make_fake_nix "ok"
            xdg_home="$workdir/xdg-home"
            mkdir -p "$xdg_home/.local/state/nix/profiles/profile/bin"
            cat > "$xdg_home/.local/state/nix/profiles/profile/bin/epsilon" <<'SH'
#!/bin/sh
printf 'BIN=%s\n' "$0"
for a in "$@"; do
  printf 'ARG=%s\n' "$a"
done
SH
            chmod +x "$xdg_home/.local/state/nix/profiles/profile/bin/epsilon"

            out_xdg_default="$(env -u XDG_STATE_HOME HOME="$xdg_home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin")"
            printf '%s\n' "$out_xdg_default" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$xdg_home/.local/state/nix/profiles/profile/bin/epsilon"

            out_xdg_sys="$(env -u XDG_STATE_HOME HOME="$xdg_home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin" --service system)"
            printf '%s\n' "$out_xdg_sys" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$store_bin"
            if printf '%s\n' "$out_xdg_sys" | ${pkgs.gnugrep}/bin/grep -Fq ".local/state"; then
              echo "FAIL: --service system leaked default XDG profile path" >&2
              exit 1
            fi

            custom_xdg="$workdir/custom-xdg-state"
            mkdir -p "$custom_xdg/nix/profiles/profile/bin"
            cat > "$custom_xdg/nix/profiles/profile/bin/epsilon" <<'SH'
#!/bin/sh
printf 'BIN=%s\n' "$0"
for a in "$@"; do
  printf 'ARG=%s\n' "$a"
done
SH
            chmod +x "$custom_xdg/nix/profiles/profile/bin/epsilon"

            out_xdg_custom="$(XDG_STATE_HOME="$custom_xdg" HOME="$xdg_home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin")"
            printf '%s\n' "$out_xdg_custom" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$custom_xdg/nix/profiles/profile/bin/epsilon"

            out_xdg_custom_sys="$(XDG_STATE_HOME="$custom_xdg" HOME="$xdg_home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin" --service=system)"
            printf '%s\n' "$out_xdg_custom_sys" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$store_bin"
            if printf '%s\n' "$out_xdg_custom_sys" | ${pkgs.gnugrep}/bin/grep -Fq "custom-xdg-state"; then
              echo "FAIL: --service=system leaked XDG_STATE_HOME profile path" >&2
              exit 1
            fi

            # Priority: $HOME/.nix-profile wins over XDG profile when both exist.
            out_prio="$(XDG_STATE_HOME="$custom_xdg" HOME="$fake_home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin")"
            printf '%s\n' "$out_prio" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$fake_home/.nix-profile/bin/epsilon"

            # 7b. Canonicalization & PR-08 fail-closed validation of XDG_STATE_HOME and HOME:
            # Trailing slash (including paths with spaces) is normalized cleanly with zero `//`.
            spaced_xdg="$workdir/state with spaces"
            mkdir -p "$spaced_xdg/nix/profiles/profile/bin"
            cp "$custom_xdg/nix/profiles/profile/bin/epsilon" "$spaced_xdg/nix/profiles/profile/bin/epsilon"

            out_xdg_trail="$(XDG_STATE_HOME="$spaced_xdg/" HOME="$workdir/empty-home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin")"
            printf '%s\n' "$out_xdg_trail" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$spaced_xdg/nix/profiles/profile/bin/epsilon"
            printf '%s\n' "$out_xdg_trail" | ${pkgs.gnugrep}/bin/grep -Fq "ARG=$spaced_xdg/nix/profiles/profile/bin/epsilon"
            if printf '%s\n' "$out_xdg_trail" | ${pkgs.gnugrep}/bin/grep -Fq "//"; then
              echo "FAIL: trailing-slash XDG_STATE_HOME produced '//' in binary path" >&2
              exit 1
            fi

            out_home_trail="$(env -u XDG_STATE_HOME HOME="$fake_home/" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin")"
            printf '%s\n' "$out_home_trail" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$fake_home/.nix-profile/bin/epsilon"
            if printf '%s\n' "$out_home_trail" | ${pkgs.gnugrep}/bin/grep -Fq "//"; then
              echo "FAIL: trailing-slash HOME produced '//' in binary path" >&2
              exit 1
            fi

            # Symlinks in profile base are preserved lexically (not dereferenced via realpath).
            ln -s "$custom_xdg" "$workdir/xdg-symlink"
            out_xdg_sym="$(XDG_STATE_HOME="$workdir/xdg-symlink/" HOME="$workdir/empty-home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin")"
            printf '%s\n' "$out_xdg_sym" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$workdir/xdg-symlink/nix/profiles/profile/bin/epsilon"

            # Traversal (`..`), dot segments (`.`), empty segments (`//`), relative paths,
            # root `/`, and control/newline characters fail closed and fall back cleanly.
            for bad_xdg in \
              "$spaced_xdg/../state with spaces" \
              "$custom_xdg/./" \
              "$custom_xdg//" \
              "relative/xdg" \
              "/" \
              "$custom_xdg"$'\n'"x" \
              "$custom_xdg"$'\t'"x" \
              "$custom_xdg"$'\x7f'"x"; do
              out_bad_xdg="$(XDG_STATE_HOME="$bad_xdg" HOME="$workdir/empty-home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin")"
              printf '%s\n' "$out_bad_xdg" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$store_bin"
              printf '%s\n' "$out_bad_xdg" | ${pkgs.gnugrep}/bin/grep -Fq "ARG=$store_bin"
            done

            # Invalid XDG_STATE_HOME falls back to valid $HOME/.local/state profile when present.
            out_bad_xdg_home_fb="$(XDG_STATE_HOME="$custom_xdg/../custom-xdg-state" HOME="$xdg_home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin")"
            printf '%s\n' "$out_bad_xdg_home_fb" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$xdg_home/.local/state/nix/profiles/profile/bin/epsilon"

            # Invalid HOME (traversal, `//`, `/`, control char) never leaks non-canonical path.
            for bad_home in \
              "$fake_home/../home" \
              "$fake_home//" \
              "/" \
              "relative/home" \
              "$(printf '%s\tx' "$fake_home")"; do
              out_bad_home="$(env -u XDG_STATE_HOME HOME="$bad_home" PATH="$workdir/fakebin:$PATH" "$bootstrap_bin")"
              printf '%s\n' "$out_bad_home" | ${pkgs.gnugrep}/bin/grep -Fq "BIN=$store_bin"
              printf '%s\n' "$out_bad_home" | ${pkgs.gnugrep}/bin/grep -Fq "ARG=$store_bin"
            done

            ${lib.optionalString pkgs.stdenv.hostPlatform.isDarwin ''
              # 8. Darwin: appends /bin and /usr/bin (for /bin/launchctl) AFTER user PATH without shadowing.
              mkdir -p "$workdir/userbin"
              out_darwin_path="$(HOME="$fake_home" PATH="$workdir/userbin:$workdir/fakebin" "$bootstrap_bin" --no-profile --dry-run)"
              darwin_path_line="$(printf '%s\n' "$out_darwin_path" | ${pkgs.gnugrep}/bin/grep '^PATH=' | head -n 1)"
              darwin_path="''${darwin_path_line#PATH=}"
              case ":$darwin_path:" in
                *":/bin:"*) ;;
                *)
                  echo "FAIL: Darwin PATH missing /bin: $darwin_path" >&2
                  exit 1
                  ;;
              esac
              case ":$darwin_path:" in
                *":/usr/bin:"*) ;;
                *)
                  echo "FAIL: Darwin PATH missing /usr/bin: $darwin_path" >&2
                  exit 1
                  ;;
              esac
              case ":$darwin_path:" in
                *":$workdir/userbin:"*":/bin:/usr/bin:") ;;
                *)
                  echo "FAIL: Darwin PATH shadowed user PATH order: $darwin_path" >&2
                  exit 1
                  ;;
              esac

              # Verify existing /bin in user PATH is not duplicated or reordered ahead of userbin.
              out_darwin_existing="$(HOME="$fake_home" PATH="$workdir/userbin:/bin:$workdir/fakebin" "$bootstrap_bin" --no-profile --dry-run)"
              darwin_existing_line="$(printf '%s\n' "$out_darwin_existing" | ${pkgs.gnugrep}/bin/grep '^PATH=' | head -n 1)"
              darwin_existing="''${darwin_existing_line#PATH=}"
              bin_count="$(printf '%s\n' "$darwin_existing" | tr ':' '\n' | ${pkgs.gnugrep}/bin/grep -cx '/bin')"
              if [ "$bin_count" -ne 1 ]; then
                echo "FAIL: Darwin PATH duplicated /bin ($bin_count times): $darwin_existing" >&2
                exit 1
              fi
              case ":$darwin_existing:" in
                *":$workdir/userbin:/bin:$workdir/fakebin:/usr/bin:"*) ;;
                *)
                  echo "FAIL: Darwin PATH unexpectedly reordered existing /bin: $darwin_existing" >&2
                  exit 1
                  ;;
              esac
            ''}

            echo "PASS: bootstrap-wrapper-test" > "$out"
          '';
        in {
          overlay-eval = mkEvalCheck "overlay-eval" overlayOk;
          darwin-module-eval = mkEvalCheck "darwin-module-eval" darwinOk;
          home-manager-module-eval-linux = mkEvalCheck "home-manager-module-eval-linux" hmLinuxOk;
          home-manager-module-eval-darwin = mkEvalCheck "home-manager-module-eval-darwin" hmDarwinOk;
          launchd-env-wrapper-test = launchdEnvWrapperTest;
          bootstrap-wrapper-test = bootstrapWrapperTest;
        } // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          nixos-module-eval = mkEvalCheck "nixos-module-eval" nixosOk;
          nixos-coord-module-eval = mkEvalCheck "nixos-coord-module-eval" nixosCoordOk;
        });
    };
}
