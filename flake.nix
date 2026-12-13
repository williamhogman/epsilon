{
  description = "epsilon: native Rust coding-agent harness";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs = { nixpkgs, ... }:
    let
      systems = [ "aarch64-darwin" "aarch64-linux" "x86_64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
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
