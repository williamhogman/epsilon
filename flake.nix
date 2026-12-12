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
              python3
              just
              git
              pkg-config
            ] ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isDarwin [
              libiconv
            ];

            # Cargo searches $CARGO_HOME/bin before $PATH for external subcommands
            # (e.g. `cargo nextest`). Isolate CARGO_HOME with an immutable empty
            # bin/ directory so host ~/.cargo/bin cannot shadow Nix-pinned tools,
            # while sharing cached registry/git data and Cargo's flock files.
            shellHook = ''
              _epsilon_setup_cargo_home() {
                local host_cargo_home="''${CARGO_HOME:-''${HOME:+''${HOME}/.cargo}}"
                local cache_base="''${XDG_CACHE_HOME:-''${HOME:+''${HOME}/.cache}}"
                local cargo_root=""
                if [ -n "$cache_base" ] && "${coreutils}/mkdir" -p "$cache_base/epsilon/cargo-home" 2>/dev/null; then
                  cargo_root="$cache_base/epsilon/cargo-home"
                else
                  cargo_root="''${TMPDIR:-/tmp}/epsilon-cargo-home-$("${coreutils}/id" -u)"
                  "${coreutils}/mkdir" -p "$cargo_root" || return 1
                fi
                cargo_root="$("${coreutils}/realpath" -m "$cargo_root")" || return 1

                if [ -n "$host_cargo_home" ]; then
                  host_cargo_home="$("${coreutils}/realpath" -m "$host_cargo_home")" || return 1
                fi

                local cargo_home=""
                local reuse=0
                case "$host_cargo_home" in
                  "$cargo_root/"*)
                    cargo_home="$host_cargo_home"
                    reuse=1
                    ;;
                  *)
                    local key="default"
                    if [ -n "$host_cargo_home" ]; then
                      key="$(printf '%s' "$host_cargo_home" | "${coreutils}/sha256sum")" || return 1
                      key="''${key:0:16}"
                    fi
                    cargo_home="$cargo_root/$key"
                    ;;
                esac

                "${coreutils}/mkdir" -p "$cargo_home" || return 1

                local current_bin=""
                if [ -L "$cargo_home/bin" ]; then
                  current_bin="$("${coreutils}/readlink" "$cargo_home/bin" 2>/dev/null || true)"
                fi
                if [ "$current_bin" != "${emptyCargoBin}" ]; then
                  if [ -e "$cargo_home/bin" ] && [ ! -L "$cargo_home/bin" ]; then
                    "${coreutils}/rm" -rf "$cargo_home/bin" || return 1
                  fi
                  local tmp_bin="$cargo_home/.bin.$$.''${RANDOM:-0}"
                  "${coreutils}/ln" -s "${emptyCargoBin}" "$tmp_bin" || return 1
                  if ! "${coreutils}/mv" -Tf "$tmp_bin" "$cargo_home/bin"; then
                    "${coreutils}/rm" -f "$tmp_bin"
                    return 1
                  fi
                fi

                if [ "$reuse" -eq 0 ] && [ -n "$host_cargo_home" ] && [ "$host_cargo_home" != "$cargo_home" ]; then
                  local entry src dst
                  for entry in registry git .package-cache .package-cache-mutate; do
                    src="$host_cargo_home/$entry"
                    dst="$cargo_home/$entry"
                    if [ -e "$src" ] && [ ! -e "$dst" ] && [ ! -L "$dst" ]; then
                      if ! "${coreutils}/ln" -s "$src" "$dst" 2>/dev/null; then
                        [ -e "$dst" ] || [ -L "$dst" ] || return 1
                      fi
                    fi
                  done
                fi

                export CARGO_HOME="$cargo_home"
              }
              if _epsilon_setup_cargo_home; then
                unset -f _epsilon_setup_cargo_home
              else
                unset -f _epsilon_setup_cargo_home
                echo "epsilon devShell: failed to isolate CARGO_HOME" >&2
                return 1 2>/dev/null || exit 1
              fi
            '';
          };
        });
    };
}
