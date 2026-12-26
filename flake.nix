{
  description = "Rackspace Email API client library and CLI tools";

  inputs = {
    # Tracks the nixos-unstable branch rather than a fixed rev. The exact commit
    # is still pinned — in flake.lock — so builds stay reproducible; the branch
    # is what lets `nix flake update` actually move the toolchain forward.
    # Bump with: nix flake update
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    flake-compat = {
      url = "github:edolstra/flake-compat";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, flake-utils, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        isLinux = pkgs.stdenv.hostPlatform.isLinux;
        # reqwest's default native-tls backend links OpenSSL on Linux. On macOS
        # it uses Security.framework instead, so OpenSSL is only needed on Linux.
        linuxPkgs = pkgs.lib.optionals isLinux [
          pkgs.openssl
        ];
      in
      {
        devShells.default = pkgs.mkShell {
          buildInputs = [
            pkgs.cargo
            pkgs.rustc
            pkgs.clippy
            pkgs.rustfmt
            # Finds OpenSSL for openssl-sys on Linux.
            pkgs.pkg-config
            # RustSec advisory check over Cargo.lock: `cargo audit`. Worth
            # running since the client handles Rackspace API credentials.
            pkgs.cargo-audit
            # `cargo upgrade`: rewrites Cargo.toml requirements to the newest
            # releases, majors included (`just upgrade`). `cargo update` alone
            # only moves Cargo.lock within the existing requirements.
            pkgs.cargo-edit
            # Task runner for the justfile (dependency updates, checks).
            pkgs.just
            pkgs.jq
          ] ++ linuxPkgs;
        };
      });
}
