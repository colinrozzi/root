{
  description = "root: a host's root actor on plain Theater (README.md)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane";
    rust-overlay = { url = "github:oxalica/rust-overlay"; inputs.nixpkgs.follows = "nixpkgs"; };
    # the theater the tests run against: a main rev, pinned (with its narHash) in flake.lock. It
    # keeps its own nixpkgs, as its CI builds it.
    # 275b84f (0366): get-actor-grants, which `grants` calls (#295), and deny blocks (#294)
    theater.url = "github:colinrozzi/theater/275b84fa451892b0d07fd9e5bc3acf65befd0fdb";
  };

  outputs = { self, nixpkgs, crane, rust-overlay, theater, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; overlays = [ rust-overlay.overlays.default ]; };
      craneLib = (crane.mkLib pkgs).overrideToolchain
        (p: p.rust-bin.stable.latest.default.override { targets = [ "wasm32-unknown-unknown" ]; });
      wasm = src: name: craneLib.buildPackage {
        inherit src;
        strictDeps = true;
        doCheck = false;
        CARGO_BUILD_TARGET = "wasm32-unknown-unknown";
        installPhaseCommand = ''
          mkdir -p $out
          cp target/wasm32-unknown-unknown/release/*.wasm $out/${name}
        '';
      };
      # the actor; test-child/ and client/ are crates of their own (their own [workspace]), so
      # they aren't built here. The cargo sources only, without .github (cleanCargoSource keeps
      # directories, empty or not) or client/, so the wasm's store path changes only with its code
      rootWasm = wasm
        (pkgs.lib.cleanSourceWith {
          src = craneLib.cleanCargoSource ./.;
          filter = path: type: !(builtins.elem (builtins.baseNameOf path) [ ".github" "client" ]);
        })
        "root.wasm";
      # root/test.sh's child: stays up, ends at once, or ends a second later
      testChild = wasm (craneLib.cleanCargoSource ./test-child) "child.wasm";
      # the client, native: `root` (client/src/main.rs)
      client = craneLib.buildPackage {
        src = craneLib.cleanCargoSource ./client;
        strictDeps = true;
        doCheck = false;
        meta.mainProgram = "root";
      };
      # what a host installs: the wasm, its sha256, and the manifest (package = "@ROOT_WASM@", for
      # the host to fill in with where it puts the wasm)
      root = pkgs.runCommand "root" { } ''
        mkdir -p $out
        cp ${rootWasm}/root.wasm $out/root.wasm
        (cd $out && sha256sum root.wasm > root.wasm.sha256)
        cp ${./manifest.toml} $out/manifest.toml
      '';
    in
    {
      packages.${system} = {
        inherit root;
        default = root;
        inherit client;
        # the bare build, for a host that installs the wasm itself: its store path changes only
        # when the wasm's sources or toolchain do, so a host restarts root only then
        root-wasm = rootWasm;
        theater = theater.packages.${system}.theater;
      };

      # the actor under plain `theater spawn` (the pinned theater), driven by the client over TLS:
      # the way in (keys, pins, refusals, deadlines, the limit), rights, the children; no VM, quick
      checks.${system}.default = pkgs.runCommand "root-test"
        { nativeBuildInputs = with pkgs; [ bash coreutils gnused gnugrep openssl wasm-tools python3 ]; } ''
        export HOME=$TMPDIR
        # root holds a message-server block only for its children to narrow (0307, lux): it exports
        # no message handler, so nothing sent to it can change it
        if wasm-tools print ${root}/root.wasm | grep -q '(export "theater:simple/message-server'; then
          echo "FAIL: root exports a message-server handler"; exit 1
        fi
        echo "ok: root exports no message handler"
        bash ${./test.sh} ${theater.packages.${system}.theater}/bin/theater ${root}/root.wasm \
          ${testChild}/child.wasm ${client}/bin/root 7900 ${./manifest.toml}
        # the runner (0364): runs from a fake node door, deploys, rollbacks, no downgrade, restore
        cp ${./test-door.py} test-door.py
        cp ${./test-runner.sh} test-runner.sh
        bash test-runner.sh ${theater.packages.${system}.theater}/bin/theater ${root}/root.wasm \
          ${testChild}/child.wasm ${client}/bin/root 7910 ${./manifest.toml}
        touch $out
      '';
    };
}
