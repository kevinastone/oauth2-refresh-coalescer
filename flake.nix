{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    utils.url = "github:numtide/flake-utils";
    treefmt-nix.url = "github:numtide/treefmt-nix";
    treefmt-nix.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    {
      self,
      nixpkgs,
      utils,
      treefmt-nix,
      ...
    }:
    utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        inherit (pkgs) lib;
        cargoToml = fromTOML (builtins.readFile ./Cargo.toml);

        treefmtEval = treefmt-nix.lib.evalModule pkgs {
          projectRootFile = "flake.nix";
          programs.rustfmt = {
            enable = true;
            edition = "2024";
          };
          programs.nixfmt.enable = true;
          programs.statix.enable = true;
          programs.deadnix.enable = true;
          settings.formatter = {
            deadnix.priority = 1;
            statix.priority = 2;
            nixfmt.priority = 3;
          };
        };

        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./src
            ./tests
          ];
        };

        bin = pkgs.rustPlatform.buildRustPackage {
          pname = cargoToml.package.name;
          inherit (cargoToml.package) version;
          inherit src;
          cargoLock.lockFile = ./Cargo.lock;
          nativeCheckInputs = [ pkgs.cacert ];
          env.SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
          meta.mainProgram = cargoToml.package.name;
        };

        clippyCheck = bin.overrideAttrs (old: {
          pname = "${old.pname}-clippy";
          nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ pkgs.clippy ];
          buildPhase = ''
            runHook preBuild
            cargo clippy --frozen --all-targets -- --deny warnings
            runHook postBuild
          '';
          doCheck = false;
          installPhase = "mkdir -p $out";
        });

        nonrootNss = pkgs.dockerTools.fakeNss.override {
          extraPasswdLines = [ "nonroot:x:65532:65532:nonroot:/var/empty:/bin/false" ];
          extraGroupLines = [ "nonroot:x:65532:" ];
        };

        image = pkgs.dockerTools.buildLayeredImage {
          inherit (cargoToml.package) name;
          tag = "latest";
          contents = [
            pkgs.dockerTools.caCertificates
            nonrootNss
          ];
          config = {
            Entrypoint = [ (lib.getExe bin) ];
            User = "65532:65532";
            Env = [ "SSL_CERT_FILE=/etc/ssl/certs/ca-bundle.crt" ];
            ExposedPorts = {
              "8080/tcp" = { };
            };
            Labels = {
              "org.opencontainers.image.title" = cargoToml.package.name;
              "org.opencontainers.image.source" = cargoToml.package.repository or "";
              "org.opencontainers.image.description" = cargoToml.package.description or "";
            };
          };
        };
      in
      {
        packages = {
          inherit bin image;
          default = bin;
        };

        checks = {
          build = bin;
          clippy = clippyCheck;
          formatting = treefmtEval.config.build.check self;
        };

        formatter = treefmtEval.config.build.wrapper;

        devShells.default = pkgs.mkShell {
          inputsFrom = [ bin ];
          packages = with pkgs; [
            clippy
            rustfmt
            rust-analyzer
            cargo-outdated
          ];
          RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
        };
      }
    );
}
