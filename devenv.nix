{
  pkgs,
  inputs,
  lib,
  ...
}:

{
  name = "aster";

  packages = [ pkgs.mise ];

  overlays = [ (import inputs.rust-overlay) ];

  languages.rust = {
    enable = true;
    lsp.enable = true;
    toolchainPackage = (pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml);
  };

  enterShell = ''
    mise install && echo "[mise] All tools are installed!"
  '';

  git-hooks = {
    enable = true;
    hooks =
      let
        nightlyRust = pkgs.rust-bin.selectLatestNightlyWith (
          toolchain:
          toolchain.minimal.override {
            extensions = [
              "clippy"
              "rustfmt"
            ];
          }
        );
      in
      {
        clippy = {
          enable = true;
          packageOverrides = {
            cargo = nightlyRust;
            clippy = nightlyRust;
          };
          settings = {
            allFeatures = true;
            # denyWarnings = true; # FIXME: uncomment when purposefully resolving lints later
          };
        };
        rustfmt = {
          enable = true;
          packageOverrides = {
            cargo = nightlyRust;
            rustfmt = nightlyRust;
          };
          settings.config = lib.fromTOML (lib.readFile ./rustfmt.toml);
        };
      };
  };
}
