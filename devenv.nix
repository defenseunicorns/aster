{
  pkgs,
  inputs,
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
}
