{
  description = "Root and polkit on a touch, asked on the terminal";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = {
    self,
    nixpkgs,
  }: let
    inherit (nixpkgs) lib;
    forAllSystems = lib.genAttrs ["x86_64-linux" "aarch64-linux" "aarch64-darwin"];
  in {
    packages = forAllSystems (system: let
      pkgs = nixpkgs.legacyPackages.${system};
    in {
      default = pkgs.rustPlatform.buildRustPackage {
        pname = "writ";
        version = self.shortRev or self.dirtyShortRev or "dev";
        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [./Cargo.toml ./Cargo.lock ./src];
        };
        cargoLock.lockFile = ./Cargo.lock;
        nativeBuildInputs = [pkgs.pkg-config];
        buildInputs = lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.pcsclite;
        postInstall = ''
          mv $out/bin/writ $out/bin/pkttyagent
          ln -s pkttyagent $out/bin/grant
          ln -s pkttyagent $out/bin/writ-agent
          mkdir $out/lib/pam
          mv $out/lib/libwrit${pkgs.stdenv.hostPlatform.extensions.sharedLibrary} $out/lib/pam/pam_writ.so
        '';
        meta = {
          description = "Root and polkit on a touch, asked on the terminal";
          homepage = "https://github.com/jackboykin/writ";
          license = lib.licenses.mit;
          mainProgram = "pkttyagent";
        };
      };
    });

    overlays.default = final: _: {writ = self.packages.${final.stdenv.hostPlatform.system}.default;};

    formatter = forAllSystems (system: nixpkgs.legacyPackages.${system}.alejandra);
  };
}
