{
  description = "KALKI Infinity Factory federated edge source bundle";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/23bf3288d87fd6d46b0f2ef6e7050b770839f5d6";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system:
        f (import nixpkgs { inherit system; }));
    in {
      packages = forAllSystems (pkgs: {
        default = pkgs.runCommand "kalki-infinity-factory-source" {
          buildInfo = pkgs.writeText "build-info.json" (builtins.toJSON {
            lineage = "01101983";
            version = "0.1.0";
            revision = self.rev or "dirty";
            system = pkgs.stdenv.hostPlatform.system;
            artifactKind = "source-bundle";
          });
        } ''
          mkdir -p "$out"
          cp -R ${./packages/infinity-factory}/. "$out/"
          cp "$buildInfo" "$out/build-info.json"
          chmod -R u=rwX,go=rX "$out"
        '';
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            nodejs_22
            npm
            kubectl
            cosign
            nixfmt-rfc-style
          ];
          shellHook = ''
            export KALKI_LINEAGE=01101983
            echo "KALKI Infinity Factory | lineage=$KALKI_LINEAGE"
          '';
        };
      });
    };
}
