{
  lib,
  swift,
  swiftPackages,
}:
swiftPackages.stdenv.mkDerivation {
  pname = "lidguard";
  version = "1.1.0";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [./lidguard.swift ./policy.swift ./tests.swift];
  };
  nativeBuildInputs = [swift];

  buildPhase = ''
    runHook preBuild
    cp lidguard.swift main.swift
    swiftc -O -framework IOKit -framework Foundation policy.swift main.swift -o lidguard
    runHook postBuild
  '';

  doCheck = true;
  checkPhase = ''
    runHook preCheck
    cp tests.swift main.swift
    swiftc -framework Foundation policy.swift main.swift -o policy-tests
    ./policy-tests
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    install -Dm755 lidguard "$out/bin/lidguard"
    runHook postInstall
  '';

  meta = {
    description = "Event-driven macOS lid and power-source sleep management";
    platforms = lib.platforms.darwin;
    mainProgram = "lidguard";
  };
}
