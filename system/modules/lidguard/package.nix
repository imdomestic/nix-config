{
  lib,
  python3,
  swift,
  swiftPackages,
}:
swiftPackages.stdenv.mkDerivation {
  pname = "lidguard";
  version = "2.0.0";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [./lidguard.swift ./policy.swift ./tests.swift ./test-runtime.py ./awake.sh];
  };
  nativeBuildInputs = [swift];

  buildPhase = ''
    runHook preBuild
    cp lidguard.swift main.swift
    swiftc -O -framework Foundation policy.swift main.swift -o lidguard
    runHook postBuild
  '';

  doCheck = true;
  nativeCheckInputs = [python3];
  checkPhase = ''
    runHook preCheck
    cp tests.swift main.swift
    swiftc -framework Foundation policy.swift main.swift -o policy-tests
    ./policy-tests
    python3 test-runtime.py
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    install -Dm755 lidguard "$out/bin/lidguard"
    runHook postInstall
  '';

  meta = {
    description = "Manual 30-minute macOS sleep inhibition without automatic sleep decisions";
    platforms = lib.platforms.darwin;
    mainProgram = "lidguard";
  };
}
