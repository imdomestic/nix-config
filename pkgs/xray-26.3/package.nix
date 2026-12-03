# xray 26.3.27, as nixpkgs 26.05 packaged it (pkgs/by-name/xr/xray), built
# with the default Go because 26.11 has no buildGo126Module. 26.11's 26.11.9
# refuses the legacy `reverse` bridges/portals every tunnel here is built on;
# the tunnel hosts run this until they move to VLESS Reverse Proxy together.
{
  lib,
  fetchFromGitHub,
  symlinkJoin,
  buildGoModule,
  makeWrapper,
  nix-update-script,
  v2ray-geoip,
  v2ray-domain-list-community,
  assets ? [
    v2ray-geoip
    v2ray-domain-list-community
  ],
}:
buildGoModule (finalAttrs: {
  pname = "xray";
  version = "26.3.27";

  src = fetchFromGitHub {
    owner = "XTLS";
    repo = "Xray-core";
    rev = "v${finalAttrs.version}";
    hash = "sha256-tSSoaIKHgLf9ry6p0Y+BM1Nx8X+40BDDfJJYkABUoEc=";
  };

  vendorHash = "sha256-kwvck6Eo/e6qgb1ENznhwZ/GPX75ssLUvR2u8Qm3UIM=";

  nativeBuildInputs = [makeWrapper];

  doCheck = false;

  ldflags = [
    "-s"
    "-w"
  ];
  subPackages = ["main"];

  installPhase = ''
    runHook preInstall
    install -Dm555 "$GOPATH"/bin/main $out/bin/xray
    runHook postInstall
  '';

  assetsDrv = symlinkJoin {
    name = "v2ray-assets";
    paths = assets;
  };

  postFixup = ''
    wrapProgram $out/bin/xray \
      --set-default V2RAY_LOCATION_ASSET $assetsDrv/share/v2ray \
      --set-default XRAY_LOCATION_ASSET $assetsDrv/share/v2ray
  '';

  passthru = {
    updateScript = nix-update-script {};
  };

  meta = {
    description = "Platform for building proxies to bypass network restrictions. A replacement for v2ray-core, with XTLS support and fully compatible configuration";
    mainProgram = "xray";
    homepage = "https://github.com/XTLS/Xray-core";
    license = with lib.licenses; [mpl20];
    maintainers = with lib.maintainers; [iopq];
  };
})
