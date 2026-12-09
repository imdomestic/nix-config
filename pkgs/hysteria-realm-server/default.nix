{
  lib,
  buildGoModule,
  fetchFromGitHub,
}:
buildGoModule (finalAttrs: {
  pname = "hysteria-realm-server";
  version = "1.1.0";
  src = fetchFromGitHub {
    owner = "apernet";
    repo = "hysteria-realm-server";
    tag = "v${finalAttrs.version}";
    hash = "sha256-Mz+pkJA+/mX1BwxXnAP41eitaJMzOFiNh0U9SCJx0iU=";
  };
  vendorHash = "sha256-xjnaCKwCduaWfvXI5NCHmrMqLzADxiYuXVzgyz0jUGc=";
  env.CGO_ENABLED = "0";
  ldflags = ["-s" "-w"];
  meta = {
    description = "Rendezvous server for Hysteria Realms";
    homepage = "https://github.com/apernet/hysteria-realm-server";
    mainProgram = "hysteria-realm-server";
  };
})
