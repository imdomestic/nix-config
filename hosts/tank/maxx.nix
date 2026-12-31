# The Rust rewrite of Max, as its own stack: its own user, SQLite
# database, directories and units, all named maxx; backed up by
# ./maxx-backup.nix. The Haskell max is gone from tank; its database (in the
# host's cluster) and /var/lib/max stay. Design: the max repo's docs/. It
# reaches QQ through Tencent's official bot API, as the bot maxx.
{
  config,
  lib,
  pkgs,
  ...
}: let
  cliproxy = import ../../lib/cliproxy-models.nix {placement = config.my.fleet.placements.cliproxy;};
  agyGemini = import ../../lib/agy-gemini.nix;
  hydrogen = import ../../lib/antigravity-hydrogen.nix;
  agyPlacement = config.my.fleet.placements.agy-proxy;
  # owners: `qq:<user_openid>` per line, from the private chat's endpoint,
  # and `discord:<user_id>`.
  # discord-token: the bot maxx's token, from the Developer Portal.
  # github-token: maxxagent's classic token, public_repo only;
  # github-git-auth: base64 of x-access-token:<the same token>, the basic
  # auth git's HTTPS takes. Change both together.
  # farm-api-key: farmsharex's key, for the farm provider.
  secretNames = ["qq-app-id" "qq-app-secret" "discord-token" "owners" "github-token" "github-git-auth" "farm-api-key" "linwhite-api-key"];
  secret = name: config.sops.secrets."maxx/${name}".path;
  # Makers' list prices, US$ per million tokens, for the cost /status
  # shows; the public API's even where the model is free to us. Looked up
  # 2026-11-12 on the makers' pricing pages, the rate for short prompts.
  price = input: cached: output: {inherit input cached output;};
  prices = {
    # Promotional until 2026-12-31, then 1.50 / 0.15 / 7.50.
    gemini-flash = price 0.75 0.075 3.75;
    gemini-3-flash = price 0.5 0.05 3;
    gemini-3-1-flash-lite = price 0.25 0.025 1.5;
    gemini-3-5-flash-lite = price 0.3 0.03 2.5;
    # Existing public-API estimate for Carbon, Neon and Helium, not the AGY subscription bill.
    gemini-4 = price 2 0.1 10;
    gemini-4-hydrogen = price 1.5 0.075 7.5;
    # farmsharex's own, which /api/pricing gives in yuan (2026-12-14):
    # Hydrogen ¥0.825 / 0.04125 / 4.125, Neon twice that; at 7.1 ¥/$.
    farm-hydrogen = price (0.825 / 7.1) (0.04125 / 7.1) (4.125 / 7.1);
    farm-neon = price (1.65 / 7.1) (0.0825 / 7.1) (8.25 / 7.1);
    # As docs/home/pi-model-pricing.md has it, checked 2026-11-18.
    gpt-6-astra = price 10 1 50;
    gpt-5-6-luna = price 0.2 0.02 1.2;
    # Anthropic's, checked 2026-11-30; Haiku's for prompts up to 100K.
    # `written` is the cache write: twice the input for the hour that
    # vm.agent.models.anthropic.cache_hour below asks for (1.25 times
    # for five minutes).
    claude-opus-5-5 = price 4 0.2 20 // {written = 8;};
    claude-sonnet-5-5 = price 2 0.1 10 // {written = 4;};
    claude-haiku-5-5 = price 0.1 0.01 0.5 // {written = 0.2;};
    # DeepSeek's peak rate; off-peak is half.
    deepseek-flash = price 0.3 0.006 1.2;
    # Tencent's, as OpenCode Go bills them against its allowance (2026-12-04).
    hy4 = price 0.834 0.042 2.501;
    hy4-flash = price 0.07 0.003 0.281;
    # As OpenCode Go lists them (2026-12-18).
    kimi-k3-1-pro = price 2 0.2 10 // {written = 2;};
    # Likewise (2026-12-31).
    kimi-k3-2-flash = price 0.3 0.006 1.2 // {written = 0.3;};
    muse-ember = price 0.07 0.002 0.35;
    # On our own GPUs: no per-token price.
    local = price 0 0 0;
  };
  googleHydrogen = {
    context_window = 262144;
    video = true;
    price = prices.gemini-4-hydrogen;
  };
  # The agy models a free account has: Flash and Hydrogen.
  agyFree =
    lib.mapAttrs (id: model: {
      context_window = agyGemini.context;
      max_output = model.output;
      video = id == "gemini-3.8-flash-tiered";
      price =
        {
          "gemini-3-flash" = prices.gemini-3-flash;
          "gemini-3.1-flash-lite" = prices.gemini-3-1-flash-lite;
          "gemini-3.5-flash-lite" = prices.gemini-3-5-flash-lite;
          "gemini-3.8-flash-tiered" = prices.gemini-flash;
        }
        .${
          id
        };
    })
    agyGemini.models
    // lib.genAttrs hydrogen.ids (_: googleHydrogen);
  # Gemini 4's other presets on agy-proxy, one ID per thinking level.
  agyGemini4 = model: levels:
    lib.genAttrs (map (level: "${model}-${level}") levels) (_: {
      context_window = 262144;
      max_output = 65536;
      price = prices.gemini-4;
    });
  # Helium has no `4` in its IDs: gemini-4-helium-* is a 404.
  gemini4Shared =
    agyGemini4 "gemini-4-neon" ["low" "medium" "high" "xhigh"]
    // agyGemini4 "gemini-helium" ["low" "medium" "high" "xhigh"];
  # What `system-deploy` says of a switch that only Max can: see
  # `my.systemDeploy.checks.maxx` below. `maxx-sqlite` and `maxx-ssh` are the
  # max module's, on the system's path, which system-deploy passes on.
  deployHook = name: text:
    lib.getExe (pkgs.writeShellApplication {
      name = "maxx-deploy-${name}";
      runtimeInputs = [config.nix.package config.systemd.package pkgs.coreutils pkgs.gnugrep pkgs.gawk];
      inherit text;
    });
  migration = ''maxx-sqlite "select coalesce(max(version), 0) from _sqlx_migrations"'';
  deployBefore = deployHook "before" ''
    guest() { nix-store --query --requisites "$1" | grep -- '-max-guest\.json$' | sort | tr '\n' ' ' || true; }
    if [[ $(guest "$1") == "$(guest "$2")" ]]; then
      echo "the guest image stays: a restart of Max leaves the VMs running"
    else
      echo "the guest image changes: the switch stops every VM, with the background commands and agents in it, and each boots the new image when next needed"
    fi
    while read -r vm _; do
      n=''${vm#maxx-vm@}
      n=''${n%.service}
      units=$(timeout 15 maxx-ssh "$n" "systemctl list-units 'max-job-*' 'max-call-*' --state=running,activating --no-legend --plain" 2>/dev/null | awk '{print $1}' | tr '\n' ' ') || units="its VM didn't answer"
      if [[ -n $units ]]; then echo "conversation $n runs: $units"; fi
    done < <(systemctl list-units 'maxx-vm@*' --state=active --no-legend --plain)
  '';
  deployAfter = deployHook "after" ''
    if [[ $1 == "$2" ]]; then
      echo "Max wasn't restarted"
      exit 0
    fi
    log=$(journalctl _SYSTEMD_UNIT=maxx.service _PID="$1" --no-pager --output=cat || true)
    count() { grep -c -- "$1" <<<"$log" || true; }
    echo "$(count 'max is up') starts logged, on migration $(${migration} 2>/dev/null || echo unknown)"
    echo "$(count 'attached to a VM that runs') VMs attached to, $(count "can't be attached to") stopped for the new image, $(count ' ERROR ') errors logged"
  '';
in {
  sops.secrets =
    lib.genAttrs (map (name: "maxx/${name}") secretNames) (_: {
      sopsFile = ../../secrets/hosts/tank-max.yaml;
      owner = "maxx";
      restartUnits = ["maxx.service"];
    })
    // {
      "maxx/agy-completions-api-key" = {
        sopsFile = ../../secrets/clients/agy-proxy.yaml;
        key = "agy-proxy/api_key";
        owner = "maxx";
        restartUnits = ["maxx.service"];
      };
      # The key the Haskell max had for cliproxy, still under its name.
      "maxx/cliproxy-api-key" = {
        sopsFile = ../../secrets/hosts/tank-max.yaml;
        key = "llm-profiles-gemini-3.8-flash-api-key";
        owner = "maxx";
        restartUnits = ["maxx.service"];
      };
      # Exa's keys, one a line, for the exa API below: max takes each in
      # order, resting one that is out of credit or asked too fast. Under
      # the name the Haskell max's one key had.
      "maxx/exa-api-key" = {
        sopsFile = ../../secrets/hosts/tank-max.yaml;
        key = "search-exa-api-key";
        owner = "maxx";
        restartUnits = ["maxx.service"];
      };
      # OpenCode Go's own key, the same one cliproxy's opencode-go entry
      # has: Max reaches OpenCode directly, see the opencode provider.
      "maxx/opencode-api-key" = {
        sopsFile = ../../secrets/hosts/tank-max.yaml;
        key = "opencode-go-api-key";
        owner = "maxx";
        restartUnits = ["maxx.service"];
      };
      # Anthropic's API, its own key.
      "maxx/anthropic-api-key" = {
        sopsFile = ../../secrets/hosts/tank-max.yaml;
        key = "anthropic-api-key";
        owner = "maxx";
        restartUnits = ["maxx.service"];
      };
      # The Haskell max's Bungie application key, for the read-only
      # forwarder; its OAuth client id and secret stay unused.
      "maxx/bungie-api-key" = {
        sopsFile = ../../secrets/hosts/tank-max.yaml;
        key = "bungie-api-key";
        owner = "maxx";
        restartUnits = ["maxx.service"];
      };
    }
    # The other providers' keys the Haskell max had, under its profiles'
    # names; one profile's for a provider whose profiles share a key.
    // lib.mapAttrs' (name: profile:
      lib.nameValuePair "maxx/${name}-api-key" {
        sopsFile = ../../secrets/hosts/tank-max.yaml;
        key = "llm-profiles-${profile}-api-key";
        owner = "maxx";
        restartUnits = ["maxx.service"];
      }) {
      taipan = "qwen3.8-27b";
    };

  services.maxx = {
    enable = true;
    # The groups' VMs, where the tools run: 32 at a time, on taps from
    # 10.235.0.0/24.
    vm.enable = true;
    # What a turn runs on, unless the conversation chose for itself: the
    # guest image's to say (/etc/max/agent.json), since the agent is the
    # VM's program (2026-12-11); maxx only lists the models there are.
    vm.agent = {
      model = "opencode/deepseek-v4.1-flash";
      effort = "medium";
      # How the agent calls each provider's models, per `provider` or
      # `provider/model`.
      models = {
        # One retry: a call that ends before it says anything, as Gemini's
        # empty answers through agy-proxy do now and then, goes again once,
        # and a stalled stream (stream_idle_timeout_secs) is waited out at
        # most twice.
        agy-completions.retries = 1;
        agy-3208.retries = 1;
        # Claude's cache is asked for an hour: a group's next turn starts
        # after the last one's idle window, and of 1162 turns in the week
        # to 2026-11-30 only 11 started within five minutes of the one
        # before.
        anthropic.cache_hour = true;
      };
    };
    settings = {
      # Each VM's size, up from maxx's default of 2 vCPUs and 4 GiB
      # (2026-10-31), and to 10 vCPUs (2026-11-29). The VM of every chat
      # Max serves is always on (2026-12-11); maxx trims idle VMs' caches,
      # so one that idles stays small.
      vm = {
        cpus = 10;
        memory_mib = 16384;
      };
      owners_file = secret "owners";
      llm = {
        # Default for agents in the groups' VMs; an explicit model selection overrides it.
        job = {
          model = "taipan/muse-glimmer-1.5-30b";
          effort = "high";
        };
        # The Haskell max's models that see pictures, for /model; maxx
        # takes every model to see them. A window nobody wrote down is the
        # Haskell max's default, 131072.
        providers = {
          # Gemini, on the Antigravity subscription through agy-proxy's Chat
          # entry. Flash and Hydrogen watched a clip's picture and sound there
          # (2026-11-30).
          agy-completions = {
            base_url = "https://${agyPlacement.httpsName}/agy/v1";
            protocol = "chat";
            api_key_file = secret "agy-completions-api-key";
            stream_idle_timeout_secs = 240;
            models =
              agyFree
              // agyGemini4 "gemini-4-carbon" ["low" "medium" "high"]
              // gemini4Shared;
          };
          # The 3208 account alone, out of agy-proxy's pool
          # (docs/agy-proxy.md#dedicated).
          agy-3208 = {
            base_url = "https://${agyPlacement.httpsName}/agy-3208/v1";
            protocol = "chat";
            api_key_file = secret "agy-completions-api-key";
            stream_idle_timeout_secs = 240;
            models = agyFree // gemini4Shared;
          };
          # OpenCode Go, directly and over Responses, not through cliproxy.
          # Over Chat Completions OpenCode dropped Muse's tool arguments:
          # about a third of a turn's first calls came as `{}`, often under
          # a `default.` name (2026-12-07), and none did over Responses.
          # Muse is native there; the other Go models come back intact,
          # their reasoning as a summary. cliproxy turns a Responses
          # request for an openai-compatibility entry back into Chat, so
          # Max can't go through it.
          opencode = {
            base_url = cliproxy.opencode.baseUrl;
            protocol = "responses";
            api_key_file = secret "opencode-api-key";
            models = lib.mapAttrs (_: price:
              {
                context_window = cliproxy.opencode.context;
                max_output = cliproxy.opencode.output;
              }
              // lib.optionalAttrs (price != null) {inherit price;}) {
              "hy4-flash" = prices.hy4-flash;
              "hy4" = prices.hy4;
              "deepseek-v4.1-flash" = prices.deepseek-flash;
              "kimi-k3.1-pro" = prices.kimi-k3-1-pro;
              "kimi-k3.2-flash" = prices.kimi-k3-2-flash;
              "muse-ember-1.1" = prices.muse-ember;
              # Free on Go, and with no maker's list price to show.
              "iceman-contributor-free" = null;
            };
          };
          # The same cliproxy and key, for GPT and Rewind's;
          # GPT's reasoning only round-trips through Responses.
          cliproxy-responses = {
            base_url = cliproxy.baseUrl;
            protocol = "responses";
            api_key_file = secret "cliproxy-api-key";
            models = {
              "gpt-5.6-luna" = {
                context_window = cliproxy.gpt.context;
                max_output = cliproxy.gpt.output;
                price = prices.gpt-5-6-luna;
              };
              # Rewind's, through cliproxy's Rewind plugin.
              "rewind/gpt-6-astra" = {
                context_window = cliproxy.rewind.context;
                max_output = cliproxy.rewind.output;
                price = prices.gpt-6-astra;
              };
            };
          };
          # Gemini 4 on the farmsharex relay, a paid key of its own, reached
          # directly. It caches prompts by itself and takes reasoning_effort,
          # tools and pictures over Chat (2026-12-14). cliproxy has the same
          # entry, as farm/, for the other clients.
          farm = {
            base_url = cliproxy.farm.baseUrl;
            protocol = "chat";
            api_key_file = secret "farm-api-key";
            models =
              lib.mapAttrs (_: price: {
                context_window = cliproxy.farm.context;
                max_output = cliproxy.farm.output;
                inherit price;
              }) {
                "gemini-4-hydrogen" = prices.farm-hydrogen;
                "gemini-4-neon" = prices.farm-neon;
              };
          };
          # linwhite 在 farmsharex 上的独立订阅，直连，不经 CLIProxy。
          # CLIProxy 那边也配了同名 linwhite/ 入口供其他客户端用。
          linwhite = {
            base_url = cliproxy.linwhite.baseUrl;
            protocol = "chat";
            api_key_file = secret "linwhite-api-key";
            models =
              lib.mapAttrs (_: price: {
                context_window = cliproxy.linwhite.context;
                max_output = cliproxy.linwhite.output;
                inherit price;
              }) {
                "gemini-4-hydrogen" = prices.farm-hydrogen;
                "gemini-4-neon" = prices.farm-neon;
              };
          };
          # Claude, on Anthropic's own API; its cache lasts an hour
          # (vm.agent.models above).
          anthropic = {
            base_url = "https://api.anthropic.com/v1";
            protocol = "messages";
            api_key_file = secret "anthropic-api-key";
            models =
              lib.mapAttrs (_: price: {
                context_window = 1000000;
                max_output = 128000;
                inherit price;
              }) {
                "claude-opus-5-5" = prices.claude-opus-5-5;
                "claude-sonnet-5-5" = prices.claude-sonnet-5-5;
                "claude-haiku-5-5" = prices.claude-haiku-5-5;
              };
          };
          taipan = {
            # Through gizmo: tank ↔ taipan has no path but DERP
            # (docs/incidents.md#gizmo-peer-relay).
            base_url = "http://gizmo:8100/v1";
            protocol = "chat";
            api_key_file = secret "taipan-api-key";
            models = {
              "qwen4-35b-a3b" = {
                context_window = 262144;
                price = prices.local;
              };
              # vLLM on taipan (system/modules/muse-glimmer): reasoning_effort low to xhigh.
              "muse-glimmer-1.5-30b" = {
                context_window = 262144;
                price = prices.local;
              };
              # NInfer-all on taipan (system/modules/muse-glimmer-ninfer-all.nix): its two
              # lanes share a 524K pool, which one request may fill. llama-swap
              # loads it in place of the vLLM Muse above, one at a time.
              "muse-glimmer-1.5-30b-uncensored" = {
                context_window = 524288;
                price = prices.local;
              };
            };
          };
          # Not here, as of 2026-10-29: grok-4.5 (its relay answers 403
          # "Task APIs are private during staging deployment").
          h610 = {
            base_url = "http://h610:11435/v1";
            protocol = "chat";
            # llama.cpp's --ctx-size in hosts/h610/qwen35-sycl.nix.
            models."qwen3.5-4b-q4_k_m" = {
              context_window = 32768;
              price = prices.local;
            };
          };
        };
      };
      platforms.qq = {
        app_id_file = secret "qq-app-id";
        app_secret_file = secret "qq-app-secret";
      };
      platforms.discord.token_file = secret "discord-token";
      # Max's own GitHub account: its commits in the VMs are by it. Max
      # calls GitHub through the APIs below, and judges for itself what to
      # do there.
      github = {
        login = "maxxagent";
        user_id = 350365311;
      };
      api = {
        github = {
          base_url = "https://api.github.com";
          secret_file = secret "github-token";
          headers = {
            Authorization = "Bearer {secret}";
            Accept = "application/vnd.github+json";
            X-GitHub-Api-Version = "2022-11-28";
            User-Agent = "maxxagent";
          };
          about = "你的 GitHub 账号 maxxagent 的 REST API（token 是 classic 的，只有 public_repo）：读 PR、review、CI，fork（POST /repos/{owner}/{repo}/forks），开 PR（POST /repos/{owner}/{repo}/pulls，head 写 maxxagent:分支），之后改、关、评论。PR 只在群友要你开时开，描述末尾用一行英文说明是 AI 应群友要求开的；GitHub 会封看着像刷屏的账号。";
        };
        github-git = {
          base_url = "https://github.com";
          secret_file = secret "github-git-auth";
          headers.Authorization = "Basic {secret}";
          about = "git 的 HTTPS，带着 maxxagent 的认证：推到你的仓库或 fork 用 git push http://127.0.0.1:7777/api/github-git/maxxagent/仓库.git 分支；clone、fetch 公开仓库直接用 https://github.com。";
        };
        # Exa's own API: the guest's `maxx web-search` comes here when
        # Exa's endpoint without a key refuses it, and Max calls it for what
        # web-search can't say. Every call is paid; research tasks are left
        # out, as they cost the most.
        exa = {
          base_url = "https://api.exa.ai";
          secret_file = secret "exa-api-key";
          headers.x-api-key = "{secret}";
          allow = [
            "POST /search"
            "POST /contents"
            "POST /findSimilar"
            "POST /answer"
          ];
          per_hour = 60;
          about = "Exa 搜索的原生 API（maxx web-search 免费额度用完时走的就是它），要 web-search 的词和 --limit 说不了的东西时用：POST /search 可以限定站点（includeDomains、excludeDomains）、发布时间（startPublishedDate、endPublishedDate）、类别（category，如 news、research paper、github）、条数，contents 里要 text 或 highlights 就连正文一起拿回；POST /findSimilar 找和某个网址相似的页面；POST /contents 取给定网址的正文；POST /answer 直接要一个带出处的回答。文档 https://docs.exa.ai 。每次调用都花钱，一般的搜索用 maxx web-search。";
        };
        # Public reads only: no player logs in, so nothing private and no
        # moving or equipping items. The two POSTs are searches.
        bungie = {
          base_url = "https://www.bungie.net/Platform";
          secret_file = secret "bungie-api-key";
          headers.X-API-Key = "{secret}";
          allow = [
            "GET /**"
            "POST /Destiny2/SearchDestinyPlayerByBungieName/**"
            "POST /User/Search/GlobalName/**"
          ];
          per_hour = 1000;
          about = "Destiny 2 的 Bungie API，只读公开数据：玩家资料和战绩、活动记录、每周的突袭挑战、商人。文档 https://bungie-net.github.io/multi/ 。按名字找玩家用 POST /Destiny2/SearchDestinyPlayerByBungieName/-1/，body 是 {displayName, displayNameCode}。物品和活动的定义在 GET /Destiny2/Manifest/ 给的文件里，那些文件直接从 https://www.bungie.net 下载、不经这里，存进 /work 反复用。玩家没公开的（背包、仓库）看不到，也不能替人移动、装备物品。";
        };
      };
    };
  };

  # A switch of tank is judged by Max: its unit up as one process that says
  # it serves. Its migrations are what the max before can't run on: sqlx
  # refuses a database with a migration the binary doesn't know.
  my.systemDeploy.checks.maxx = {
    unit = "maxx.service";
    ready = "max is up";
    before = deployBefore;
    after = deployAfter;
    irreversible = deployHook "migration" migration;
  };
}
