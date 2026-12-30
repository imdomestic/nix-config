{
  placement,
  agyPlacement,
}: let
  cliproxy = import ./cliproxy-models.nix {inherit placement;};
  agyGemini = import ./agy-gemini.nix;
  codex62 = import ./codex-6.2.nix;
  inherit (cliproxy) baseUrl;
  proxy = model: aliases: {
    provider = "cliproxy";
    protocol = "openai-chat";
    base_url = baseUrl;
    api_key_env = "CLIPROXY_API_KEY";
    inherit model aliases;
    timeout_seconds = 90;
    thinking = "auto";
    capabilities = {
      tools = true;
      streaming = true;
      json_mode = true;
      vision = true;
    };
  };
  # gaoji sizes the chat tail from the window (min(window / 8, 64k)) and assumes
  # 128k when none is given, which left a 16k tail; give it the real ones.
  gpt = model: aliases:
    (proxy model aliases)
    // {
      reasoning_effort = "low";
      max_input_tokens = cliproxy.gpt.input;
    };
  # GPT 6.2 through the Codex accounts: their input limits, not the public 1.05M.
  gpt62 = model: aliases:
    (proxy model aliases)
    // {
      reasoning_effort = "low";
      max_input_tokens = codex62.models.${model}.input;
    };
  # Gemini on the Antigravity subscription, through agy-proxy's Chat entry
  # (docs/agy-proxy.md); gaoji carries agy's extra_content signatures back.
  agy = model: aliases: {
    provider = "agy";
    protocol = "openai-chat";
    base_url = "https://${agyPlacement.httpsName}/agy/v1";
    api_key_env = "AGY_API_KEY";
    inherit model aliases;
    timeout_seconds = 90;
    thinking = "auto";
    capabilities = {
      tools = true;
      streaming = true;
      json_mode = true;
      vision = true;
      video = true;
    };
  };
  gemini = model: aliases: (agy model aliases) // {max_input_tokens = agyGemini.context;};
  # OpenCode Go's models, through cliproxy as opencode/<model>; /model lists
  # them under "opencode".
  # Same trap as gpt above: without a window gaoji assumes 128k. The published
  # input limits are 917k (Iceman) to 1.05M; Max and pi keep the 262k of
  # cliproxy-models.nix.
  opencodeInput = 917504;
  # /effort offers the levels cliproxy lets through for the model.
  opencode = model: aliases: let
    entry = cliproxy.opencode.models.${model};
    base = proxy "opencode/${model}" aliases;
  in
    base
    // {
      max_input_tokens = opencodeInput;
      reasoning_efforts = entry.efforts or [];
      capabilities = base.capabilities // {vision = builtins.elem "image" entry.modalities;};
    };
  # OpenCode Go directly, over Responses: through cliproxy Chat, OpenCode drops
  # Muse's tool arguments on about a third of a turn's first calls (see
  # hosts/tank/maxx.nix). gaoji adds the x-opencode-session header Go requires.
  # Responses does not stream in gaoji.
  # High by default: gaoji's router drops chit-chat to medium, real questions keep it.
  opencodeDirect = model: efforts: aliases: {
    provider = "opencode";
    protocol = "openai-responses";
    base_url = cliproxy.opencode.baseUrl;
    api_key_env = "OPENCODE_API_KEY";
    inherit model aliases;
    timeout_seconds = 180;
    reasoning_effort = "high";
    reasoning_efforts = efforts;
    max_input_tokens = opencodeInput;
    capabilities = {
      tools = true;
      streaming = false;
      json_mode = true;
      vision = builtins.elem "image" (cliproxy.opencode.models.${model}.modalities or []);
    };
  };
  # The model ID is the thinking preset, so no reasoning_effort. Argon thinks
  # silently for up to ~110 s, hence the long timeout.
  # Google publishes 1M for all of them; Helium answered a 947k-token prompt
  # (2026-12-30).
  gemini4 = family: level: aliases:
    (gemini "${family}-${level}" aliases) // {timeout_seconds = 240;};
  gemini4Profiles = builtins.listToAttrs (map (entry: {
      name = "${entry.family}-${entry.level}";
      value = gemini4 entry.family entry.level entry.aliases;
    }) (
      map (level: {
        family = "gemini-4-hydrogen";
        inherit level;
        aliases = optional (level == "high") "hydrogen";
      }) ["medium" "high" "xhigh"]
      ++ builtins.concatMap (family:
        map (level: {
          family = "gemini-4-${family}";
          inherit level;
          aliases = optional (level == "high") family ++ optional (family == "argon" && level == "high") "gemini4";
        }) ["medium" "high"]) ["neon" "argon" "carbon"]
      # No `4` in Helium's IDs: gemini-4-helium-* is a 404 (docs/agy-proxy.md).
      ++ map (level: {
        family = "gemini-helium";
        inherit level;
        aliases = optional (level == "medium") "helium";
      }) ["low" "medium" "high" "xhigh"]
    ));
  optional = cond: value:
    if cond
    then [value]
    else [];
in {
  # This embedded default wins over AI_MODEL_DEFAULT_PROFILE in gaoji's catalog.
  default = "gemini-3.8-flash-high";
  # Rewind is not listed for chat; the background chain in hosts/tank/gaoji.nix uses it by ID.
  profiles = {
    deepseek = {
      provider = "deepseek";
      protocol = "openai-chat";
      base_url = "https://api.deepseek.com";
      api_key_env = "DEEPSEEK_API_KEY";
      model = "deepseek-v4-flash";
      max_input_tokens = 1048576;
      thinking = "disabled";
      aliases = ["ds" "flash"];
    };
    "deepseek-pro" = {
      provider = "deepseek";
      protocol = "openai-chat";
      base_url = "https://api.deepseek.com";
      api_key_env = "DEEPSEEK_API_KEY";
      model = "deepseek-v4-pro";
      max_input_tokens = 1048576;
      thinking = "disabled";
      aliases = ["pro"];
    };
    "qwen-local" = {
      provider = "qwen";
      protocol = "openai-chat";
      base_url = "http://taipan:8000/v1";
      api_key_required = false;
      model = "qwen4-35b-a3b";
      timeout_seconds = 45;
      thinking = "disabled";
      aliases = ["qwen" "qwen4"];
      capabilities = {
        tools = true;
        forced_tool_choice = false;
        streaming = true;
        json_mode = true;
        model_listing = true;
        vision = false;
      };
    };
    # On taipan like qwen-local, one model at a time: picking it unloads the
    # other, and the first answer waits for the load (50 s to 2 min).
    # provider "openai" makes gaoji send reasoning_effort; vLLM's default is xhigh.
    "muse-glimmer" = {
      provider = "openai";
      protocol = "openai-chat";
      base_url = "http://taipan:8000/v1";
      api_key_required = false;
      model = "muse-glimmer-1.5-30b";
      aliases = ["glimmer"];
      timeout_seconds = 240;
      reasoning_effort = "medium";
      reasoning_efforts = ["low" "medium" "high" "xhigh"];
      max_input_tokens = 262144;
      capabilities = {
        tools = true;
        streaming = true;
        json_mode = true;
        vision = true;
      };
    };
    "gpt-6.2-sol" = gpt62 "gpt-6.2-sol" ["gpt62" "sol62"];
    "gpt-6.2-astra" = gpt62 "gpt-6.2-astra" ["astra62"];
    "gpt-6.1-sol" = gpt "gpt-6.1-sol" ["default" "gpt" "sol" "gpt61" "gpt-5.4" "gpt54" "gpt-5.5" "gpt55"];
    "gpt-6.1-terra" = gpt "gpt-6.1-terra" ["terra"];
    "gpt-6-astra" = gpt "gpt-6-astra" ["astra"];
    "gpt-6-sol" = gpt "gpt-6-sol" ["gpt6"];
    "gpt-6-luna" = gpt "gpt-6-luna" ["luna" "mini" "spark" "gpt-5.4-mini" "gpt54mini" "gpt-5.3-codex-spark"];
    "gpt-5.6-sol" = gpt "gpt-5.6-sol" ["sol56"];
    "gpt-5.6-terra" = gpt "gpt-5.6-terra" ["terra56"];
    "gpt-5.6-luna" = gpt "gpt-5.6-luna" ["luna56"];
    "codex-auto-review" = proxy "codex-auto-review" ["review"];
    # Hunyuan 4 thinks without showing it, and long: 12 balls and 3 weighings
    # took 19k tokens and 194 s, its Flash 8k tokens and 45 s (2026-12-04).
    "opencode-hy4" = (opencode "hy4" ["hy4" "hunyuan"]) // {timeout_seconds = 240;};
    "opencode-hy4-flash" = opencode "hy4-flash" ["hy4-flash"];
    # Hosted outside Europe and the US: OpenCode serves it only while the
    # org's region is Global. It names the colour of a plain picture
    # (2026-12-04), so it sees pictures.
    "opencode-deepseek-v4.1-flash" = opencode "deepseek-v4.1-flash" [];
    # Muse Ember 1.1, since Muse Spark 1.3 left OpenCode Go (2026-12-18).
    # The profile keeps its name, which gaoji's runtime /model choices hold.
    "opencode-muse" = opencodeDirect "muse-ember-1.1" cliproxy.opencode.models."muse-ember-1.1".efforts ["muse"];
    # Its own default is max: six short questions took 3 minutes.
    # It watches a video's pictures but hears no sound (2026-12-27).
    "opencode-kimi-k3.1-pro" = let
      base = opencode "kimi-k3.1-pro" ["kimi"];
    in
      base
      // {
        reasoning_effort = "medium";
        timeout_seconds = 180;
        capabilities =
          base.capabilities
          // {
            video = true;
            video_sound = false;
          };
      };
    # The upstream trains on what these two are sent (lib/cliproxy-models.nix).
    "opencode-beam-contributor" = opencode "beam-contributor" ["beam"];
    # No thinking levels: under provider "cliproxy" /effort would offer all of them.
    "opencode-iceman-contributor-free" = (opencode "iceman-contributor-free" ["iceman"]) // {provider = "opencode";};
    # DeepSeek's own levels, as V4.1 Flash lists them.
    "opencode-deepseek-v4-pro" = opencodeDirect "deepseek-v4-pro" ["low" "medium" "high" "max"] ["ds-pro"];
    # Think before answering, as Max's default does; deeper thinking needs a longer timeout.
    # The profile keeps its name, which gaoji's runtime /model choices hold;
    # Google's ID is now the tiered one, its level the reasoning_effort.
    "gemini-3.8-flash-high" =
      (gemini "gemini-3.8-flash-tiered" ["gemini"])
      // {
        reasoning_effort = "high";
        timeout_seconds = 180;
      };
    "gemini-3.5-flash-lite" = gemini "gemini-3.5-flash-lite" ["gemini-lite"];
    "gemini-3.1-flash-lite" = gemini "gemini-3.1-flash-lite" [];
    "gemini-3-flash" = gemini "gemini-3-flash" [];
    inherit
      (gemini4Profiles)
      "gemini-4-hydrogen-medium"
      "gemini-4-hydrogen-high"
      "gemini-4-hydrogen-xhigh"
      "gemini-4-neon-medium"
      "gemini-4-neon-high"
      "gemini-4-argon-medium"
      "gemini-4-argon-high"
      "gemini-4-carbon-medium"
      "gemini-4-carbon-high"
      "gemini-helium-low"
      "gemini-helium-medium"
      "gemini-helium-high"
      "gemini-helium-xhigh"
      ;
  };
}
