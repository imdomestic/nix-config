let
  # USD per million tokens; sources and effective dates: docs/home/pi-model-pricing.md.
  gpt = {
    input,
    output,
    cacheRead,
    cacheWrite,
    longOutput ? output * 1.5,
  }: {
    inherit input output cacheRead cacheWrite;
    tiers = [
      {
        inputTokensAbove = 272000;
        input = input * 2;
        output = longOutput;
        cacheRead = cacheRead * 2;
        cacheWrite = cacheWrite * 2;
      }
    ];
  };
in {
  "gpt-6.2-sol" = gpt {
    input = 2;
    output = 10;
    cacheRead = 0.1;
    cacheWrite = 2.5;
  };
  "gpt-6.2-astra" = gpt {
    input = 8;
    output = 40;
    cacheRead = 0.4;
    cacheWrite = 10;
  };
  "gpt-6.1-sol" = gpt {
    input = 2;
    output = 10;
    cacheRead = 0.1;
    cacheWrite = 2.5;
  };
  "gpt-6-astra" = gpt {
    input = 10;
    output = 50;
    cacheRead = 1;
    cacheWrite = 12.5;
  };
  "gpt-6-sol" = gpt {
    input = 2;
    output = 10;
    cacheRead = 0.2;
    cacheWrite = 2.5;
  };
  "gpt-6-luna" = gpt {
    input = 0.1;
    output = 0.5;
    cacheRead = 0.01;
    cacheWrite = 0.125;
  };
  "gpt-5.6-sol" = gpt {
    input = 4;
    output = 20;
    cacheRead = 0.4;
    cacheWrite = 5;
  };
  "gpt-5.6-terra" = gpt {
    input = 2;
    output = 12;
    cacheRead = 0.2;
    cacheWrite = 2.5;
  };
  "gpt-5.6-luna" = gpt {
    input = 0.2;
    output = 1.2;
    longOutput = 1.8;
    cacheRead = 0.02;
    cacheWrite = 0.25;
  };
  "gpt-5.5" = gpt {
    input = 5;
    output = 30;
    cacheRead = 0.5;
    cacheWrite = 0;
  };
  # farmsharex /api/pricing in yuan (Hydrogen ¥0.825 / 0.04125 / 4.125, Neon 2x; at 7.1 ¥/$).
  "gemini-4-hydrogen" = {
    input = 0.825 / 7.1;
    output = 4.125 / 7.1;
    cacheRead = 0.04125 / 7.1;
    cacheWrite = 0;
  };
  "gemini-4-neon" = {
    input = 1.65 / 7.1;
    output = 8.25 / 7.1;
    cacheRead = 0.0825 / 7.1;
    cacheWrite = 0;
  };
  "kimi-k3.1-pro" = {
    input = 2;
    output = 10;
    cacheRead = 0.2;
    cacheWrite = 2;
  };
}
