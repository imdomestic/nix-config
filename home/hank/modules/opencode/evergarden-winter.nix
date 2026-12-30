# opencode 主题的颜色对应。只有暗色,dark / light 填同一个值。
{lib}:
with (import ../palettes/evergarden-winter.nix).colors;
  lib.mapAttrs (_: color: {
    dark = color;
    light = color;
  }) {
    primary = green;
    secondary = blue;
    accent = orange;
    error = red;
    warning = yellow;
    success = green;
    info = aqua;
    inherit text;
    textMuted = subtext0;
    background = base;
    backgroundPanel = mantle;
    backgroundElement = surface0;
    border = surface1;
    borderActive = surface2;
    borderSubtle = surface0;
    diffAdded = green;
    diffRemoved = red;
    diffContext = subtext0;
    diffHunkHeader = overlay1;
    diffHighlightAdded = diffAddWord;
    diffHighlightRemoved = diffDelWord;
    diffAddedBg = diffAddBg;
    diffRemovedBg = diffDelBg;
    diffContextBg = base;
    diffLineNumber = overlay1;
    diffAddedLineNumberBg = diffAddWord;
    diffRemovedLineNumberBg = diffDelWord;
    markdownText = text;
    markdownHeading = green;
    markdownLink = blue;
    markdownLinkText = skye;
    markdownCode = lime;
    markdownBlockQuote = overlay2;
    markdownEmph = orange;
    markdownStrong = cherry;
    markdownHorizontalRule = overlay1;
    markdownListItem = text;
    markdownListEnumeration = aqua;
    markdownImage = blue;
    markdownImageText = skye;
    markdownCodeBlock = lime;
    syntaxComment = overlay2;
    syntaxKeyword = red;
    syntaxFunction = green;
    syntaxVariable = text;
    syntaxString = lime;
    syntaxNumber = pink;
    syntaxType = yellow;
    syntaxOperator = subtext0;
    syntaxPunctuation = overlay1;
  }
