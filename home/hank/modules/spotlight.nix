# Spotlight 搜索改成 ⌥A（原来是 ⌘Space）。
{lib, ...}: {
  # 不用 targets.darwin.defaults:它 `defaults import` 整个顶层键，会把
  # AppleSymbolicHotKeys 里系统设置面板改过的其他快捷键一起冲掉。-dict-add 只动 64。
  # 参数是 (字符 'a' = 97, 键码 kVK_ANSI_A = 0, ⌥ = 0x80000)。
  home.activation.spotlightHotkey = lib.hm.dag.entryAfter ["writeBoundary"] ''
    run /usr/bin/defaults write com.apple.symbolichotkeys AppleSymbolicHotKeys -dict-add 64 \
      '<dict><key>enabled</key><true/><key>value</key><dict><key>type</key><string>standard</string><key>parameters</key><array><integer>97</integer><integer>0</integer><integer>524288</integer></array></dict></dict>'
    run /System/Library/PrivateFrameworks/SystemAdministration.framework/Resources/activateSettings -u
  '';
}
