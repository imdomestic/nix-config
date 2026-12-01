# fendada 的 Neovim

配置在 `home/fendada/modules/nixvim/`，只影响 fendada，以及共用该目录的
Mac 账户 a123456，不影响其他人的编辑器。由 `home/fendada/default.nix` 加载，
所以 Mac 的 minimal 档也有相同配置。

这是将 [fen-dada/neovim-config](https://github.com/fen-dada/neovim-config)
的 `d3b4c1115a3961adbec710e6971956354a034841` 转为 nixvim 的一次迁移，
**不是自动追踪 GitHub 的同步任务**。之后修改这里的 Nix 文件；上游 Lua 仓库
的新提交不会自动进入此配置。插件和工具版本跟随本仓库锁定的 nixpkgs/nixvim，
不使用上游 `lazy-lock.json`。

## 文件怎么分

- `default.nix`：基础选项、Kanagawa wave 主题、Treesitter 语法解析器。
- `editing.nix`：编辑快捷键、缩进、诊断、复制高亮、终端光标恢复。
- `plugins.nix`：Snacks、Blink 补全、Gitsigns、Sidekick、Mini。
- `languages.nix`：语言服务、保存时格式化、Lint。

原仓库 `plugin/{autopairs,statusline,tabline}.lua` 是内嵌的 mini.nvim 模块，
这里用 `plugins.mini.modules.{pairs,statusline,tabline}` 安装同类功能，
保留标签栏不显示图标、tabpage section 在右的设置。不会继续复制整份插件源码。

## 应用（不需要 sudo，不要重建系统）

在当前 WSL 机器上：

```sh
cd ~/.config/nix-config
home-manager switch -b backup --flake '.#fendada@7945hx-wsl'
```

Mac 上将目标换成 `a123456@macbook-pro-3`。其他机器用对应的 `fendada@<主机名>`。
激活前应先按根目录 `AGENTS.md` 做 checkout/运行版本的新鲜度检查。
若已有同名 `.backup` 文件导致冲突，先检查并另外保存它，不要直接删除旧备份。
关闭并重新打开 Neovim 才会加载新配置。

## 保留的常用键

Leader 是空格。

| 快捷键 | 功能 |
| --- | --- |
| `jk` | 插入模式返回普通模式 |
| `空格 w` / `空格 q` | 保存 / 退出 |
| `[b` / `]b` | 上一个 / 下一个缓冲区 |
| `空格 /` | 注释行或选区 |
| `空格 e` | 文件浏览器 |
| `空格 ff` / `空格 fw` | 搜文件 / 搜内容 |
| `空格 g` | Lazygit |
| `Ctrl+\` / `空格 tf` | 底部 / 浮动终端 |
| `gd` / `gr` / `K` | 跳转定义 / 引用 / 悬浮信息 |
| `空格 lr` / `空格 la` | 重命名 / 代码操作 |
| `空格 lH` | 切换内联提示 |
| `空格 aa` / `空格 as` | Sidekick CLI / 选择 CLI（选区模式发送选区） |

## 与原配置的有意差异

- Lazy 和 Mason 不再在启动时下载东西。插件、四个原本启用的语言服务
  （Lua、C/C++、Python、Rust）、格式化工具和 Linter 改由 Nix 安装。
  Rust 编译器、Cargo 等项目工具仍应由项目的开发环境提供。
- 原 `lsp/typescript.lua`、`vtsls.lua`、`vue_ls.lua` 没有在 `plugin/lsp.lua`
  的启用列表中，因此本次也不启用它们；需要前端语言服务时再显式添加。
- C++ 的 Conform formatter 从无效的 `clangd` 改为 `clang_format`。
  保存时仍使用 500ms 超时及 LSP fallback。Markdown 的 Biome 条目照原样保留，
  实际可否格式化取决于锁定的 Biome 版本支持情况。
- Swift 的 swiftformat/swiftlint 只在 macOS 安装和启用。
- Sidekick 保留 Zellij CLI 集成；原配置没有 Copilot provider，故关闭 NES。
  AI CLI 本身及其登录凭据仍需单独配置，不会自动安装所有 AI 工具。
- Gitsigns 的旧 `toggle_deleted` 已移除，`空格 tD` 改为内联预览当前 hunk。
  Git 图标直接声明，修复原配置从 `icons` 的错误层级读取图标的问题。
- Treesitter 的解析器由 Nix 提供，不运行 `:TSUpdate`。MoonBit 没有添加自定义
  解析器，仅保留两空格缩进；删除原来的旧版 `TSEnable highlight` 命令。

## 验证

```sh
nix eval --raw '.#homeConfigurations."fendada@7945hx-wsl".activationPackage.drvPath'
nix eval --raw '.#homeConfigurations."a123456@macbook-pro-3".activationPackage.drvPath'
nix build --no-link '.#homeConfigurations."fendada@7945hx-wsl".config.programs.nixvim.build.package'
```

独立测试 build.package 时，Home Manager 尚未放置 init.lua，需显式传入生成配置：

```sh
nix eval --raw '.#homeConfigurations."fendada@7945hx-wsl".config.programs.nixvim.content' > /tmp/fendada-init.lua
# 使用上面构建得到的包的 bin/nvim：
/path/to/nixvim/bin/nvim -u /tmp/fendada-init.lua --headless '+qa!'
```
