# fendada 的 Neovim

配置位于 `home/fendada/modules/nixvim/`，由 `home/fendada/default.nix` 加载。
它用于 fendada 的 WSL 与 Mac Home Manager 配置。

配置以 [fen-dada/windows-nvim](https://github.com/fen-dada/windows-nvim)
的 `05efdd24208fb68c6cea0fa7e7ae3e9dd3deea54` 为行为基准，并用 nixvim/Nix
表达，不把 Windows 的 Lua 配置目录直接复制进仓库。Windows 侧的 lazy.nvim、Mason
替换为 Nix 锁定和提供插件、LSP 与工具；Windows 仓库 `plugins` 自动导入实际启用的
配置，不导入 `lua/kickstart/plugins/` 中未被引用的可选示例。

## 文件

- `default.nix`：Windows 基础选项、TokyoNight Moon 透明主题与 Treesitter 解析器。
- `editing.nix`：基础快捷键、Treesitter 启动、缩进与诊断。
- `plugins.nix`：Mini、Snacks、Blink、LuaSnip、LazyDev、Sidekick、Render Markdown、
  TODO Comments、WhichKey 与 Gitsigns。
- `languages.nix`：Lua LSP、LSP 附加行为与 Conform。

Nix 环境中的两项运行时适配：

- Snacks 的默认 `startup` dashboard section 需要 lazy.nvim 的 `lazy.stats`，而
  nixvim 不安装 lazy.nvim；因此封面保留 Windows 的默认标题和按键列表，省略只显示
  lazy.nvim 插件加载统计的那一行。
- Sidekick 的 NES 在 Windows 仓库中没有显式关闭；nixvim 要求必须配 Copilot provider
  才能启用，而 Windows 配置没有配置 provider，所以此处关闭 NES。Sidekick CLI 保持
  Windows 配置中的 Zellij 集成设置（默认禁用）。

Windows 仓库里 `lua/kickstart/plugins/` 下的 Neo-tree、lint 示例等不在 `plugins`
自动导入列表里，不会作为实际配置启用；此处只迁移被 Windows 配置实际加载的插件。
Nix 插件/工具版本取自本仓库锁定的 nixpkgs/nixvim，而非 Windows `lazy-lock.json`。

## 构建和应用（无需 sudo，不重建系统）

```sh
cd ~/.config/nix-config
home-manager switch -b backup --flake '.#fendada@7945hx-wsl'
```

改了配置并想先只构建、不激活：

```sh
nix build --no-link '.#homeConfigurations."fendada@7945hx-wsl".activationPackage'
```

激活后完全退出并重新打开 Neovim。Mac 配置使用对应的 Home Manager 输出，激活前先按
根目录 `AGENTS.md` 做 checkout/运行版本的新鲜度检查。
