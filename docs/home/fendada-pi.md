# fendada 的 Pi

`home/fendada/profiles/dev.nix` 加载独立的 `modules/pi`；不会导入 hank 或
linwhite 的 home 模块。模型目录和价格初始参照 hank 的配置，之后独立维护。

- Pi 二进制来自 flake 的 `llm-agents` input。
- `~/.pi/agent/models.json` 由 Home Manager 生成，声明 CLIProxy、Rewind 和 NInfer
  的兼容接口与已知模型元数据；认证信息不进入 Nix store。
- Pi 启动时，`modules/pi/model-discovery.ts` 查询 CLIProxy 和 NInfer 的
  `/v1/models`，后端新增的模型自动进入模型选择器；已知模型保留精确元数据，
  新模型使用默认值。目录暂时不可达时退回配置内的模型清单。
- CLIProxy 的 key 由 `modules/sops` 从 `secrets/clients/cliproxy.yaml` 解密，
  Pi 在请求时通过 `!cat` 读取。
- 没有 Gemini（`docs/decisions.md#pi-no-gemini`）。
- 没有复制其他账户的扩展、主题或默认模型偏好。

## 新机器的认证

模型出现在 `/model` 中不代表认证已经成功。机器需要能访问 tailnet 上的服务，
并具备已经授权给 fendada 的私钥，任选一种：

- SSH 私钥：`~/.ssh/id_ed25519`；
- age 私钥：`~/.config/sops/age/keys.txt`。

私钥和所在目录应分别使用 `0600`、`0700` 权限；不要将私钥提交到仓库，
也不要为解决本机缺 key 而扩大其他账户或服务的密钥权限。
新生成的随机私钥不能解开现有密文，需要另行授权和重新加密。

放好匹配的私钥后，以 fendada 身份运行：

```sh
systemctl --user restart sops-nix.service
cd ~/.config/nix-config
home-manager switch -b backup --flake '.#fendada@7945hx-wsl'
pi --list-models
```

`systemctl --user status sops-nix.service` 可检查解密状态；不要打印解密后的 key。
Pi 已打开时用 `/model` 重新加载模型目录；新的后端模型会在目录刷新时出现。
