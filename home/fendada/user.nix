{config, ...}: {
  users.fendada.ageKeys.personal = "age1ctfjwk8fkfuxq9rrsuenmqtx8l3jx5rt4hujvh525pgruxs69fls4qtj7z"; # 1823215739@qq.com

  # macbook-pro-3 的账号名；与 WSL 使用同一份 dev-tier home 配置和 age key。
  users.a123456 = {
    tier = "dev";
    dir = ./.;
    ageKeys.personal = config.users.fendada.ageKeys.personal;
  };
}
