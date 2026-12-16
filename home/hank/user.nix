{
  users.hank = {
    tier = "dev";
    tailscaleLogins = ["hankchogan@gmail.com"];
    # sops key 所在的机器不在 registry 里。
    ageKeys = {
      "1" = "age1zzwv2edh2ssz7xpmpcqr73rkh79j4mwjy50ap8dvm4c64ksmspxsz7mnat";
      "2" = "age175594x5r5ngze8rs5n2ga0976e0flh0xq2aqjq3xaldr28e703sqlcy9n6";
      "3" = "age1f0ch7vfsqs3u5c4mzqs4m228wge5vulz0s0yj30gkapk7nlk3g2s43x42l";
    };
  };
}
