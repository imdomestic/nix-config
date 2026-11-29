{
  directory = "/var/lib/seraph-llm/models";
  models = {
    qwen35-9b-nvfp4 = {
      name = "Qwen3.5 9B NVFP4 · seraph";
      file = "Qwen3.5-9B-Uncensored-HauhauCS-Aggressive-MTP-GGUF-NVFP4.gguf";
      sha256 = "aadce042d53d02cf828c5eb3883b69deecacfabd88718bffd8da9b7dd7954a88";
      mmproj = "mmproj-Qwen3.5-9B-Uncensored-HauhauCS-Aggressive-BF16.gguf";
      mmprojSha256 = "05f662501f8bd45607b079723a3e238a4e888fd085a10a53f4057a0e250f6934";
      mtp = "inline";
      chatTemplate = "qwen35";
      port = 8102;
      context = 65536;
      output = 16384;
      defaultParams = {};
    };
    qwen38-9b-slerp = {
      name = "Qwen3.8 9B SLERP Q6_K · seraph";
      file = "Qwen3.8-9B-Distill-SLERP-F451-Pro-Writer-Uncensored-Q6_K-no-mtp.gguf";
      sha256 = "c475070bf44cc02a6491d7d53b10185ebdd94cdb67380ba30ca267d3105db27c";
      mmproj = "mmproj-Qwen3.8-9B-Distill-SLERP-F451-Pro-Writer-Uncensored-f16.gguf";
      mmprojSha256 = "b77ecf23016ac996a1c9887066ec7dd99ed847feddcda9c08b95a8e19ee2c268";
      mtp = null;
      chatTemplate = "qwen35";
      port = 8103;
      context = 49152;
      output = 16384;
      defaultParams = {
        temperature = 1.0;
        top_p = 0.95;
        top_k = 20;
      };
    };
    gemma4-12b = {
      name = "Gemma 4 12B QAT Q4_K_M · seraph";
      file = "Gemma4-12B-QAT-Uncensored-HauhauCS-Balanced-Q4_K_M.gguf";
      sha256 = "59656d7494d6376ca97e9e20b64ea2e16cd97f12ec6d47bfccba91cb785b5134";
      mmproj = "mmproj-Gemma4-12B-QAT-Uncensored-HauhauCS-Balanced-BF16.gguf";
      mmprojSha256 = "b59e815479b7e5f0665bd29e6784c104a368092bcbc63120148c606f9276ab8e";
      mtp = "mtp-gemma-4-12B-it.gguf";
      mtpSha256 = "c50c91c35f04903815b2e8930cbb8c8c5bee0e1aa00748c30a7b8ff05d2310b4";
      chatTemplate = null;
      port = 8104;
      context = 49152;
      output = 16384;
      defaultParams = {
        temperature = 0.6;
        top_p = 0.9;
        top_k = 64;
      };
    };
  };
}
