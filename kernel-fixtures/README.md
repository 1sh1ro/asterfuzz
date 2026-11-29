# fault_models/ 目录的接线说明（cherry-pick 到 asterinas 时应用）

本目录在 asterfuzz 仓库 `kernel-fixtures/fault_models/`，原样拷到：

    asterinas/test/initramfs/src/regression/fs/fault_models/

然后两处登记（与 fs/ 下其他主题目录一致）：

1. `fs/Makefile` 的 `SUBDIRS` 加一行：

       fault_models \

2. `fs/run_test.sh` 末尾加（crafted_state 需要那张物化镜像，先只登记三个）：

       ./fault_models/identity
       ./fault_models/late_error
       ./fault_models/bounds

`crafted_state.c` 需要构建期物化的畸形盘（mke2fs + debugfs写 links_count=0），
作为独立一块盘接给 guest；它在 asterfuzz 侧已验证（debugfs sif 一条命令生效），
接线方式同 `shared_block_device.c` 的 BLOCK_VDC_EXT2。

## 验证记录

- 四个 .c 用 asterinas 的 common/Makefile（gcc -Wall -Werror）编译全绿；
- host Linux 基线（真实 ext2 镜像 loop 挂载，root 身份）跑 identity/late_error/bounds
  全绿（对 Linux 应通过的行为全部通过）；
- guest 侧语义由 asterfuzz canary 的等价 case 实测背书：
  chown:0:1 / fallocate:0:95 / setxattr:95:2 / GPT panic 分别 8-17s 复现；
- 测试逻辑在 host 上验证过才进 guest 侧，避免"测试写错"与"内核 bug"混淆。

## 4 个测试与缺陷模式的对应

| 文件 | 模式 | 钉住的最基础行为 |
|---|---|---|
| identity.c | 身份/能力检查 | 非 root 对他人文件 chown/chmod/utimensat → EPERM；mode-0 拒绝访问 |
| late_error.c | 拒绝太晚 | 超块 xattr 必须在调用点失败（ENOSPC），不能拖到 umount |
| crafted_state.c | 畸形状态 panic | root inode links_count=0 → mount 返回错误而非 panic |
| bounds.c | 算术边界 | 2^62 ftruncate → EFBIG，不回绕成小值 |
