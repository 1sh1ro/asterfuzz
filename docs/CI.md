# CI

| 层 | 触发 | 执行 | 用途 |
|---|---|---|---|
| L0 | push / PR | 托管与自托管 | 离线回归、知识库校验、真实 guest 冒烟 |
| L1 | main push / 手动 | 自托管，60 分钟 | 回放 canary 并与已知签名比较 |
| L2 | 每天 18:10 UTC / 手动 | 自托管，运行任务 6 小时上限 | 继承语料执行引擎、蒸馏、准备草稿 |
| L3 | 周六 20:30 UTC / 手动 | 自托管，运行任务 12 小时上限 | 校验新种子、执行引擎和 canary |

L0 的自托管任务、L1 和 L3 使用 `asterfuzz-boot` 并发组。
L2 使用独立的 `asterfuzz-nightly`，因此可以与该组重叠。运行隔离需要核对
镜像、monitor、输出目录等可写资源的实际路径。
[L0](../.github/workflows/l0.yml) · [L1](../.github/workflows/l1.yml) ·
[L2](../.github/workflows/l2-nightly.yml) · [L3](../.github/workflows/l3-weekly.yml)

## L0 离线回归与冒烟

托管任务运行 Python 测试，校验 canary 的可重复生成，并检查选择器、算子表和
diff 路由。自托管的 `kb-drift` 对已部署的内核树核对知识库，
`boot-smoke` 启动一次 guest 并上传串口日志。
[L0 workflow](../.github/workflows/l0.yml)

## L1 差分 canary

`canary/manifest.json` 当前有 33 个程序用例与 7 个镜像用例。存在额外的镜像留存
清单时，canary 也会载入其中的用例。L1 可按内核改动路径选择用例，然后校验种子镜像
并回放。报告中的 `known` 表示已知签名再次出现，`new` 表示新签名，
`vanished` 表示已选用例中未观测到的基线签名。一次消失也可能源于判据未生效，
需要结合用例和证据判断。`harness_errors` 记录执行基础设施失败。
普通 canary 程序走 L1/L2。带配对程序的留存镜像可调用完整 oracle 入口，
严格比较关闭，默认清理也会影响轮后镜像的可用性。[留存判定](IMAGE_RETENTION.md)
[Canary 实现](../tools/canary.py) · [L1 workflow](../.github/workflows/l1.yml)

## L2 每夜

Nightly 用自托管机上的已部署引擎执行用例，并尝试蒸馏输出队列。
Nightly 和 weekly 共用 `/home/ubuntu/asterafl/target/release/asterafl`。更新工作流时，
自托管机上也要部署支持 `-workdir` 和 `-repo` 的引擎版本。
Canary 的 `--only` 只筛选已载入清单的用例 ID。当前 workflow 把队列文件名传给
这个参数，队列程序未加入 canary 清单。因此回放步骤无法保证逐条评估新队列。
[当前 nightly](../.github/workflows/l2-nightly.yml) ·
[Canary 选择逻辑](../tools/canary.py)

## L3 每周

Weekly 重新构造两份种子镜像并比较哈希。Canary 显式使用新种子，执行的是
仓库清单中的用例。引擎的 `-seedimg` 指向自托管机上的 `seed_ext2.img`，
canary 也独立选取用例。解读两段报告时需要区分各自的输入。
[当前 weekly](../.github/workflows/l3-weekly.yml)

Nightly 与 weekly 读取 canary 报告的 `new` 生成 Markdown 草稿。草稿记录待复核的
签名，签名本身不足以确认内核缺陷。[草稿工具](../tools/draft_issues.py)
