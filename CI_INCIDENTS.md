# CI 事故与修复日志（2026-12-13 → 2026-12-20）

本文件记录三次导致 Release 冻结或发布失败的 CI 事故：症状、根因、修复提交、
验证方式与遗留风险。所有结论都来自公开的 Actions 元数据、注解 API 与仓库源码，
不依赖本地设备复现。

| # | 日期 | 事故 | 影响面 | 结束状态 |
| --- | --- | --- | --- | --- |
| 1 | 2026-12-13 | 上游纯文档提交导致 manager 产物找不到 | GhostSam `managers` job | `auto-20261213-0945` 已发布 |
| 2 | 2026-12-17 | 上游 `#4099` 重构击穿三家 LKM 编译 | KernelSU / KernelSU-Next producer | `auto-20261217-0646` 已发布 |
| 3 | 2026-12-20 | SukiSU 上游积压 194 提交 + UAPI 6→7 | SukiSU producer + GhostSam 发布链 | `auto-20261220-1121` 已发布 |

---

## 一、事故 1：纯文档提交让 manager 配对落空（2026-12-13）

### 症状

GhostSam 的 `Auto Build GhostSam` run `#164` 在 `managers` job 的第 4 步
`Download the managers for the same APK build snapshot` 上，17 秒即失败；
手动重跑 `#165` 在完全相同的位置失败。`build` job（APK 本体）是成功的。

### 根因

`tools/fetch_managers.py` 按 `payloads.lock.json` 里的 `upstream_commit`
去官方仓库找**同源码提交**的 `Build Manager` CI 产物。

KernelSU-Next 官方 `dev` 在 12-12 推送了一个纯文档提交 `233dc619`
（`docs: document emulated soft reboot and its script stage`）。文档提交不触发
manager 工作流，因此**该提交在官方不存在对应的 manager 构建产物**。
12-13 04:40 的例行同步把 producer 追到 `233dc619`，配对从此落空。

其余三个 manager 源（tiann 官方、MapleSU、SukiSU v3.0.0）产物完好——只有 Next 这一处对不上。

### 修复

无需改代码。推进 producer 越过该提交，让其携带官方绿色 manager CI：

1. 按 KernelSU-Next producer 的 run 按钮（`32265b51`）→ run `#17` success，
   samsung 分支合并官方 `8d5f83e6`（含 `#4079` 的 kg5/kg6 CI 改造，manager CI 绿）
2. 按 GhostSam run 按钮（`cdfe2c0f`）→ run `#166` success
3. Release [`auto-20261213-0945`](https://github.com/250965249/GhostSam/releases/tag/auto-20261213-0945) 发布

### 教训

「上游以纯文档提交收尾」会让按提交号配对的链路空转，且不会自愈——它需要上游
再推一个会触发 manager CI 的提交。每天两次的例行按压正好提供了这个推力。

---

## 二、事故 2：上游 `#4099` 重构与三星 delta 的三处冲突（2026-12-17）

### 症状

`tiann/KernelSU` 于 12-15 16:20 UTC 合并 `6f02d301`
（`refactor(kernel): Separate KSU marks from TIF_SYSCALL_TRACEPOINT`）后，
自 12-16 20:40 起，KernelSU 与 KernelSU-Next 两家的 `build-lkm` 在每个 KMI 上
**3 秒内编译死亡**，同一个 job 里的其余 KMI 被 fail-fast 连坐取消。
APK 本体构建正常，失败集中在 LKM。

### 根因

`6f02d301` 同时做了三件事：删除 `ksu_set_task_tracepoint_flag()` /
`ksu_clear_task_tracepoint_flag()`、删除 `init_kretprobe()` /
`destroy_kretprobe()` / `syscall_regfunc_rp`、重写
`ksu_syscall_hook_manager_init()` 的结构（不再声明 `int ret`）。

producer 的自动同步用 `-X ours` 处理白名单内的冲突，于是**上游删掉定义、我方保留调用**：
合并成功、语义断裂、编译期才暴露。三处错误依次浮现：

| # | 文件 | 编译错误 | 修复 |
| --- | --- | --- | --- |
| 1 | `kernel/hook/tp_marker.c` | `ksu_set/clear_task_tracepoint_flag` 隐式声明 | 改用上游新 API `ksu_mark_task(t, true/false)` |
| 2 | `kernel/hook/syscall_hook_manager.c` | `use of undeclared identifier 'ret'`（RKP 回退块） | 分支内 `int ret` 自持作用域 |
| 3 | `kernel/hook/syscall_hook_manager.c` | `implicit declaration of 'init_kretprobe'` + `undeclared 'syscall_regfunc_rp'` | 移除四处旧调用，交给 `sys_enter` tracepoint 路径做 listener 跟踪 |

### 诊断手法（本次沉淀的常驻能力）

Actions 日志需要认证，公开仓库拿不到。因此给两家的 `ddk-lkm*.yml` 构建步骤加了
stderr 捕获，把编译器报错转成 `::error::` 注解——注解 API 是匿名可读的：

```bash
set +e
CONFIG_KSU=m ... CC=clang make $EXTRA_ARGS 2>/tmp/build.err >/tmp/build.out
st=$?
set -e
if [ "$st" -ne 0 ]; then
  echo "::error::make exited $st for ${{ inputs.kmi }}"
  sed -n '1,50p' /tmp/build.err | while IFS= read -r l; do
    [ -n "$l" ] && echo "::error::${{ inputs.kmi }}: $l"
  done
  exit 1
fi
```

它把「邮箱里只有一句 failure」变成可直接读到 `error: xxx.c:530` 的通道，**予以保留**。

### 修复提交

- KernelSU：`1d586c7c`（tp_marker）、`607c8f2b`（ret 作用域）、`696983ec`（移除旧 kretprobe）
- KernelSU-Next：`17beb2e0`、`4bb11740`

### 验证

KernelSU run `#28` / KernelSU-Next run `#26` 均 success；载荷 sidecar
`3.3.2-64-ga90fd2c5` 与 `3.4.2-462-g1b6184fd`，`behind_upstream=0`；
GhostSam run `#180` success，release
[`auto-20261217-0646`](https://github.com/250965249/GhostSam/releases/tag/auto-20261217-0646)
（KernelSU +13、Next +11、SukiSU +1）。

---

## 三、事故 3：SukiSU 积压 194 提交与 UAPI 6→7（2026-12-20）

### 症状

SukiSU producer 自 run `#69` 起连续红：先是合并失败、后是编译失败；
GhostSam `#189` 被硬性 stale 门禁拦下（拒绝发布落后上游的载荷），
追平载荷后 `#191` / `#192` 又卡在 `managers` 的配对校验。

### 根因（五个断点串联）

SukiSU-Nova 在 12-19 一次性推送 194 个提交（此前 `main` 停更三周），
其中包含 tiann `#4099` 的同步、UAPI 从 6 升到 7，以及重新引入
`.gitmodules` / `external/BuiltZygisk` 子模块。

| # | 断点 | 位置 | 修复 |
| --- | --- | --- | --- |
| 1 | `.gitmodules` + `external/BuiltZygisk` 为 modify/delete 冲突，且不在白名单 → 整次合并 abort，载荷落后 194 | producer `auto-sync-build.yml` | 两路径纳入 `PAYLOAD_IRRELEVANT_PREFIXES`，并扩展 modify/delete 收口：`-X ours` 无法解决时，按「我方删除」完成合并而不是 abort |
| 2 | `tp_marker.c` 仍在调已删除的 `ksu_set/clear_task_tracepoint_flag` | `kernel/hook/tp_marker.c` | 改用 `ksu_mark_task()` |
| 3 | 同文件还留着整套旧的 regcount kretprobe 层（`init_kretprobe` / `destroy_kretprobe` / `syscall_regfunc_rp`），驱动的是已删除的 `ksu_tp_marker_reg_count/inc/dec` 与 `ksu_mark_running_process_locked` | `kernel/hook/syscall_hook_manager.c` | 整层移除，listener 跟踪交给 `ksu_set_only_listener_locked` 的 `sys_enter` 路径；顺带补齐 RKP 分支的 `int ret` |
| 4 | `init_event.rs` 缺 `request_fastbootd_reboot()` 与 `refresh_susfs_auto_start_module()` 定义（合并只带进了调用点）→ `E0425` | `userspace/ksud/src/init_event.rs` | 按上游实现补齐两个函数 |
| 5 | 上游把 `KERNEL_SU_UAPI_VERSION` 升到 7，而 SukiSU-Nova **从未构建过管理器、release 里也没有管理器资产**，`v3.0.0`(UAPI 6) 是唯一可用管理器 → 配对校验 `6 != 7` 必然失败 | `tools/verify_manager_pairing.py` | 仅对 `sukisu` 放行 `manager_uapi <= kernel_uapi`（UAPI 只增不减，旧管理器可驱动新内核；反向仍拒绝），其余三个变体保持严格相等 |

### 修复提交

- SukiSU-Ultra：`7ea0f4f4`（合并策略）、`0d75e0ef`（tp_marker）、`3915c86e`（移除 regcount 层）、`66b322f5`（init_event）
- GhostSam：`694eb567`（UAPI 配对放行）

### 诊断与验证

- 先用诊断重放（复用失败 run 的 `ghostsam-app` 产物，自行 `fetch_managers`）证明
  `verify_manager_apks` 与 `verify_manager_pairing` 双双 OK——排除「管理器本身损坏」，
  把问题收敛到这唯一的 UAPI 断言上；诊断工作流用完即删。
- SukiSU run `#74` success（8 个 KMI + ksud 全过）；sidecar `35280`，
  `behind_upstream=0`，`merge_auto_resolved` 记录了 BuiltZygisk 的自动收口。
- GhostSam run `#193` success，release
  [`auto-20261220-1121`](https://github.com/250965249/GhostSam/releases/tag/auto-20261220-1121)：
  SukiSU `35071 → 35280`（**+209**）、Next `+3`、KernelSU `+3`。

---

## 四、机制变更汇总（长期生效）

| 位置 | 变更 |
| --- | --- |
| SukiSU producer `auto-sync-build.yml` | `PAYLOAD_IRRELEVANT_PREFIXES` 增加 `external/BuiltZygisk`、`.gitmodules`；modify/delete 冲突按我方删除收口 |
| SukiSU producer `kernel/hook/syscall_hook_manager.c` | 移除 regcount kretprobe 层 |
| KernelSU / Next / SukiSU `ddk-lkm*.yml`、SukiSU `ksud.yml` | 构建失败把编译器/cargo 报错转成 `::error::` 注解（常驻诊断通道） |
| GhostSam `tools/verify_manager_pairing.py` | `sukisu` 变体允许 `manager_uapi <= kernel_uapi`；其余变体不变 |
| GhostSam `trigger-producers.yml` | 降级为 `workflow_dispatch` 手动备胎（无 `PRODUCER_TOKEN` 也能手动跑） |
| 外部调度 | producer 的自动按压由本地 DSH 定时器承担（每日 04:40 / 12:40 Asia/Shanghai），GitHub 侧三个 cron 槽保留为冗余 |

---

## 五、遗留风险

1. **SukiSU 内核 UAPI 7 与唯一管理器 v3.0.0(UAPI 6) 不同步。** 管理器可正常管理，
   但用不了上游新增的 UAPI 7 能力。彻底对齐需要上游发布 uapi 7 的管理器，或在本仓库
   侧自建一条 SukiSU 管理器构建。
2. **内核 `KSU_VERSION` 与 ksud `version_code` 的计数源不同。** `kernel/Kbuild`
   取 `main` 主干计数（在 SukiSU fork 上表现为 34908），`userspace/ksud/build.rs`
   取检出分支计数（35071），差值恒为 samsung delta 的提交数（163）。二者不是同一组件，
   属设计差异而非故障；如需统一，须修改 `kernel/Kbuild` 的计数源。
3. **MapleSU 变体长期停更**（>20 天，`behind_upstream` 未追），release notes 会持续
   标记 stale。
