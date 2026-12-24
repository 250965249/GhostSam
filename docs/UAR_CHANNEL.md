# UAR 提权通道（CVE-2026-143204）

> 状态：**SM-S9380 One UI 8.5 / One UI 9 UMH 路径均已真机验证；App 本地无
> ADB runner 已接入；SM-S948U1 仍为静态定标**。2026-12-22 已从
> `S9380ZCUFDZL4` AP 独立重算 Boot/BTF/kallsyms，profile 与仓库版本逐字节一致；
> 修复 App 域 16K flush guard 的 pre-go 扰动后，连续 3 个干净 boot 的
> App-local SukiSU-Nova 整链均成功，耗时 `30.3s / 43.8s / 48.4s`。
> UAR 已开放 KernelSU-Next 供用户侧真机测试，SukiSU-Nova 已完成 One UI 9
> 真机 late-load，MapleSU 仍关闭（见「验证记录」与「限制与风险」）。

## 1. 通道概述

CVE-2026-143204 是 TCP 套接字在 listener / connected 角色之间转换时，请求子
socket 浅拷贝父 socket 的 OOO（out-of-order）RB 树，随后子 socket 清理释放
父 socket 仍引用的 `sk_buff` 所造成的 UAF（"Use-After-Rebirth"）。上游修复为
`8cc3aef0cb19`（2026-09-08），未合入修复的 5.10 / 6.12 等内核均可触发。

本通道是 GhostSam 在原有 Ghostlock / dirtyfrag 之外的第三条 payload 方案：

- **s26**（KMI `android16-6.12`）与 **zf8**（KMI `android16-6.12`）的
  `preload.so` 内嵌 UAR 链（`exploit/src/chains/uar/`）。
- **s9380**（Galaxy S25 Ultra / SM-S9380 / `pa3q`，KMI `android15-6.6`，新增
  series）：仅接入 UAR 链，没有 Ghostlock / dirtyfrag 机型表；未设置
  `GHOSTSAM_CHAIN=uar` 时直接返回 unsupported。
- **s22**（`android12-5.10`）v1 未接入 5.10 UAR 链：设置 `GHOSTSAM_CHAIN=uar`
  时直接返回 `RC_UNSUPPORTED`，不触碰内核。
- 链逻辑移植自公开的 6.12 实现
  [AwesomeHyper/CVE-2026-143204](https://github.com/AwesomeHyper/CVE-2026-143204)
  （GPL-2.0-only，见 `NOTICE`）。已移除其中面向 vivo 的 `hooks_defend` /
  `module_notify_list` / kprobe / 私有 mount namespace / 指定管理器的 `libksud.so`
  终局，改为复用 GhostSam 自己的 `su_daemon` + `ksud` late-load 流程。

## 2. 支持的机型与 profile

UAR 链**优先精确匹配 `uname -r`**；没有精确项时，会在同机型、同内核
`major.minor` 且同 Android KMI 的内置 profile 中选择 patch 版本距离最近的
一项做兼容尝试（距离相同优先 `verified`，再按 release 字符串确定性选取）。
兼容命中日志明确打印 `match=compat`，并把 `verified` 降为 `0`，不会冒充已在
新内核验证。跨机型、跨 Android KMI 或 release 格式无法判断兼容性时仍
fail-closed，不发起任何内核写。

当前随仓库内置的 profile：

| 文件 | 机型 / 固件 | 内核 release | `verified` |
| --- | --- | --- | --- |
| `exploit/profiles/uar/s26/s948u1-s948usqu6zzku-6.12.69.json` | SM-S948U1（S26 Ultra）· `S948USQU6ZZKU`（One UI 9.5 beta） | `6.12.69-android16-6-p964381c-abogkiS948USQU6ZZKU-4k` | `0` |
| `exploit/profiles/uar/s9380/s9380-fdzl4-6.6.127.json` | SM-S9380（S25 Ultra）· `S9380ZCUFDZL4`（One UI 9） | `6.6.127-android15-8-pf6bcb69-abogkiS9380ZCUFDZL4-4k` | `1` |
| `exploit/profiles/uar/s9380/s9380-zh1-6.6.98.json` | SM-S9380（S25 Ultra）· `S9380ZCSDCZH1`（One UI 8.5） | `6.6.98-android15-8-p5a696e2-abogkiS9380ZCSDCZH1-4k` | `1` |

每个 profile 均由对应 build 的真实 `boot.img` 解出的 kernel：BTF 取结构偏移，
kallsyms 取符号；`verified=1` 只表示该精确 release 已完成对应链路的真机验证。
s9380 的 6.6.98 与 6.6.127 具有相同 BTF 结构偏移（例如
`tcp_sock.out_of_order_queue` 0x858、`sk_omem_alloc` 0x148、
`sk_buff_fclones` skb2 0xf0 / fclone_ref 0x1e0），但 6.6.127 的内核符号
地址全部重新定标；全部字段由 profile 携带，链逻辑不含硬编码结构偏移。

SM-S9380 当前使用 `umh-61821`：

1. Stage A 用 `vmsplice(SPLICE_F_GIFT)` 建立 UAR reclaim，并获得 KASLR 泄露；
2. Stage B 只写 `selinux_state.permissive`；
3. Stage C 将
   `sock_wfree -> sock_def_wakeup -> aio_poll_wake -> queue_work_on ->
   call_usermodehelper_exec_work -> kernel_execve` 接到伪造 work 上，以 init
   凭据启动 root helper。

这条路径不写已提交的 `cred`，因此不会触发三星 KDP 对 `cred_jar_ro` 的写保护
panic；它沿用 `su_daemon`。UAR 当前开放默认 KernelSU、KernelSU-Next 与
SukiSU-Nova 的 late-load；SukiSU-Nova 已在 One UI 9 真机由 UAR 启动并完成
`35198 / UAPI 7` 驱动校验，Next 仍用于用户侧真机测试。MapleSU 仍由
`KSU_UAR_ALLOW_MAPLESU = 0` fail-closed。

> 其他 S26 / S26+ / S26 Ultra / Z Fold8 固件、其他 S25 Ultra 固件（如
> `S9380ZCSDCZI1`）以及 S22 全系，在补齐对应内核镜像并生成 profile 之前都会
> 返回 "no profile for kernel ...; channel unsupported"。

### 生成新 profile

```bash
# kallsyms 文本：name addr 每行一条（可由真机 root `cat /proc/kallsyms`，或用
# 对应内核镜像的 kallsyms 提取工具得到）
python3 tools/uar_profile.py \
  --kernel   boot.img            # Android boot v3/v4，或已解出的原始 kernel Image
  --kallsyms kallsyms.txt \
  --series   s26 \
  --build    S948USQU6ZZKU \
  --label    "SM-S948U1 CP4A.261205.008 6.12.69" \
  --out      exploit/profiles/uar/s26/<id>.json

# 重新生成编译用 C 表（内嵌到 preload.so）
python3 tools/uar_profiles_to_c.py
python3 tools/uar_profiles_to_c.py --check     # CI / 提交前校验是否过期

# 重建 payload 并更新 App 资产
cd exploit && make s26 zf8 s9380
cp build/s26/bin/preload.so ../app/app/src/main/assets/payloads/s26/preload.so
cp build/s26/embed/su_daemon_aarch64_pie ../app/app/src/main/assets/payloads/s26/su_daemon
cp build/zf8/bin/preload.so ../app/app/src/main/assets/payloads/zf8/preload.so
cp build/zf8/bin/su_daemon ../app/app/src/main/assets/payloads/zf8/su_daemon
cp build/s9380/bin/preload.so ../app/app/src/main/assets/payloads/s9380/preload.so
cp build/s9380/bin/su_daemon ../app/app/src/main/assets/payloads/s9380/su_daemon
```

`tools/uar_profile.py` 会自动解析内核内嵌 BTF 取得全部结构偏移，并从 kallsyms
中查 `anon_pipe_buf_ops`、`sock_ofree`、`selinux_state` 等符号（缺失或地址越界
直接拒绝生成）。默认 `verified=0`；只有精确 release 真机跑通后才建议手工改为
`1`（该字段目前仅用于日志展示）。兼容回退命中会在运行时再次清零。

精确固件若已完成真机 Stage A 时序验证，可用
`--fast-stage-a-map 0 --fast-stage-a-spec 0 --fast-stage-a-attempts 32` 把两组
命中配置作为优先尝试；S9380 当前 `spec=0/1` 分别对应
`payload=32768 / delay=32 / storm=64`（日志主导形状）与
`payload=32768 / delay=24 / storm=40`，
每个 profile 周期执行 32 次，当前 runner 连续执行 6 个周期（共 192 次）以覆盖
单次 32 轮 miss 的竞态尾部，并把 fast 阶段的 `usable` 统计计入映射选择；仍 miss
才打印 `FAST_STAGE_A_MISS` 并继续通用扫描。通用扫描仍受全局 deadline、port
slot 与 hazardous 状态保护。三个字段省略时默认均为 `0`，即关闭快速路径。
Stage B/C 还可通过 `--fast-stage-b-spec`、
`--fast-stage-c-spec`、`--fast-write-attempts` 优先尝试已验证的写时序；S9380
当前使用 `0 / 0 / 32`。Stage B/C 的总尝试上限为 64；`fast_write_attempts=32`
乘 3 个固定周期后覆盖完整 64 次预算。固定候选按“实际执行到的固定尝试次数”
轮转，因此加入新候选或跳过 `preferred` 轮次后不会漏掉数组首项；S9380 的
Stage B/C 候选池分别覆盖 6 / 4 项，包含真机命中的
`32768 / 50 / qlag=1000 / storm=80`。Stage C 在代码路径上强制所有候选
（包括 `preferred` 与通用回退）使用 `lead=0`，不再只依赖 profile 约定。

快速池不是等权轮转，而是加权轮转（`fast_pool_spec_index()`）：
Stage A 使用 `FAST_LEAD_WEIGHT=4`，`lead=1`，storm64 占 3/4；
Stage B/C 使用 `FAST_POOL_WEIGHT=8`，`lead=2`，两个 storm80 项合计占 7/8
并在其中轮询，每 8 次才走一次池尾，池尾与旧形状仍保持可达。
依据为 2026-12-23 的 6 份 S9380 失败日志与 2026-12-24 的 2 份成功日志统计：
Stage A storm64 形状 75 次尝试产生 7 次 root gate（5 次 leak 成功），
storm40 形状 76 次尝试只有 1 次 root gate（1 次 leak 成功）；Stage B
storm80 的 16 次 usable gate 产生 7 次 root gate、storm40 的 35 次 0 次；
Stage C storm80 的 7 次 2 次 root gate、storm40 的 7 次 0 次。
新增两份成功日志中 Stage B/C 的池尾 storm40 仍未产生 root gate，因此把
Stage B/C 的池尾频率从 1/4 降到 1/8；Stage A 保持 3:1 不变。

Stage B/C 的 `decoy_arm_l()` 若未能对全部 decoy 对（默认 8192）发出 `L`
（`ds != decoys->count`），现在直接 `goto decoy_incomplete` 放弃 victim，
不再先关闭 old/q 进入高危窗口后才由 `decoy_fire_b()` 判定 incomplete。

Stage B/C 已移植 upstream decoy OOO 安全机制：purge 前用合法单节点 OOO skb
填满剩余 fclone 槽，miss 时由 decoy 承受 purge，再按 enforce 副作用 /
daemon socket 判定 `SAFE_MISS`，把危险描述符转交 keeper 并重试。危险 fd 的
描述符分摊到由 6 个 keeper 进程组成的池；预算按进程实际 `RLIMIT_NOFILE`
计算，S9380 App 域实测为 `524288/524288`。decoy 准备阶段仍有已记录的
500ms 建连超时；池不完整时现在 fail-closed（`DECOY_SHORTFALL`），见
「限制与风险」。

guard 对（`flush_pool` 16384 对、每轮 Stage B/C 1648 对、`prime_stage`
1648 对）的 `socket()/connect()/accept4()` 建立已改为 8 线程并行
（`guard_establish_all()`，每 worker 独立 loopback listener 以保持 tx/rx
配对不变量，worker 分散到允许 CPU；真正决定 kmalloc-512 归属的 1 字节
arm/drain 仍按原 CPU 绑定执行）。`sb_log()` 不再每行 `fsync(1)`。

未连接的 32768 个 spray socket 在 Stage B/C 的安全 miss 之间复用
（`stage_b_acquire_spray_cache()`）：只有某个 socket 已执行
`apply_rthdr()` 或本轮进入成功触发路径后，池才会被消费/关闭；普通
`run_race` miss 不再重复执行 32768 次 `socket()` 与 `close()`。每次 try
额外输出 `SB PHASES`（rearm/alloc/guards/topup/pre_race）和
`SB TRY_TOTAL`，用于定位剩余耗时；不改动 root gate、decoy 或 topup 判定。

### 验证记录

#### 2026-12-24 build 83/84 失败复盘与 old_cpu decoy 修复

build 83 三次测试（`230401 / 230529 / 230656.log`）全部是在 Stage B
hazardous 路径失败：

- 230401：`DECOY_FIRE sent=6144/6144 ooo=6144 incomplete=0` 后进入
  `SB STEP spray_rest`，立即中断；
- 230529：focus CPU3 发完 5376 个 B、非 focus CPU0/1/2 各发 96 个 B 后中断；
- 230656：CPU0–4 各发 96 个 B 后中断。

两条直接原因：

1. `decoy_fire_b()` 给每个非 focus CPU 只有 96 个 B，低于 per-CPU
   `cpu_partial` 4×32 的上限（含 active 约 160）；focus 的 5376 个 B 又
   可能覆盖不了多次失败尝试累积的空闲 fclone 槽。
2. 4 个 reclaim CPU 的映射为 `cpus[0..3] = {q_cpu, v_cpu, morph_cpu,
   old_cpu}`（日志中为 `{3,2,1,0}`），victim 的 stale fclone 槽位经跨 CPU
   request-child purge 挂在 **old_cpu=0** 的 cpu_partial 上。原
   `decoy_arm_l()` 只排除 `cpus[0]`（q_cpu），root 后仍在 CPU0 上执行约
   1171 次 `L` 分配；`L` 被接收端 BPF 丢弃，一旦它抢先占用 stale 槽位，
   该对象就不是合法 OOO 节点，之后再多 `B` 也无法补救。

build 84 先只修了第 1 条（8192 对、非 focus 192、focus 6848，并按非 focus
优先顺序发送、补 `DECOY_B_BEGIN/DONE` 与 `spray_rest` 逐 CPU 进度）。真机
`ghostsam-20261224-231852.log` 显示 Stage B 首次完整通过：`DECOY_ARM_L
sent=8192/8192`、`DECOY_FIRE sent=8192/8192 ooo=8192`、`spray_rest` 的 CPU2/1/0
全部完成、`SB STEP purge` 与 `SB write triggered`、`write ok`。但随后 Stage C
复用同一 hazardous 路径时，在 `SB STEP spray_rest_cpu cpu=0`（old_cpu）中断，
boot_id 改变并确认重启，直接证实第 2 条。

build 85 修复：

- `decoy_arm_l()` 在 post-root 路径同时排除 q_cpu 与 old_cpu，`L` 不再分配
  到 old_cpu 的 stale 槽位；
- root 后、`close_old/close_q` 与 guard/spray 之前，先在 old_cpu 用
  `decoy_fire_b_early()` 发 1024 个 B，把 old_cpu 的 stale 槽位尽早变成
  合法单节点 OOO decoy；剩余 7168 个再按 old_cpu 192、其余非 focus 各 192、
  focus 5824 分配；
- `decoy_fire_b()` 返回值累计早发与后发的总和，`ooo` 仍对全部 8192 对复核，
  任一不完整立即 `DECOY_INCOMPLETE`，不 purge。

#### 2026-12-25 flush 池生命周期与单 q_cpu spray 修复

00:36:01 与 00:28:43 两次失败都停在 hazardous 路径的
`SB STEP spray_rest_cpu cpu=0`（old_cpu）：`DECOY_FIRE sent=8192/8192
ooo=8192` 已完整，但随后在 old_cpu 上 spray 时内核崩溃重启。对照上游
2.1.32/2.1.33 同类实机 panic 复盘，确认两处根因：

1. 旧实现每轮 `flush_pool_rearm_hook()` 在 q_cpu drain + rearm 全部 16384 对，
   hazardous 路径的 `flush_pool_disarm()` 又在 reclaim 前于 q_cpu drain
   全部 16384 对，把数百个 order-2 fclone / order-3 skb-head slab 页灌进
   q_cpu PCP 并冲过 high，stale 页在 spray 前被 bulk-drain 到 buddy。
2. 4 个 reclaim CPU 各喷 8192 个 txoptions（32768 个）既让每个 hazard 多出
   3 个 CPU 的 setsockopt 时间，也把 stage 结束时的 `kfree_rcu(txopt)` 批量
   释放放大 4 倍。

本次修改（`stageb_umh.inc`）：

- 删除 `flush_pool_disarm()`；flush pool 在 hazard 与 safe-miss 路径保持
  armed，不再于 reclaim 前全量 drain。
- `flush_pool_rearm_hook()` 改为先在非 reclaim 的 cleanup CPU 上 drain 上一轮
  的旧池，再回 q_cpu 重新 arm（上游 2.1.32）；不再在 q_cpu 上排空旧池。
- `SPRAY_CPU_COUNT=1`，`SPRAY_TOTAL=8192`：只保留 q_cpu 的 kmalloc-512 主
  spray；old_cpu 等非 focus CPU 由 `decoy_arm_l` 排除 + `decoy_fire_b_early`
  1024 + `decoy_fire_b` 192 的 decoy B 覆盖，删除 `spray_rest` 逐 CPU 循环
  （上游 2.1.33）。
- 8192 个 txopt 的 keeper retire 逻辑保留，但规模随 `SPRAY_TOTAL` 降为 8192。

#### 2026-12-25 四次真机（3 成功 1 失败）复盘与第二轮优化

- `00:43:22` 成功 17.4s：Stage A 7 次、B 13 次、C 4 次；
- `00:44:56` 成功 13.5s：Stage A 24 次、B 5 次、C 1 次；
- `00:46:13` 失败 37.5s：Stage A 55 次、B 28 次、C 8 次；Stage B try 12
  的 hazardous purge `write triggered` 但读回未生效（`STAGEB_SAFE_MISS`），
  随后重建 decoy 池；Stage C 第 8 次第三次 hazard 在 `DECOY_B_DONE
  cpu=3` 之后中断（`DECOY_FIRE` 摘要行已丢失，panic 发生在 decoy 验证
  或 purge 附近）；
- `00:47:53` 成功 19.5s：Stage A 21 次、B 16 次、C 1 次。

耗时分布：`FLUSH_REARM` 每轮 233–369 ms，17 次尝试累计 4.4 s（25%），
36 次尝试累计 11.9 s（32%）。失败日志的 SAFE_MISS 路径把整个 8192 对
decoy 池 `decoy_park()` 进 keeper（16384 fd 常驻），之后所有尝试都带着
8192 条未确认 L 的重传队列和 8192 个常驻 OOO skb。

第二轮修改：

- `stageb_umh.inc`：flush 池改为持久 armed，仅每 4 轮做一次全量 sweep
  （cleanup CPU drain → q_cpu arm），其余每轮只 drain+rearm 前 256 对
  topup（上游 2.1.31/2.1.34 的 clean-fill 设计）；日志 `FLUSH_REARM
  ... sweep=0/1` 可区分。
- `uar_umh.c`：SAFE_MISS 后改用 `decoy_dispose_after_purge()`，只 park
  `rmem==0` 的消耗对，其余完整对 abortive close（上游 2.1.28），不再把
  整池常驻 keeper；Stage B/C 两处 SAFE_MISS 均生效。
- `tools/uar_apk_payload_test.ps1`：从 `build.ninja` 解析本次 ninja 的
  精确 gsuar 产物，拒绝比 `exploit/` 源码旧的二进制；APK 打包后与签名
  后均校验内嵌 `lib/arm64-v8a/libgsuar.so` 的 SHA-256 与编译产物一致；
  模板 APK 比 `app/app/src/main` 源码旧时默认拒绝打包。

#### 2026-12-25 第三轮四次真机（3 成功 1 失败）与 Stage C PCP 修复

- `00:57:14` 成功 13.4s：A 5 / B 9 / C 2；
- `00:58:36` 成功 11.7s：A 27 / B 1 / C 2；
- `00:59:48` 成功 29.6s：A 68 / B 26 / C 7；
- `01:01:31` 失败 22.9s：A 30 / B 26 / C 8，Stage B hazard 正常 `write ok`，
  Stage C 第 8 次 hazard（`payload=1 delay=50 qlag=2000`）在
  `DECOY_B_PROGRESS cpu=3 attempted=3072/5824` 处中断（之后 150ms 的
  `DECOY_FIRE`/purge 行丢失在 RunLogSink 缓冲里，panic 落在 decoy fire
  到 victim purge 之间）。

rearm 实测：topup 轮 3–11ms（平均 4.4ms，59 次共 0.26s），全量 sweep 轮
256–379ms（平均 309ms，22 次共 6.79s）。相比每轮全量 drain+rearm（约 60 次
×260ms≈15.3s）节省约 8.3s。四次共 16 次 hazard：Stage B 8/8 正常；Stage C
6/8 正常，两次失败均在 Stage C 第 8 次尝试，且都已 `DECOY_FIRE` 完整/接近
完成——与上游 2.1.35/2.1.39 的 Stage C victim purge panic（pcp->count 接近
high，stale order-2 fclone 页被 bulk-drain 到 buddy，kmalloc-512 spray 拿不到）
一致。

本次修改（`stageb_umh.inc`，对齐上游 2.1.39 `pcp_prep_qcpu`）：

- 在 `reclaim_reserved_guards()` 之后、`drain_range_rev(PRE_GUARD_COUNT,
  GUARD_COUNT)` 与 `spray_q` 之前，在 q_cpu 调用 `sb_pcp_prep_qcpu()`：
  fault 64 MiB 匿名 MOVABLE 页（`GHOSTSAM_UAR_PCP_PREP_MB` 可调，0 关闭），
  把 q_cpu 的 pcp->count 压低，随后 640 个 guard drain 释放的 order-2
  fclone/skb-head 页留在 q_cpu PCP 头部供 kmalloc-512 spray 回收，而非触发
  bulk drain 合并到 buddy。
- 映射每次复用，fault 前 `MADV_DONTNEED`（用 `g_sb_pcp_faulted` 避免未 fault
  时空遍历）；`stage_b_pin_cleanup()` 统一 release，安全 miss 路径不付代价。
- 日志新增 `SB PCP_PREP mb=64 ms=...`。

同时把 `run_race()` 的 victim `SO_MEMINFO` 轮询恢复为 5 ms：build 76/79/80
的 131 次 gate 与 build 83 的 72 次 gate 中，所有 root gate 首次采样即
`rmem=0`，50 ms 窗口没有带来任何一次晚转，却让每次 `rmem=1088` 的 Stage A
gate 多耗约 45 ms（单轮约 1 秒）。并新增 `SB HAZARD_TIMING`
（race/tail_arm/decoy_arm/to_close）、`SB DECOY_B_TIMING`、
`DECOY_EARLY_B`、`DECOY_B_PROGRESS` 与 `spray_rest_done` 日志。

#### 2026-12-25 第四轮四次真机（2 成功 2 失败）与瓶颈评估

- `01:06:05` 成功 12.7s：A 2 / B 7 / C 5，2 次 hazard（Stage B 1 + Stage C 1）均存活；
- `01:07:21` 失败 14.1s：A 6 / B 12 / C 1，Stage B hazard 正常 `write ok`，
  Stage C `C-try 1`（`payload=32768 delay=50 qlag=1000`）在
  `DECOY_B_PROGRESS cpu=3 attempted=4608/5824` 之后中断；
- `01:08:32` 成功 12.2s：A 20 / B 1 / C 3，2 次 hazard 均存活；
- `01:10:16` 失败 26.6s：A 39 / B 45 / C 0，Stage B 第 45 次尝试
  （`payload=1 delay=50 qlag=2000`，本局唯一 hazard）同样在
  `DECOY_B_PROGRESS cpu=3 attempted=4608/5824` 之后中断。

失败位置已经收敛。近三轮（00:43 起）12 次运行共进入 23 次 hazard
（Stage B 12 次、Stage C 11 次）：Stage B 死亡 1/12，Stage C 死亡 3/11，
4 次死亡全部发生在 hazard 内，且全部在 `decoy_fire_b` 的 focus q_cpu 切片
末尾（`004613` 3rd hazard、`010131` 2nd hazard、`010721` 2nd hazard、
`011016` 1st hazard）。`DECOY_B_PROGRESS` 行由 100 ms 日志泵落盘，成功日志中
进度 4608 到最后 `STAGE_C_TRIGGERED` 仅约 40–60 ms，因此实际死亡点只可
定位到“进度 4608 之后 → 剩余 1216 次 send → `DECOY_FIRE` → purge”这一
窗口，不能精确到某一次 send；但窗口外的 Stage A、rearm/sweep、guard 建立、
`spray_rest`、cleanup CPU spray 已不再出现在任何一次失败中。

`SB PCP_PREP mb=64` 四次都正常执行（14–21 ms），成功与失败都有，未区分
结果，效果未获证实，也没有有害证据。成功与失败的 hazard 参数没有区分：
成功 `010605` 的 C-try 5 与失败 `010721` 的 C-try 1 同为
`payload=32768 delay=50 qlag=1000`；`payload=1 qlag=2000` 在本轮 Stage B
失败一次、此前 Stage C 失败两次，但样本不足以支撑调参。

速度：成功 12.2–12.7 s。每次尝试 `guards` 156–227 ms，每 4 次 rearm 一次
全量 sweep 250–323 ms；26.6 s 失败轮 45 次尝试里 `guards` 累计 8.82 s、
12 次 sweep 累计 3.87 s 是主要开销。但 44 个 `rc=0` 尝试全部未进入 hazard，
只耗时不增加风险；耗时方差主要来自 Stage A 命中次数与门控 miss 次数。

判定：参数级调优（权重、flush、qlag、PCP_PREP）收益已进入噪声区。hazard
存活率约 83%，一局需要连续通过 Stage B 与 Stage C 两个 hazard，对应单局
约 67%，与近三轮 8/12 相符；瓶颈是 hazard 窗口本身，而不是尝试次数或
rearm。下一步若要突破需换机制：上游 2.1.41 的 `anon_fake_spray`（128 MiB
MOVABLE 匿名页、每 4 KiB 8 个 fake fclone 槽）、order-2 free_count 预热
（512/16 MiB）与 1024 donor drain 尚未移植，针对的正是这个窗口。

#### 2026-12-25 上游 2.1.41 移植与二十轮真机评估

面向发布的中文摘要见
[`UAR_OPTIMIZATION_2026-12-25.md`](UAR_OPTIMIZATION_2026-12-25.md)。

按上游 2.1.41 补齐 hazard 窗口内的三条机制，改动集中在
`stageb_umh.inc`：

- **SB PRIME**：默认 fault 16 MiB、上限 128 MiB（`GHOSTSAM_UAR_PRIME_PCP_MB`
  可调），并预创建/预注册 1 MiB pipe。race 前准备，hazard 中在
  `sb_pcp_prep_qcpu()` 之后执行 `madvise(MADV_DONTNEED)` 并关闭 pipe，
  日志 `SB PRIME_PREPARED` / `SB PRIME_FIRED`。对应上游
  `pcp_prime_prepare/fire`。
- **SB ANON FAKE**：默认 128 MiB、上限 512 MiB
  （`GHOSTSAM_UAR_ANON_FAKE_MB` 可调）。race 前映射，hazard 中在 `spray_q`
  之后、`decoy_fire_b` 之前填充，每个 4 KiB 页放 8 个 512 B fake 槽，日志
  `SB ANON_FAKE_SPRAY mb=.. ms=..`。模板按 profile 的
  `fclones_skb2_off`、`fclones_ref_off` 与 fclone span 通用生成；本机
  `s9380-fdzl4` 的偏移为 `240/480`、span 为 `0xF0`，**不是**上游固定模板
  使用的 `0xF8`。首次运行因沿用 `0xF8` 被
  `SB ANON_FAKE unsupported offsets` 正确拒绝，已改为按 profile 校验。
- **POOL DONOR**：默认 1024 对（`GHOSTSAM_UAR_POOL_DONOR` 可调）。每次全量
  sweep 在 rearm 前先从 `g_flush_stage` 反向 drain donor，并记录
  `POOL_DONOR_DRAINED count=1024`；`g_flush_live_start` 保证后续 topup 只
  drain 已 armed 的新切片，不会把本轮刚建立的 donor 又排空。对应上游
  `POOL_DONOR`。

hazard 的危险区最终顺序为：

`reclaim_reserved_guards → sb_pcp_prep_qcpu → sb_prime_fire →
drain_guards → spray_q → sb_anon_spray → decoy_fire_b → purge`

2026-12-25 01:26–02:14 在同一台 SM-S9380（`S9380ZCUFDZL4`）用
`tools/uar_apk_payload_test.ps1` 重新构建、安装并连续执行 20 次，每次都先
重启设备；APK 打包与签名后均校验内嵌 `libgsuar.so` 与本次编译产物一致。
结果：

- **单局成功 16/20（80.0%）**，4 次失败日志尾部均为 `[-] 运行中断`。
- 20 局共进入 41 次 hazard；其中 37 次完整输出
  `DECOY_FIRE sent=8192/8192 ooo=8192 err=0 incomplete=0`，完整率
  **37/41（90.2%）**。另外 2 次 `DECOY_FIRE` 完整但 `ooo` 不足，均
  fail-closed 后重试成功；4 次死亡都发生在尚未输出完整 `DECOY_FIRE` 的
  hazard 内。
- 41 次 hazard 均实际执行了 `SB PRIME_FIRED` 与 `SB ANON_FAKE_SPRAY`；
  77 次全量 flush sweep 均输出 `POOL_DONOR_DRAINED`，说明三条新路径不是
  “只在首轮生效”。
- 16 个成功样本耗时：均值 **16.43 s**、中位数 **14.95 s**、最短
  **11.9 s**、最长 **25.8 s**。

四次失败位置：

- `ghostsam-trial13600.log`：Stage C 的 C-try 1（`payload=32768
  qlag=1000`），`DECOY_B_DONE cpu=3 sent=5824` 后、完整
  `DECOY_FIRE` 摘要前中断。
- `ghostsam-trial14408.log`：Stage B 唯一 hazard，在
  `DECOY_B_PROGRESS cpu=3 attempted=2560/5824` 后中断。
- `ghostsam-trial21217.log`：Stage B 在首个 `incomplete=103` 后 fail-closed
  重试，第二个 hazard 完整并写出 permissive；Stage C 的 C-try 1 在
  `DECOY_B_PROGRESS cpu=3 attempted=2560/5824` 后中断。
- `ghostsam-trial21-fail.log`：Stage B 先经历 `incomplete=383`、随后完整
  写出；Stage C 的 C-try 9（`payload=32768 qlag=1000`）在
  `DECOY_B_PROGRESS cpu=3 attempted=3072/5824` 后中断。

四次死亡仍全部落在 `decoy_fire_b` 的 focus-5824 切片内，且都在
`SB ANON_FAKE_SPRAY` 之后；没有一次落在 PRIME、donor drain、guard、
主 spray 或 cleanup。与移植前最后一组 12 轮基线（成功 8/12 = 66.7%，
24 次 hazard 中 20 次完整 = 83.3%，成功均值 16.25 s）相比，hazard 完整率
与单局成功率均提高，成功耗时持平。20 轮样本只足以说明新机制没有回退且
方向有效，尚不足以证明两个成功率的差值在统计上显著；剩余失败窗口仍是
同一段 focus decoy fire，下一步应继续针对该窗口压缩或覆盖，而不是回退
已有效的 PRIME/ANON_FAKE/POOL_DONOR。

判定：**保留上游 2.1.41 移植版，不回退**。静态回归
`py -3 tools/tests/test_uar_env_hygiene.py` 26 项全过。最终构建：

- `libgsuar.so` SHA-256：
  `beebef2d24e10b0af8fac259ba5972bf030965d8a6b86bad4f3f8e21c905db98`
- `GhostSam-uar-native-signed.apk` SHA-256：
  `e50a8a51b334349a57dc50353ce07824c9d3fa1c58a9ae78a08f80ce2bca05c0`
- 本轮产物与源码快照：`D:\Codex项目\Uar\build_2141_beebef2d\`
- 原始真机日志：`D:\Codex项目\Uar\logs_1225b\`（20 个有效样本；同目录还
  有重复抓取、空抓取及修正 span 前的首个预跑样本，均不纳入统计）
- 用户指定兜底版本 `909fc067d7d1506a2393055d000d8c896374936ad02f577464d23de039d6b3df`
  的 APK/so/源码仍保存在 `D:\Codex项目\Uar\rollback_909fc067\`。本轮结果
  高于兜底版上一组基线，因此未启用回退。

#### 2026-12-24 build 80 诊断日志与根门轮询窗口修正

`ghostsam-20261224-224601 / 224743 / 224848.log`（build 80，三次全部中断）：

- 224601：Stage A 第 32 次命中；Stage B 第 1–12 次 `rc=0`；第 13 次在
  `FLUSH_REARM ms=241` 之后中断。Stage B 12 个试次里只有 4 个 usable gate，
  全部 `rmem=1088`（无 root gate）。
- 224743：Stage A 第 14 次命中；Stage B 第 20 次（`payload=1 delay=50
  qlag=2000`）`rc=1` 并 `write ok`，完整打印 `SB STEP arm_tail … purge`
  与 `DECOY_FIRE sent=6144/6144 ooo=6144`；Stage C `C-try 1`（653 ms）、
  `C-try 2`（520 ms）`rc=0`，`C-try 3` 标题之后中断。
- 224848：Stage A 第 10 次命中；Stage B 第 20 次 `rc=1` 且 `write ok`；
  Stage C `C-try 1`（877 ms）`rc=0`，`C-try 2` 标题之后中断。

Stage B 的 usable gate 率仍只有约 1/4（224743：20 次中 5 次；224848：20 次
中 6 次），其中 5 ms 的 `rmem/backlog` 轮询窗口内能变成 0 的仅 1 次，其余 4 次
停在 `rmem=1088` 被判成 miss。`FLUSH_REARM` 稳态 229–341 ms，`alloc` 复用后
4–6 ms，`guards` 142–299 ms，`pre_race` 395–749 ms，`TRY_TOTAL` 505–930 ms。

**日志滞后的发现**：App 端本地 UAR 运行器每 `1 500 ms` 才从
`ProcessStdoutDrain` 取一次增量写历史日志（`ExploitViewModel.logPollMs`），所以
`运行中断` 日志的最后一行最多可能落后真实崩溃点约 1.5 s（约 2 个试次）。上面三次
的“中断行”只能作为该时间窗的起点，不能当成精确落点；这也是本轮 `SB STEP` /
`STAGE_C STEP` 仍无法锁定具体调用段的原因。此次把本地 UAR 的日志泵改为
`100 ms`（`LOG_POLL_UAR_LOCAL_MS`），历史日志按块逐行落盘不变。

据此本轮改动（payload + App）：

- `run_race()` 的 victim `SO_MEMINFO` 轮询窗口由 5 ms 放宽到 50 ms
  （前 5 ms 纯自旋，其后每次 `usleep(200)`），对齐上游 6.18.21 的
  `ROOT_POLL_MS=50`：请求子 socket 的回收可能晚于 `old.done` 数十毫秒，
  旧窗口把这类 root 候选直接判成 miss，迫使更多试次（每次都会多停一组
  morphed socket）。root gate 的判定条件（`rmem==0 && backlog==0` 等）不变。
- App 本地 UAR 日志轮询 1500 ms → 100 ms，使 `SB STEP` 等行在崩溃前尽量落盘。

未改变：root gate 条件、decoy 顺序（`decoy_arm_l` 仍在 `close(q_fd)` 之前）、
topup 预算、guard 阶段划分与一切清理顺序。真机未复验。

#### 2026-12-23 S9380 重启日志驱动的成功率/速度优化

6 份 `ghostsam-20261223-*.log`（5 次重启、1 次 22.7s 成功）的统计：

- Stage A fast 池两种形状命中率相差约 5 倍（storm64：75 次尝试 → 7 root
  gate / 5 leak；storm40：76 次 → 1 / 1），且 6 次 leak 成功中 5 次来自
  storm64。原实现 50/50 交替，一半以上尝试花在近乎无效的 storm40 上；
- Stage B/C 的全部 9 次 root gate 都来自 storm80 两项（B 16 gate→7 root，
  C 7 gate→2 root），storm40 四项 42 次 usable gate 0 次 root；
- 重启点：2 次发生在 `DECOY_ARM_L` 之后（205349 已发完 6144 个 B、
  210254 刚发完 6144 个 L）；2 次发生在 `SB predrain` 之后、`SB guards`
  之前（205557 try12、210006 C-try5，两者前一轮都出现过 usable 但非 root
  的 gate）；1 次发生在 Stage C `SB prime done` 之后、`DECOY_PREPARE C`
  之前（205159）；
- 时间：成功样本里带时间戳的行显示 `FLUSH_POOL`(16384 对) 首次建立约
  6.0–6.5s、每轮 Stage B/C 约 1.5s；精确计时的只有 `FLUSH_REARM`
  226–250ms，其余可并行开销主要是每轮串行新建 1648 对 guard
  （`socket()/connect()/accept4()`）、32768 个 spray socket 与 1024 个
  topup，以及 6144 对 decoy 的两次准备。

据此本轮改动：

- Stage A fast 池改为 `spec=0` storm64 / `spec=1` storm40，并按 3:1 加权
  （`fast_pool_spec_index()`）：storm64 每 4 次占 3 次；
- Stage B/C fast 池前两项（storm80）占每 4 次中的 3 次，四项 storm40 合计
  占 1/4 并继续轮转（Stage C 仍强制 `lead=0`，`safe_preferred` 与
  `BLIND_TOPOUT` 预算语义不变）；
- `run_stage_b_once()` 的 `decoy_arm_l` 部分失败改为立即 fail-closed；
- `decoy_prepare()` 池不足 `want`（默认 6144）时 `DECOY_SHORTFALL` 并
  返回 0（调用方 fail-closed，不进入 purge），不再以部分 decoy 继续；
- guard 对建立并行化、`sb_log()` 去掉逐行 `fsync(1)`。

未改变：`root_gate`/hazardous 判定、decoy 数量与 CPU 分配策略（L 避开
q_cpu、B 7/8 集中 q_cpu）、`lead=0` 强制、blind topup 预算、profile 字段
与已发布 `preload.so`/`su_daemon` 资产。以上均未经真机复验。

#### 2026-12-22 SM-S9380 Boot 重算与 App 域 root gate 修复

从 `S9380ZCUFDZL4` AP 独立重新提取 Boot：

- `boot.img`：`101122048` 字节，SHA-256
  `dd138b8cb45e13ce90a6d16a73fc0db82150f46537209e21430161425755d28d`；
- `kernel.Image`：`39115264` 字节，SHA-256
  `92cf193c66840040ac39f2d01821ba2255f3eeed6b7620a92bfd1b471fe0e89d`；
- BTF：`147819` types，SHA-256
  `8a2b7c30bacea773d9801867a117d29637ffb0e59d0c53ec31424cea9ac6edba`；
- kallsyms：`110978` 个唯一符号。

重新生成的 profile 与仓库现有
`exploit/profiles/uar/s9380/s9380-fdzl4-6.6.127.json` SHA-256 完全一致，
`tools/uar_profiles_to_c.py --check` 输出 `up to date`。本轮失败与 Boot/BTF
结构 offset 或符号地址无关。

旧实现把 16384 对 flush guard 的 rearm hook 放在 `run_race()` 已建立三个竞态
线程之后、立即放行 `old.go` 之前。重挂产生的 TCP/softirq/调度扰动会让 App 域
极难形成 `rmem=0` root gate；这不是 blind predrain 或 32768 txoptions spray
失效。现在 `run_stage_b_once()` 在本轮 guard、top-up 与 race 建立前完成
`flush_pool_rearm_hook(cpus)`：旧池在非 reclaim 的 cleanup CPU 上 drain，
回 q_cpu 重新 arm；hazard 与 safe-miss 路径不再全量 disarm，flush pool 保持
armed 直到下一次 rearm 或进程退出。

当前 S9380 配置：

- Stage A fast 预算：`32 × 6 = 192`；
- Stage B/C：`fast_write_attempts=32`，总尝试上限 64，均在已验证候选池内；
- 16384 对 flush guard（旧池在 cleanup CPU drain，q_cpu 只负责 rearm）；
  1 × 8192 = 8192 个 q_cpu txoptions spray，非 focus CPU 由 decoy B 覆盖；
- 不可读取 `/proc/slabinfo` 时使用 20000 个常驻 blind predrain、每轮 1024 个
  blind top-up，累计上限 131072；
- 8192 对 decoy；post-root `L` 同时避开 q_cpu 与 old_cpu；root 后先在
  old_cpu 发 1024 个 `B`，其余非 focus CPU 各 192 个，余下 5824 个集中在
  q_cpu；
- 无 uptime 检查，不修改 `/data/local/tmp` 权限，App 本地 helper / socket /
  ksud 仅在私有目录与 late-load 窗口内使用。

真实设备验证：

| 域 / 轮次 | Stage A | Stage B | Stage C | 端到端 | 结果 |
| --- | ---: | ---: | ---: | ---: | --- |
| shell forced-blind | 第 81 次 | 第 12 次 | 第 3 次 | — | `root_proof`，无 panic |
| App 第 1 轮 | 第 116 次 | 第 8 次 | 第 1 次 | 30.3s | SukiSU-Nova `exit 0` |
| App 第 2 轮 | 第 132 次 | 第 19 次 | 第 1 次 | 43.8s | SukiSU-Nova `exit 0` |
| App 第 3 轮 | 第 166 次 | 第 19 次 | 第 1 次 | 48.4s | SukiSU-Nova `exit 0` |

三轮 App 测试均在独立干净 boot 完成：boot ID 未变化、无重启/panic；
`root_proof owner uid=0 gid=0` 与 `kernelsu late-load succeeded` 均通过，
驱动版本 `35198 / UAPI 7 / flags=0x5`；`su -c id` 为 `u:r:ksu:s0`，
SELinux 为 `Enforcing`，`kernelsu` 位于 `/proc/modules`，SukiSU-Nova 管理器
显示 `LKM / 工作中`；`/data/local/tmp` 仅剩系统 `dalvik-cache`。三轮 decoy
均完整创建 6144 对，未出现 `DECOY_WORKER_FAIL`。

> 以下保留 2026-12-21 及更早的阶段记录，仅用于追溯变更。旧样本中的尝试次数、
> top-up 上限、耗时与候选池结论不代表当前实现；以本节和「限制与风险」为准。

快速字段与 decoy 已在 S9380 完成 7 个干净 boot 验证：5 次 `root_proof` 成功、
2 次在 root-gate 未命中时安全退出、0 次意外重启。8 线程并行准备 6144 对 decoy
将单次准备从约 3 秒降到约 0.85 秒；最快一次完整 UAR `root_proof` 为 7.39 秒。
此前无 decoy 版本曾以 3.25 秒成功一次，但后续随机 miss 会 panic/重启，因此
不能把 3 秒级结果作为稳定承诺。

这 7 个 boot 覆盖 serial 与并行 decoy 演进版本；最终 8 线程版本最初完成
1 个干净 boot（7.39 秒成功），后续 App/native 干净 boot 回归又累计 2 次成功
（9.1 秒与约 11.3 秒），合计 3 次且未出现意外重启，仍需继续做多 boot 复验。
安全层证明的范围是：
6144 条 decoy L/B 全部入树后的 hazardous purge 未重启，以及 root-gate 未命中
时干净退出；`STAGEC_SAFE_MISS` 由 decoy 吸收后继续重试并到达 `root_proof`
已在 `success347.log` 直接观测，`STAGEB_SAFE_MISS` 后最终 `write ok` 的成功
路径尚未直接观测。`DECOY_PAIRS=2048` 只成功过一次，默认值保持 6144。

2026-12-21 的 App-local 回归（SM-S9380 `S9380ZCSDCZH1`）进一步修复了
`maps[]` 顺序回归：`u` CPU 映射移至末尾，使 profile 的
`fast_stage_a_map=0` 重新指向 `r0`。在干净 boot 上：

- App UID / Local UAR：Stage A 第 16 次命中，`BLIND_PREDRAIN=20000`，
  Stage B 第 5 次 `write ok`，Stage C `C-try 1` 触发，root proof 成功；
  App 记录 `result=Succeeded`、`exit 0`，总耗时 `9.1s`。
- 独立 shell 直测：Stage A 第 5 次命中，Stage B 第 7 次 `write ok`，
  Stage C `C-try 4` 触发，`EXIT=0`，总耗时约 `11.3s`。

该轮回归没有重复构建 APK：在已安装 App 上热替换了由同一源码构建的
Stage A/B/C runner；旧 APK 内仍是旧 helper 资产，因此仅将测试 runner 的
helper 路径重定向到已推送的新版 `su_daemon`。验证完成后已将重新编译的
`app/app/src/main/assets/payloads/s9380/{preload.so,su_daemon}` 写回仓库，
正式 APK 构建会直接携带这两个固定版本。

#### 2026-12-21 One UI 9 新内核定标与回归

设备升级至 `S9380ZCUFDZL4` / Android 17 后，从三星 FUS 下载同版本 AP，
解出 `boot.img` 与本机上报的
`6.6.127-android15-8-pf6bcb69-abogkiS9380ZCUFDZL4-4k` 精确一致；
`boot.img` SHA-256 为
`dd138b8cb45e13ce90a6d16a73fc0db82150f46537209e21430161425755d28d`。
新 profile 由该内核的 BTF 与 110978 个唯一 kallsyms 符号重新生成，所有结构偏移与
6.6.98 相同，11 个 profile 内核符号地址全部更新；slide 窗口继续显式允许 `nokaslr`
的 `slide=0`。

- 干净 boot 的 shell / no-KSU 直测：Stage A 第 1 次命中，Stage B 第 3 次
  写中，Stage C 第 2 次触发，`root_proof` 为 `uid=0(root)`，总耗时 `6.84s`。
- 干净 boot 的 App UID / Local UAR：runner 以 `u0_a423` 执行，无法读取
  `/proc/slabinfo`，走 `BLIND_PREDRAIN=20000`；Stage B 第 4 次写中，
  Stage C 第 9 次触发，KernelSU `32843 / UAPI 7` late-load 成功，SELinux
  恢复 `Enforcing`，App 记录 `result=Succeeded`，总耗时 `12.4s`。
- 首次 shell 尝试中出现 1 次 `STAGEB_SAFE_MISS`，decoy 吸收 hazardous purge
  后继续重试，未重启但最终 `WRITE_FAIL`。

App UID 回归同样没有重复构建 APK：在已安装 App 中热替换了由当前源码编译的
`libgsuar.so`，helper 与 `ksud` 使用仓库同版本资产。正式发布构建将携带同一
profile 与 runner 源码。

#### 2026-12-21 One UI 9 重启定位与稳定性复验

`19:40:15` 的 SukiSU-Nova 失败日志在 Stage B `try 13` 的 `SB predrain`
之后、`SB guards` 之前中断，尚未进入 Stage C、late-load 或 `ksud`。系统
Dropbox 同时记录 `SYSTEM_LAST_KMSG_122_20261221_194118_KP` 与
`Last boot reason: reboot`，因此该次重启发生在 UAR 内核写阶段，不是 SukiSU
驱动触发。

本轮保留纯 UAR 链路与确定性 decoy，并做三项收敛：

- Stage C 只接受 `lead=0` 的 `preferred`，通用回退同样固定 `lead=0`；
- 修复 `preferred` 跳过后固定候选轮转漏项的索引，并把真机命中的
  `32768/50/q1000/storm80` 加入 Stage B/C 候选池；
- 不可读取 `/proc/slabinfo` 时，每轮 blind top-up 默认值由 4096 降为 1024，
  避免迅速累积到 65536 上限。
- blind top-up 预算必须在每个 Stage B/C 试次前足以提供完整一轮；耗尽时记录
  `BLIND_TOPOUT_EXHAUSTED` 并停止后续试次，不再以 `topup_cap=0` 继续触发
  purge。该路径已经进入 Stage B/C，仍以 `status=1` fail-closed，不能同 boot
  重试。

2026-12-21 One UI 9 真机 A/B 结果：

- `topup=4096`：一次运行在 Stage B 第 17 次、`spares_reserved=65536/65536`
  时重启；此前 App 日志也在 `53248/65536` 后中断。
- `topup=1024`：在清理后台进程、其余条件相同的多轮干净 boot 中取得
  `13.35s`、`21.60s`、`27.27s` 的 forced-blind `root_proof`；`14.31s`
  标准 KernelSU 整链样本同样走 `blind=1 / topup_cap=1024` 路径。
- 可读取 `/proc/slabinfo` 的 `blind=0 / topup_cap=2048` 路径取得一个
  `18.53s` SukiSU-Nova 整链成功样本，不应归类到 `topup=1024` 的盲路径 A/B。
- SukiSU-Nova 使用随发布包构建的 `ksud-sukisu`（35282）完成 late-load：
  `driver version=35198`、`uapi=7`、`flags=0x5`；标准 KernelSU 为
  `32843 / uapi=7 / flags=0x5`。

UAR 仍是概率型竞态，不承诺每次 5 秒内完成或零重启。测试中可用内存不足时
Stage A 仍会出现 `LEAK_FAIL`，极端情况下 Stage B/C 触发后仍可能重启；清理
后台后 `MemAvailable` 从约 0.4 GB 恢复至约 5 GB，命中稳定性明显改善。App
无法代替用户执行 `am kill-all`，上述数据用于代码 A/B，不应解释为无条件
稳定性承诺。

#### 2026-12-21 最新 App 失败定位与原生真机复验

最新失败日志 `ghostsam-20261221-224825.log` 的 Stage A 为
`LEAK_FAIL attempts=480 usable=15 root=0`。旧 fast 阶段 32 次内有 8 次
`usable`，但随后 328 次预算进入了历史几乎没有 storm 的 probe/deep 段，最终
没有得到可用泄漏。本轮将 fast 段按现有 profile 参数连续执行 6 个周期
（`32 × 6 = 192`），并把 fast 的 `usable` 统计写入映射选择；仍 miss 才进入原
fallback。

同时修正两条失败尾路径：

- blind top-up 无法为当前试次提供完整额度时立即记录
  `BLIND_TOPOUT_EXHAUSTED` 并停机，不再以 `topup_cap=0` 继续 Stage B/C
  purge；Stage C 的首次 prime 也移到额度检查之后。
- `root_proof` 成功后的 `/data/adb/ghostsam-boot.log` 是可选镜像。镜像失败只
  输出 `ROOT_MIRROR_WARN rc=<状态码>`，不再因为缺少 `GHOSTSAM_BOOT_CLAIM_OK`
  把已经拿到 `uid=0` 的 root_proof 误判成 `ROOT_FAIL proof client status=-2`；
  root_proof 的普通文件类型、root 属主和一次性 nonce 仍是权威通过条件。

在 `S9380ZCUFDZL4` / `6.6.127-android15-8-pf6bcb69-abogkiS9380ZCUFDZL4-4k`
上使用新 native（`preload.so` SHA-256
`27fd91827097a3ef4387150baf4e231628ed0850630ad36c9f59cabb2b911cb1`）、
`deny_slabinfo.so` 强制 `blind=1` 直接实测：

- no-KSU：Stage A 第 45 次命中，Stage B 第 1 次写中，Stage C 第 7 次
  触发；`ROOT_MIRROR_WARN rc=1` 后仍通过 `root_proof owner uid=0 gid=0`，
  host `exit 0`，总耗时 `10.72s`。
- 默认 KernelSU（`me.weishu.kernelsu`）：Stage A 第 9 次命中，Stage B
  第 1 次写中，Stage C 第 8 次触发；镜像告警后 root proof 通过，随后
  `kernelsu driver verified version=32755 uapi=6 flags=0x5`、
  `kernelsu late-load succeeded`，host `exit 0`，总耗时 `8.58s`；退出后
  `su -c id` 为 `u:r:ksu:s0`，`kernelsu` 位于 `/proc/modules`，SELinux
  恢复 `Enforcing`。

这些成功样本证明本轮误判阻断已解除；UAR 仍是概率型竞态，reclaim miss 后的
危险 purge 仍存在重启风险，不能用单个 fast 样本承诺零重启。

修复提交 `2a60c0d196c706a906ca86a7e7471f3ab670c749` 与构建触发
`3224d5a858b4a7bc036bf495b4af951e677acd55` 对应的
[Actions run 50836856333](https://github.com/250965249/GhostSam/actions/runs/50836856333)
全部 job 成功，并发布
[auto-20261221-1549](https://github.com/250965249/GhostSam/releases/tag/auto-20261221-1549)。
发布资产 `GhostSam_20261221-1549.apk` 为 43228359 字节，SHA-256 为
`bd52fa92ad8cd11f0c9bb30379dce7017ef736f9cb7ea329d2041120c9e63a9e`；
APK 内 `assets/payloads/s9380/preload.so` 为 158312 字节且 SHA-256 与原生真机
样本一致，`lib/arm64-v8a/libgsuar.so` SHA-256 为
`1b12f1c99cd39ac754d5888b54077ea41710475d376024834e8673a3c577c38b`，两者均
包含 `ROOT_MIRROR_WARN` 与 `BLIND_TOPOUT_EXHAUSTED` 修复标记。

#### 2026-12-21 发布级回归（`auto-20261221-1253`）

提交 `e36af7274dfe8ed112409dc1f6f0b540569309a5` 触发的
[Actions run 50802455562](https://github.com/250965249/GhostSam/actions/runs/50802455562)
全部 job 成功，并发布
[auto-20261221-1253](https://github.com/250965249/GhostSam/releases/tag/auto-20261221-1253)
（`2026-12-21T12:53:26Z`）。发布资产
`GhostSam_20261221-1253.apk` 为 43212131 字节，SHA-256 为
`e9d3dc7a7806ca22e0afd5835e2f030effb170540dab242bf6130301056e2179`；
APK 内 `lib/arm64-v8a/libgsuar.so` 的 SHA-256 为
`7af6ece1856a370938da5003302d622d9e746f56d5ce22c389e1865632112197`。

从该发布 APK 解出的 runner 在 SM-S9380 / `S9380ZCUFDZL4` 真机完成最终
blind no-KSU 整链复验（日志为 `free_est=-1 / blind=1 / topup_cap=1024`）：

- `profile=builtin`、`match=exact`、`verified=1`，内核 release 为
  `6.6.127-android15-8-pf6bcb69-abogkiS9380ZCUFDZL4-4k`；
- Stage A 第 25 次命中，Stage B 第 14 次 `write ok`，Stage C 第 3 次触发；
- `root_proof owner uid=0 gid=0`，返回码 `0`，调用方端到端计时
  `16272ms`。

该发布 runner 的最终样本只验证纯 UAR 与 no-KSU root daemon 收尾；KernelSU
与 SukiSU-Nova 的 late-load 验证分别由上方的 `32843 / UAPI 7` 与
`35198 / UAPI 7` 同源码整链样本覆盖。KernelSU-Next 仍保持用户自测口径。

#### 2026-12-21 快速路径原型对照（未合入）

同日另测了一版 App UID 快速路径原型：blind predrain 并行化、decoy 与
prime 重叠准备、root proof / ksud 并发收尾，并优先尝试 App 上下文中的写时序。
原型仍能完成纯 UAR `CVE-2026-143204` 提权并加载 KernelSU
`32843 / UAPI 7`，但本次 Stage A 13 次、Stage B 9 次、Stage C 7 次才完成，
App 总耗时 `15.2s`，慢于已验证的 `9.1s` 基线。该原型未合入发布分支；当前
发布路径继续保留已验证的串行 decoy 安全层。后续提速必须先证明不会增加
Stage B/C 重试并仍需满足同一安全边界。

## 3. 运行方式

1. App：设置 → Root 方式 → **UAR**（会保存 `payload_scheme=Uar`）。
2. UAR 自动选择 `LocalUarBackend`，不要求 ADB 或无线调试。App 把 UAR
   root helper / `ksud` 写入私有目录，跳过无用的大体积 `preload.so` 拷贝，
   然后从 `nativeLibraryDir` 直接执行 `libgsuar.so`；日志中
   `backend=Local UAR`。`useLegacyPackaging = true` 保证该可执行 runner 会被
   提取到可执行目录。其他非 UAR 方案仍走 ADB / Shizuku。
3. `s26/zf8` 的 `run_exploit()` 在原有 pselect / iosubmit 分发之前检查该环境
   变量，命中则调用 `uar_run_exploit()`：
   - 依次检查 `CVE143204_PROFILE` / `--profile` 指定的 JSON，否则优先按完整
     `uname -r` 匹配内置 `uar_builtin_profiles[]`，未命中时再按“同机型、同内核
     `major.minor`、同 Android KMI、patch 距离最近”回退并记录
     `match=compat`；
   - 校验 profile（format/CVE/arch/page size/slide 窗口/必要符号/结构几何），
     再做同一 boot 防重入 `boot_claim()`；无匹配 profile → 返回 2；
   - UAR 触发 → Stage A reclaim/KASLR 泄露 → Stage B 只写
     `selinux_state.permissive` → Stage C 经伪造 work 调用
     `call_usermodehelper_exec_work`，不写已提交的 cred；
   - decoy 在 hazardous purge 前接管 reclaim miss，Stage B/C 通过副作用或
     daemon socket 区分真命中与 `SAFE_MISS`；危险描述符转交 keeper 后重试；
   - 成功进入 root 后：由 `GHOSTSAM_UAR_HELPER` 指向的 helper 启动
     `--daemon`（默认仍为 `/data/local/tmp/cve-2026-43499-root`），no-ksu 时
     跳过 ksud；App 本地模式先通过 root daemon 把私有目录中的
      `GHOSTSAM_KSUD_SOURCE` 复制到 `/data/local/tmp/ksud`，再由 root daemon
      在 late-load worker 内生成 `.ksud-stage`；runner 只调用
      `umh_request_ksu()`，不再以 App UID 预复制/预 staging。Shell/ADB 模式
      保持原路径；late-load 成功后公共暂存副本的清理见下文。
   - App 本地模式通过 `GHOSTSAM_BOOT_STATE_PATH` 把 boot claim 状态放进私有
     文件；S9380 App cpuset 允许 `r0`（0/1/2/3），`u` 映射放在表尾，因此
     profile 的 `fast_stage_a_map=0` 仍指向 `r0`。若当前 cpuset 使 `r0`
     无效，再按探测结果选择其他合法映射。读不到 `/proc/slabinfo` 时 Stage B
     使用 20000 个常驻 blind predrain 对象与每轮 1024 个 spare top-up；可读时按
     slabinfo 空闲量 predrain，并最多预留 2048 个 kmalloc-512 top-up 对象。

### App-local 临时文件清理

- `root_proof` 使用一次性 nonce 后缀和
  `/data/local/tmp/root_proof.<nonce>`。三星策略下 root daemon 的 shell 无法在
  App 私有 `files/uar-local` 创建证明文件；继续指向私有目录会在真实 App 中
  得到 `uid=0` 后因 `Operation not permitted` 阻断 late-load。runner 以
  `O_NOFOLLOW | O_NONBLOCK` 打开并校验普通文件类型、root 属主与本次 nonce 后，
  立即由同一 root daemon 删除；公共目录无法直接 unlink 时由 root 兜底，同时
  清掉旧版固定名 `/data/local/tmp/root_proof` 及残留变体。该文件只存在于校验
  窗口内，不作为持久 staging。
- App-local 模式不再生成 `/data/local/tmp/ghostsam-boot.log` 镜像。权威状态仍是
  `GHOSTSAM_BOOT_STATE_PATH` 指向的 App 私有文件；拿到 root 后若 `/data/adb`
  已存在，则 best-effort 复制为 `/data/adb/ghostsam-boot.log` 辅助 claim；
  `cmp -s` 校验副本与当前私有状态完整一致。镜像失败时仅输出
  `ROOT_MIRROR_WARN rc=<状态码>`，不会覆盖权威 App 私有 claim，也不会阻塞随后
  的 root_proof 属主与 nonce 校验。`BootStateProbe`
  同时检查当前后端、旧路径与 App 私有 UAR claim，任一候选命中当前 `boot_id`
  都阻止同一 boot 再运行；因此该 claim 不会被当作普通垃圾删除，只能由下一
  boot 的 `boot_id` 不匹配自然失效并被覆盖。
- 默认 KernelSU 需要的 `/data/local/tmp/ksud` 与 `.ksud-stage` 只在 late-load
  窗口内存在。`'K'` 请求在驱动控制面校验成功后、状态帧已经写回客户端时，由
  root daemon best-effort 删除两份公共副本、unlink `temp_su.sock`，并只向捕获的
  listener PID 发送 `SIGTERM`；失败路径保留文件以支持重试，no-ksu 路径不创建
  ksud 且保留临时 root socket。
- App-local 的 `temp_su.sock` 与 `cve-2026-43499-root` 位于同一 App 私有
  `uar-local` 目录，Kotlin `LocalSuDaemon` 与 native runner 都优先连接该路径；
  Shell/ADB 后端仍使用 `/data/local/tmp/temp_su.sock`。daemon 不再修改已有
  `/data/local/tmp` 或 `/data/adb` 的权限或 SELinux label；仅当 KSU 安装阶段
  发现 `/data/adb` 缺失时才以 `0711` 创建一次，root 侧的临时文件都随窗口结束
  删除。

> 上述清理属于 `auto-20261221-1253` 之后的源码改动；旧发布 APK 仍会留下旧版
> 文件，重新构建并安装包含本改动的 APK 后才会生效。

### 返回码

| 返回码 | 含义 |
| --- | --- |
| 0 | 成功（含 no-ksu 临时 root） |
| 1 | 链失败（LEAK_FAIL / CRED_LEAK_FAIL / WRITE_FAIL / VERIFY_FAIL / ROOT_FAIL） |
| 2 | 无精确/兼容 profile 或显式 profile 校验失败（unsupported，fail-closed） |
| 4 | 同一 boot 已经运行过（`boot_claim` 拒绝；需重启） |

## 4. 限制与风险（务必阅读）

- **验证范围**：SM-S9380 `S9380ZCSDCZH1` 与 `S9380ZCUFDZL4` 的
  `root_proof`、KDP 绕过和 KernelSU/SukiSU-Nova late-load 已真机验证；
  2026-12-22 的 `S9380ZCUFDZL4` 连续 3 个干净 App boot 采用当前
  early-rearm 配置，分别以 `30.3s / 43.8s / 48.4s` 成功。SM-S948U1
  `S948USQU6ZZKU`（6.12）仍只有真实内核镜像的静态定标。
- **不是固定耗时承诺**：UAR 仍依赖概率型竞态；本轮三个样本为
  `30.3–48.4s`，旧版本的历史快样本不能当作当前回归指标。优化必须保留
  decoy 路径，不能以稳定性换速度。
- **OOB / UAF 与 decoy 边界**：`CONFIG_PANIC_ON_OOPS=y`，UAR 不承诺零重启。
  当前默认 8192 对 decoy（build 84 首次真机已完整建立，未触发部分池）；
  建连/accept 仍使用 500ms 超时，单 worker 超时后会丢弃该份额；现在
  `decoy_prepare()` 在 `count != want` 时记录 `DECOY_SHORTFALL` 并返回 0，
  调用方 fail-closed 退出写阶段（不 purge、不重试同 boot）。`decoy_arm_l`
  部分失败同样提前 `decoy_incomplete`，不再先关闭 old/q 进入高危窗口。
- **KDP / 凭据**：当前 `umh-61821` 不写已提交 cred，绕开了 `cred_jar_ro`
  写保护；旧的原地 cred 写入链不得用于三星 KDP 内核，只能作为其他 profile
  的 legacy 路径。
- 需要至少 4 个可用 CPU；SELinux permissive 会话存在 Knox watchdog 风险（与
  既有 no-ksu 模式相同，成功后由 KernelSU 恢复 enforcing）。
- **系统更新**：同机型、同内核 `major.minor`、同 Android KMI 的更新会先尝试
  兼容 profile（`match=compat`、`verified=0`）。如果 BTF 结构布局、kallsyms
  地址或 slide 窗口实际发生变化，兼容尝试无法替代重新定标，应从新内核重新
  生成 profile、快速时序并完成真机验证；跨 KMI 的新内核直接 fail-closed。
- **KSud variant**：UAR 开放 KernelSU、KernelSU-Next、SukiSU-Nova；
  SukiSU-Nova `35282` 的 UAR + late-load 已在 One UI 9 真机验证，Next 仍是
  用户自测入口；MapleSU 仍关闭。
  KernelSU 的 Kbuild version code 是 `30000 + git rev-list --count HEAD`，
  auto-build 拉取新的 producer payload 后会自然漂移，因此 `su_daemon`
  改为按各变体区间校验（Default `32601..32999`、Next `33000..34999`、
  SukiSU `35000..35999`、MapleSU 精确 `32650`），同时只接受 UAPI `6..7`
  且带 `SU_ALLOW | ENABLE` flag 的控制面。当前 KernelSU
  `3.3.2-76 / 32843 / UAPI 7` 已实测通过。
- **与 DFRoot 的边界**：公开 DFRoot 使用 DirtyFrag/CVE-2026-43284，并非 UAR。
  GhostSam 仅复用了它的 App-hosted native runner 方式，没有替换或混用 UAR
  漏洞原语。
- s22（5.10）未接入；其他机型/固件需要先补对应内核的 profile。

## 5. 许可

`exploit/src/chains/uar/` 下的移植文件沿用上游 **GPL-2.0-only**；GhostSam
其余部分保持 Apache-2.0。`tools/uar_profile.py` 为 MIT（BTF 解析部分改编自
MIT 许可的 [kxray](https://github.com/genksome/kxray)）。详见 `NOTICE`。
