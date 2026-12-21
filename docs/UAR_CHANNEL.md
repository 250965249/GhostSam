# UAR 提权通道（CVE-2026-143204）

> 状态：**SM-S9380 One UI 8.5 / One UI 9 UMH 路径均已真机验证；App 本地无
> ADB runner 已接入；SM-S948U1 仍为静态定标**。SM-S9380 已完成历史 7 个干净
> boot 及 One UI 9 的 `root_proof` / 安全退出验证，当前不承诺 5 秒级稳定耗时；
> One UI 9 独立 no-KSU 初测为 6.84 秒，App 本地整链初测为 12.4 秒；当前发布
> `auto-20261221-1631` 的 App-local SukiSU-Nova 整链实测为 15.3 秒，
> root proof、ksud late-load 与管理器识别均通过。
> UAR 已开放 KernelSU-Next 供用户侧真机测试，SukiSU-Nova 已完成 One UI 9
> 真机 late-load，
> MapleSU 仍关闭（见「验证记录」与「限制与风险」）。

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
命中配置交替作为优先尝试；S9380 当前 `spec=0/1` 分别对应
`payload=32768 / delay=24 / storm=40` 与 `payload=32768 / delay=32 / storm=64`，
每个 profile 周期执行 32 次，当前 runner 连续执行 6 个周期（共 192 次）以覆盖
单次 32 轮 miss 的竞态尾部，并把 fast 阶段的 `usable` 统计计入映射选择；仍 miss
才打印 `FAST_STAGE_A_MISS` 并继续通用扫描。通用扫描仍受全局 deadline、port
slot 与 hazardous 状态保护。三个字段省略时默认均为 `0`，即关闭快速路径。
Stage B/C 还可通过 `--fast-stage-b-spec`、
`--fast-stage-c-spec`、`--fast-write-attempts` 优先尝试已验证的写时序；S9380
当前使用 `0 / 0 / 24`。Stage B/C 的固定候选按“实际执行到的固定尝试次数”
轮转，因此加入新候选或跳过 `preferred` 轮次后不会漏掉数组首项；S9380 的
Stage B/C 候选池分别覆盖 6 / 4 项，包含真机命中的
`32768 / 50 / qlag=1000 / storm=80`。Stage C 在代码路径上强制所有候选
（包括 `preferred` 与通用回退）使用 `lead=0`，不再只依赖 profile 约定。

Stage B/C 已移植上游确定性 decoy 安全层：purge 前用合法单节点 OOO skb 填满剩余
fclone 槽，miss 时由 decoy 承受 purge，再按 enforce 副作用 / daemon socket 判定
`SAFE_MISS`，把危险描述符转交 keeper 并重试。危险 fd 的描述符分摊到由 6 个
keeper 进程组成的池，适配 S9380
`RLIMIT_NOFILE=32768`。

### 验证记录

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
新 profile 由该内核的 BTF 与 115163 条 kallsyms 重新生成，所有结构偏移与
6.6.98 相同，11 个 profile 内核符号地址全部更新；slide 窗口继续显式允许 `nokaslr`
的 `slide=0`。

- 干净 boot 的 shell / no-KSU 直测：Stage A 第 1 次命中，Stage B 第 3 次
  写中，Stage C 第 2 次触发，`root_proof` 为 `uid=0(root)`，总耗时 `6.84s`。
- 干净 boot 的 App UID / Local UAR：runner 以 `u0_a423` 执行，无法读取
  `/proc/slabinfo`，走 `BLIND_PREDRAIN=20000`；Stage B 第 4 次写中，
  Stage C 第 9 次触发，KernelSU `32843 / UAPI 7` late-load 成功，SELinux
  恢复 `Enforcing`，App 记录 `result=Succeeded`，总耗时 `12.4s`。
- 首次 shell 尝试在 64 次上限内出现 1 次 `STAGEB_SAFE_MISS`，decoy 安全吸收
  hazardous purge 后继续重试至上限，未重启但最终 `WRITE_FAIL`。因此 Stage
  B/C 的安全重试上限提高到 256；可读 slabinfo 的路径将 kmalloc-512 top-up
  上限提高到 2048 个对象以减少 reclaim miss。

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

#### 2026-12-21 App-local 实测补充：Stage B fast 窗口提前耗尽

将 `auto-20261221-1549` 安装到手机后，以 App 实际默认的 SukiSU-Nova 执行，
Stage A 第 16 次命中、SELinux 写前检查通过，但 Stage B 最终安全失败，未重启：

- 64 次 blind 尝试中 45 次通过 usable gate，仅第 23、24 次形成可执行 purge
  的 root gate；两次均为 `STAGEB_SAFE_MISS enforce=-1`。
- 第 25–64 次落入通用时序池后，40 次均未再形成 root gate，最终在
  `spares_reserved=65536/65536` 输出 `BLIND_TOPOUT_EXHAUSTED`。
- `enforce=-1` 是 App 域读取 `/sys/fs/selinux/enforce` 的 `EACCES`；真正写中
  permissive 后才会读到 `0`，所以这两次确为 reclaim miss，不是成功误判。
  失败后设备仍为 `Enforcing` 也交叉确认了这一点。

本轮把 Stage B/C 的快速时序窗口改为 `fast_write_attempts × 3`（S9380 为
`24 × 3 = 72`）。blind top-up 上限仍为 65536、每轮仍为 1024，因此最多执行
64 次，但全部保持在已验证的快速候选池内，不再把后半预算耗在通用时序上。
Stage B 固定池同时用历史命中最好的
`32768 / delay=24 / lead=0 / qlag=1000 / storm=40` 替换从未成功的
`1 / delay=50 / qlag=2000`：前者 51 次尝试得到 6 次 trigger、5 次写成功；
后者 20 次尝试得到 2 次 trigger、0 次成功。

使用新 native（`preload.so` SHA-256
`6eb3bb69dac28f14a14c8285b8c5f7a705ea0d1d1c35de322aacbf6dd9eee8be`）和
`ksud-sukisu` 在干净 boot 强制 `blind=1` 直测：Stage A 第 3 次命中，Stage B
第 7 次写中，Stage C 第 3 次触发；root proof 通过，
`kernelsu driver verified version=35100 uapi=6 flags=0x5`，host `exit 0`，
总耗时 `8.52s`，未重启。

随后对 `auto-20261221-1612` 做真实 App-local SukiSU 复测时，Stage B 与
Stage C 均成功、daemon socket 为 `root` 且命令输出 `uid=0(root)`；但 root
proof 被写入 App 私有目录时返回 `Operation not permitted`，随后
`root_proof read errno=22` 终止，ksud 未执行，SukiSU 管理器保持未安装。该结果
说明临时 root 已建立但完整提权尚未完成。

提交 `abb714f` 将 App-local 的 `GHOSTSAM_ROOT_PROOF_PATH` 恢复为公共临时
nonce 路径，保留普通文件、`uid=0`、`gid=0` 与本次 nonce 校验，并由同一
root daemon 在校验后立即删除。Actions run `50845298583` 全部成功并发布
`auto-20261221-1631`：`GhostSam_20261221-1631.apk` 为 43228383 字节，
SHA-256 为
`af6eb1512b0169d5d66b07f823620eb5ec7d949413749c7fa0134e090802036e`；内嵌
`lib/arm64-v8a/libgsuar.so` 与 `assets/payloads/s9380/preload.so` 的
SHA-256 分别为
`766014d6898fb55d93fdd5d70fef57865bccf0a80f0ca259db442f9a9cfbda26`、
`6eb3bb69dac28f14a14c8285b8c5f7a705ea0d1d1c35de322aacbf6dd9eee8be`。

用该 APK 在 SM-S9380 / `S9380ZCUFDZL4` 的 Local UAR 默认 SukiSU-Nova
（`com.sukisu.nova`）上复测：

- Stage A 第 19 次命中，Stage B 第 7 次 `write ok`，Stage C 第 11 次触发；
- `root client proof: root_proof owner uid=0 gid=0`，随后
  `GHOSTSAM_KSUD_COPY_OK`；
- `kernelsu driver verified version=35198 uapi=7 flags=0x5
  (su_allow=1 enable=1)`、`kernelsu late-load succeeded`，App 显示成功并以
  `exit 0` 完成，耗时 `15.3s`；
- SukiSU-Nova 管理器实际显示 `LKM · 工作中`、驱动 `35198-7`，shell 侧
  `/proc/modules` 同时可见 `kernelsu 499712 1 - Live`；
- 全程 boot ID 未变化，结束后 SELinux 为 `Enforcing`，`/data/local/tmp`
  只剩系统 `dalvik-cache`，无固定 `root_proof`、`ksud`、`.ksud-stage` 或
  `temp_su.sock` 残留。

本次日志中的 `sh: can't create /data/adb/ghostsam-boot.log.tmp: Operation not
permitted` / `ROOT_MIRROR_WARN rc=1` 是可选 boot 状态镜像失败，不影响已经
通过的 root proof 与 ksud late-load。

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
  `root_proof`、安全退出、KDP 绕过和 KernelSU late-load 已真机验证；
  SM-S948U1 `S948USQU6ZZKU`（6.12）仍只有真实内核镜像的静态定标。One UI 9
  初测完成 2 个成功干净 boot（6.84 / 12.4 秒）和 1 个 decoy 安全退出 boot；
  本轮另取得 forced-blind `13.35s` / `21.60s` / `27.27s` 与同路径 KernelSU
  `14.31s` 样本；slabinfo-aware 路径取得 SukiSU-Nova `18.53s` 样本，发布
  runner 的 blind no-KSU 复验为 `16.27s`，`auto-20261221-1631` App-local
  SukiSU-Nova 整链复验为 `15.3s`，仍应继续做更多 boot 复验。
- **不是 5 秒级承诺**：无 decoy 的 3.25 秒结果伴随随机 miss 后 panic；当前
  One UI 9 standalone `root_proof` 为 6.84 秒，App 本地整链验证值为 12.4 秒；
  本轮 forced-blind 样本为 13.35–27.27 秒，发布 runner 复验为 16.27 秒；
  `auto-20261221-1631` App-local SukiSU-Nova 整链复验为 15.3 秒；One UI 8.5
  历史 App 本地验证值为 9.1 秒，快速路径原型为 15.2 秒。优化必须保留 decoy
  安全层，不能以稳定性换速度。
- **OOB / UAF 与 decoy 边界**：`CONFIG_PANIC_ON_OOPS=y`。decoy 已覆盖已知的
  hazardous purge miss 路径，历史安全层回归完成 7 boot / 0 意外重启验证，
  但 `topup=4096` 的 One UI 9 A/B 已在 Stage B 观测到重启，且
  `STAGEB_SAFE_MISS` 后最终 `write ok` 的成功路径仍未直接观测，不能视为对
  任意内核异常或零重启的安全保证。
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
