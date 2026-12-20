# UAR 提权通道（CVE-2026-143204）

> 状态：**实验性 / 静态定标**。代码与配置已完成交叉编译并通过 profile 单元测试，
> 但尚未在真机上完成端到端验证（见「限制与风险」）。

## 1. 通道概述

CVE-2026-143204 是 TCP 套接字在 listener / connected 角色之间转换时，请求子
socket 浅拷贝父 socket 的 OOO（out-of-order）RB 树，随后子 socket 清理释放
父 socket 仍引用的 `sk_buff` 所造成的 UAF（"Use-After-Rebirth"）。上游修复为
`8cc3aef0cb19`（2026-09-08），未合入修复的 5.10 / 6.12 等内核均可触发。

本通道是 GhostSam 在原有 Ghostlock / dirtyfrag 之外的第三条 payload 方案：

- **s26**（KMI `android16-6.12`）与 **zf8**（KMI `android16-6.12`）的
  `preload.so` 内嵌 UAR 链（`exploit/src/chains/uar/`）。
- **s22**（`android12-5.10`）v1 未接入 5.10 UAR 链：设置 `GHOSTSAM_CHAIN=uar`
  时直接返回 `RC_UNSUPPORTED`，不触碰内核。
- 链逻辑移植自公开的 6.12 实现
  [AwesomeHyper/CVE-2026-143204](https://github.com/AwesomeHyper/CVE-2026-143204)
  （GPL-2.0-only，见 `NOTICE`）。已移除其中面向 vivo 的 `hooks_defend` /
  `module_notify_list` / kprobe / 私有 mount namespace / 指定管理器的 `libksud.so`
  终局，改为复用 GhostSam 自己的 `su_daemon` + `ksud` late-load 流程。

## 2. 支持的机型与 profile

UAR 链**按 `uname -r` 整串精确匹配**内核 profile（不是按机型或 build 表粗匹配）。
没有匹配 profile 的内核一律 fail-closed，不会发起任何内核写。

当前随仓库内置的 profile（`exploit/profiles/uar/s26/`）：

| 字段 | 值 |
| --- | --- |
| 机型 / 固件 | SM-S948U1（S26 Ultra）· `S948USQU6ZZKU`（One UI 9.5 beta） |
| 内核 release | `6.12.69-android16-6-p964381c-abogkiS948USQU6ZZKU-4k` |
| 来源 | 该 build 的真实 `boot.img` 解出的 kernel：BTF 取结构偏移，kallsyms 取符号 |
| `verified` | `0`（仅静态定标，未真机验证） |

> 其他 S26 / S26+ / S26 Ultra / Z Fold8 固件、以及 S22 全系，在补齐对应内核镜像
> 并生成 profile 之前都会返回 "no profile for kernel ...; channel unsupported"。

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
cd exploit && make s26 zf8
cp build/s26/bin/preload.so ../app/app/src/main/assets/payloads/s26/preload.so
cp build/zf8/bin/preload.so ../app/app/src/main/assets/payloads/zf8/preload.so
```

`tools/uar_profile.py` 会自动解析内核内嵌 BTF 取得全部结构偏移，并从 kallsyms
中查 `anon_pipe_buf_ops`、`sock_ofree`、`selinux_state` 等符号（缺失或地址越界
直接拒绝生成）。默认 `verified=0`；只有真机跑通后才建议手工改为 `1`（该字段目
前仅用于日志展示）。

## 3. 运行方式

1. App：设置 → Root 方式 → **UAR**（会保存 `payload_scheme=Uar`）。
2. App 在原有 preload 启动链路里注入环境变量 `GHOSTSAM_CHAIN=uar`，其余
   preflight / staging / KernelSU 校验流程不变；日志头显示
   `ghostsam (CVE-2026-143204)`。
3. `s26/zf8` 的 `run_exploit()` 在原有 pselect / iosubmit 分发之前检查该环境
   变量，命中则调用 `uar_run_exploit()`：
   - 依次检查 `CVE143204_PROFILE` / `--profile` 指定的 JSON，否则按 `uname -r`
     匹配内置 `uar_builtin_profiles[]`；
   - 校验 profile（format/CVE/arch/page size/slide 窗口/必要符号/结构几何），
     再做同一 boot 防重入 `boot_claim()`；无匹配 profile → 返回 2；
   - UAR 触发 → pipe `anon_pipe_buf_ops` KASLR 泄露 → binder `binder_proc`
     cred 泄露 → `sock_ofree` 32 位减法写原语：selinux permissive →（可选）
     cred 字段原地修改与 `/proc/self/status` 回读校验；
   - 成功进入 root 后：fork/exec `/data/local/tmp/cve-2026-43499-root --daemon`
     （`ALLOW_SHELL=1`，no-ksu 时跳过 ksud），`ksu_stage_load()` +
     `umh_request_ksu()` 完成 KernelSU late-load；输出与既有链一致的三行收尾。

### 返回码

| 返回码 | 含义 |
| --- | --- |
| 0 | 成功（含 no-ksu 临时 root） |
| 1 | 链失败（LEAK_FAIL / CRED_LEAK_FAIL / WRITE_FAIL / VERIFY_FAIL / ROOT_FAIL） |
| 2 | 无匹配 profile 或显式 profile 校验失败（unsupported，fail-closed） |
| 4 | 同一 boot 已经运行过（`boot_claim` 拒绝；需重启） |

## 4. 限制与风险（务必阅读）

- **未真机验证**：本通道的 6.12 链只在 vivo PD2618（6.12.58）与 OnePlus 16
  （6.18.21）上有公开成功记录；`S948USQU6ZZKU` 的 profile 来自真实内核镜像的
  静态定标，但 Samsung 的 KDP / RKP / DEFEX 配置与 vivo 不同。
- **Samsung KDP / `cred_jar_ro`**：提交后的 cred 可能位于 EL2 保护的只读
  `cred_jar_ro`，链中原地修改 `cred->uid/euid/cap_*` 的步骤可能失败（或被
  VERIFY_FAIL 捕获后退出）；这是当前 v1 最大的未验证风险。GhostSam 既有
  s26/zf8 链通过 UMH `work_struct` 伪造绕过 cred 修改，后续版本应把 UAR 的
  任意写原语接到同一终局。
- **OOB / UAF 原语的固有风险**：`CONFIG_PANIC_ON_OOPS=y`；一次失败的 reclaim
  可能导致 panic/重启。链已实现同 boot 防重入与失败即返回，但写入前没有
  kprobe 校验器（vivo 专属路径已移除），失败仍可能造成内核 oops。
- 需要至少 4 个可用 CPU；SELinux permissive 会话存在 Knox watchdog 风险（与
  既有 no-ksu 模式相同，成功后由 KernelSU 恢复 enforcing）。
- s22（5.10）未接入；其他机型/固件需要先补对应内核的 profile。

## 5. 许可

`exploit/src/chains/uar/` 下的移植文件沿用上游 **GPL-2.0-only**；GhostSam
其余部分保持 Apache-2.0。`tools/uar_profile.py` 为 MIT（BTF 解析部分改编自
MIT 许可的 [kxray](https://github.com/genksome/kxray)）。详见 `NOTICE`。
