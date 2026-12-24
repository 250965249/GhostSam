# UAR 提权稳定性与速度优化总结（2026-12-25）

本文总结 `Ci` 分支本轮累计推送的 UAR 改动。目标是提高最终提权成功率、
降低失败时触发黑屏重启的概率，并缩短成功所需时间。详细逐轮日志分析仍在
[`UAR_CHANNEL.md`](UAR_CHANNEL.md)，本文给出实现、验证结果和回退边界。

## 结论

在 SM-S9380（`S9380ZCUFDZL4`）上，使用覆盖了本次最新 payload 的签名 APK
连续完成 20 次独立真机测试：

| 指标 | 上一组基线 | 本次 |
| --- | ---: | ---: |
| 单局成功 | 8 / 12（66.7%） | **16 / 20（80.0%）** |
| hazard 完整通过 | 20 / 24（83.3%） | **37 / 41（90.2%）** |
| 成功耗时均值 | 16.25 s | **16.43 s** |
| 成功耗时中位数 | — | **14.95 s** |
| 成功耗时范围 | — | **11.9–25.8 s** |

本次成功率高于上一组基线，速度基本持平。4 次失败全部集中在
`decoy_fire_b` 的 focus-5824 切片内，没有失败发生在 PRIME、donor drain、
guard、主 spray 或 cleanup 阶段。结果支持保留当前机制；20 个样本尚不足以
证明提高了多少个百分点的统计显著性，但足以排除“低于期望、应回退”的情况。

## 核心改动

### 1. 移植上游 2.1.41 的 hazard 窗口机制

- **SB PRIME**：默认预热 16 MiB PCP，并预创建/预注册 1 MiB pipe；hazard
  中在 `sb_pcp_prep_qcpu()` 后执行 `MADV_DONTNEED` 和关闭 pipe，针对
  victim purge 前后 per-CPU page list 的回收路径。可用
  `GHOSTSAM_UAR_PRIME_PCP_MB` 调整，上限 128 MiB。
- **SB ANON FAKE**：默认准备并在窗口内填充 128 MiB 匿名页，每个 4 KiB 页
  放置 8 个 512 B fake fclone 槽，在 `spray_q` 之后、`decoy_fire_b` 之前
  执行。可用 `GHOSTSAM_UAR_ANON_FAKE_MB` 调整，上限 512 MiB。
- **POOL DONOR**：每次全量 sweep 在重新 arm 前反向 drain 1024 对 donor，
  并用 `g_flush_live_start` 区分本轮新 armed 的对，避免后续 topup 又把
  donor 排空。可用 `GHOSTSAM_UAR_POOL_DONOR` 调整。

hazard 危险区顺序为：

```text
reclaim_reserved_guards
  -> sb_pcp_prep_qcpu
  -> sb_prime_fire
  -> drain_guards
  -> spray_q
  -> sb_anon_spray
  -> decoy_fire_b
  -> purge
```

`SB ANON FAKE` 的模板不是照搬上游固定偏移，而是按当前 profile 的
`fclones_skb2_off`、`fclones_ref_off` 和 fclone span 生成。S9380
`s9380-fdzl4` 使用 `240/480`、span `0xF0`；上游固定的 `0xF8` 在本机已由
运行时校验正确拒绝。

### 2. 重做 decoy 的覆盖范围与生命周期

- decoy 池从 6144 提高到 8192 对，并在任何短建池时记录
  `DECOY_SHORTFALL` 后 fail-closed，不再带部分池进入危险窗口。
- hazardous root 后，`L` 同时避开 q_cpu 和 old_cpu；先在 old_cpu 分配
  1024 个 `B`，其他非 focus CPU 各 192 个，剩余 5824 个集中在 q_cpu。
- 主 kmalloc-512 spray 只保留 q_cpu 的 8192 个 txoption，删除其他 CPU 的
  重复 spray，减少建立时间与 `kfree_rcu` 尾部批量释放。
- flush 池保持 armed：常规轮次只做 top-up，周期性执行全量 sweep；sweep
  在清理 CPU 上 drain 旧池，再回到 q_cpu 重新 arm，避免在 q_cpu 上批量
  排空时把 stale slab 页推回 buddy。
- SAFE_MISS、写入未生效和 Stage C 触发后统一使用
  `decoy_dispose_after_purge()`：只 park 已被消费的对，完整对走 abortive
  close，避免 16384 个描述符和 8192 条 pending-L 队列长期常驻。

### 3. 减少尝试耗时并保留参数覆盖

- 恢复已被真机数据验证的 5 ms root-gate 轮询；此前延长到 50 ms 没有增加
  晚转换，却让每次缺少 root gate 的尝试额外消耗约 45 ms。
- Stage A/B/C 的快速时序池使用带权轮转：高频尝试集中在历史高命中的
  storm-64/80 形状，同时保留低权重尝试覆盖池尾，避免永久丢弃其他形状。
- 保留 20000 对象常驻 blind predrain 与每轮 1024 对象 top-up；新增
  `SB TRY_TOTAL`、`SB HAZARD_TIMING`、`SB DECOY_B_TIMING`、
  `SB ANON_FAKE_SPRAY`、`SB PRIME_*` 和 `POOL_DONOR_DRAINED` 等日志，
  用于区分准备、竞态、decoy fire 和 purge 各阶段。
- App 本地 UAR 的日志拉取间隔从 1.5 s 缩短到 100 ms，使 panic 前最后一条
  已记录日志更接近真实崩溃点。

### 4. 测试与构建产物校验

- 新增 `tools/uar_apk_payload_test.ps1`：只重新编译并替换
  `lib/arm64-v8a/libgsuar.so`，复用已签名模板，跳过 Kotlin、资源和 R8。
  该脚本从本次 `build.ninja` 解析精确输出，拒绝比源码旧的二进制，并在
  替换及重新签名后各校验一次 APK 内嵌 payload 的 SHA-256。
- 新增 `tools/uar_adb_shell_test.ps1`，用于快速 Shell 域预检；文档明确说明
  它不能替代最终 App 域验证。
- `ExploitViewModel` 将 UAR 日志刷新周期设为 100 ms，减少日志滞后。
- `tools/tests/test_uar_env_hygiene.py` 增加对上述机制、环境变量、日志标记、
  危险区顺序、profile 几何和 donor 生命周期的静态回归断言。

## 四次失败定位

| 日志 | 阶段 | 最后一个已记录位置 |
| --- | --- | --- |
| `ghostsam-trial13600.log` | Stage C C-try 1 | focus 5824 已发完，完整 `DECOY_FIRE` 摘要前 |
| `ghostsam-trial14408.log` | Stage B | focus 进度 2560/5824 |
| `ghostsam-trial21217.log` | Stage C C-try 1 | Stage B 已成功；focus 进度 2560/5824 |
| `ghostsam-trial21-fail.log` | Stage C C-try 9 | Stage B 已成功；focus 进度 3072/5824 |

四次都在 `SB ANON_FAKE_SPRAY` 之后、完整 `DECOY_FIRE` 之前中断。剩余优化
方向仍是缩短或进一步覆盖 focus decoy fire 窗口，而不是回退本轮三项机制。

## 构建与验证

- 最新 `libgsuar.so` SHA-256：
  `beebef2d24e10b0af8fac259ba5972bf030965d8a6b86bad4f3f8e21c905db98`
- 最新签名 APK SHA-256：
  `e50a8a51b334349a57dc50353ce07824c9d3fa1c58a9ae78a08f80ce2bca05c0`
- `py -3 tools/tests/test_uar_env_hygiene.py`：26 项通过。
- 每次真机测试前重新构建并安装 APK；脚本确认安装包内嵌 payload 与本次
  编译产物哈希一致。

## 回退

用户指定的兜底 payload 为
`909fc067d7d1506a2393055d000d8c896374936ad02f577464d23de039d6b3df`。
其签名 APK、payload 与对应源码已单独存档。本次 20 轮结果高于该兜底版本
上一组基线，因此保留当前版本，未启用回退。若后续取得更低成功率，应先
复核设备固件、profile 和 APK 内嵌哈希，再决定是否回退到该明确基线。
