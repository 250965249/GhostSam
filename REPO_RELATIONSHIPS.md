# 仓库关系：GhostSam 与三个 KernelSU producer fork

> 核对日期：2026-12-21。依据：GitHub REST API 的 `fork` / `parent` / `source` /
> `default_branch` 字段，以及本仓库 `.github/workflows/auto-build.yml` 的取数代码。

## 一句话

`250965249/GhostSam` 是 `snothin/GhostSam` 的 fork，负责 APK 的总装与发布——
它自己不编译内核。APK 里打包的三个 ksud 载荷，分别来自同账号下三个独立的
producer fork：`250965249/KernelSU`、`250965249/KernelSU-Next`、`250965249/SukiSU-Ultra`。

## Fork 血缘

```
tiann/KernelSU                 ──fork──▶ snothin/KernelSU        ──fork──▶ 250965249/KernelSU        [samsung]
KernelSU-Next/KernelSU-Next    ──fork──▶ snothin/KernelSU-Next   ──fork──▶ 250965249/KernelSU-Next   [samsung]
SukiSU-Nova/SukiSU-Nova        ──fork──▶ 250965249/SukiSU-Ultra            [samsung]
snothin/GhostSam               ──fork──▶ 250965249/GhostSam                [Ci]
```

| 仓库 | GitHub fork parent | fork source（根） | 默认分支 | 在 GhostSam 体系里的角色 |
| --- | --- | --- | --- | --- |
| `250965249/GhostSam` | `snothin/GhostSam` | `snothin/GhostSam` | `Ci` | 消费端：收三个载荷 → 打 APK → 发布 |
| `250965249/KernelSU` | `snothin/KernelSU` | `tiann/KernelSU` | `samsung` | producer：`default` 变体 |
| `250965249/KernelSU-Next` | `snothin/KernelSU-Next` | `KernelSU-Next/KernelSU-Next` | `samsung` | producer：`next` 变体 |
| `250965249/SukiSU-Ultra` | `SukiSU-Nova/SukiSU-Nova` | `SukiSU-Nova/SukiSU-Nova` | `samsung` | producer：`sukisu` 变体 |

几点说明：

- `snothin/KernelSU`、`snothin/KernelSU-Next` 是原版 GhostSam 作者 snothin 的
  Samsung 适配 fork（原版 GhostSam 的 ksud 来源）。本账号这两个 fork **fork 自
  snothin 的 fork**，所以 GitHub 的 `source` 显示为根官方仓库 `tiann/KernelSU` /
  `KernelSU-Next/KernelSU-Next`，`parent` 显示 `snothin/...`。
- `250965249/SukiSU-Ultra` 直接 fork 自 `SukiSU-Nova/SukiSU-Nova`，中间没有 snothin 层。
  `SukiSU-Ultra/SukiSU-Ultra` 是 `SukiSU-Nova/SukiSU-Nova` 的旧名（GitHub 301 重定向），
  所以 fork 的 parent/source 显示为 `SukiSU-Nova/SukiSU-Nova`。
- 第四个变体 `maplesu` 的 producer 是 `250965249/MapleSU`（fork 自 `FengQiuFQ/MapleSU`），
  不属于本页三个 KernelSU 系 producer，这里只记名。

## 数据流：谁向谁供什么

```
tiann/KernelSU main         ─▶ 250965249/KernelSU samsung      ─▶ latest-ksud ─▶ assets/payloads/ksud/ksud         (default)
KernelSU-Next dev           ─▶ 250965249/KernelSU-Next samsung ─▶ latest-ksud ─▶ assets/payloads/ksud/ksud-next    (next)
SukiSU-Nova main            ─▶ 250965249/SukiSU-Ultra samsung  ─▶ latest-ksud ─▶ assets/payloads/ksud/ksud-sukisu  (sukisu)
snothin/GhostSam main       ─▶ 250965249/GhostSam Ci（sync）   ─▶ auto-YYYYMMDD-HHMM release
```

| variant | producer 仓库 | 上游 ref | producer 的 `latest-ksud` 资产 | GhostSam APK 内路径 |
| --- | --- | --- | --- | --- |
| `default` | `250965249/KernelSU` | `tiann/KernelSU` `main` | `ksud-default-aarch64` + `.version` | `app/app/src/main/assets/payloads/ksud/ksud` |
| `next` | `250965249/KernelSU-Next` | `KernelSU-Next/KernelSU-Next` `dev` | `ksud-next-aarch64` + `.version` | `.../payloads/ksud/ksud-next` |
| `sukisu` | `250965249/SukiSU-Ultra` | `SukiSU-Nova/SukiSU-Nova` `main` | `ksud-sukisu-aarch64` + `.version` | `.../payloads/ksud/ksud-sukisu` |

流程：

1. producer fork 的 `auto-sync-build.yml`（schedule 或 push `.github/ci-trigger`）把
   上游同名分支 merge 进自己的 `samsung` 分支（带 Samsung delta），编 8-KMI LKM +
   ksuinit + aarch64 ksud，发布 `latest-ksud` release（`ksud-<variant>-aarch64` 和
   `.version` sidecar）。
2. `250965249/GhostSam` 的 `auto-build.yml`：
   - `sync` job → 把 `snothin/GhostSam` 的 `main` 合进自己的 `Ci`（默认分支）；
   - `build` job → 从三个 producer 的 `latest-ksud` 下载 `ksud-<variant>-aarch64`，落到
     `app/app/src/main/assets/payloads/ksud/`，生成 `versions.properties` 与
     `payloads.lock.json`（其中的 `source` 字段记的就是 producer 仓库名）；
   - `publish` job → 打 `GhostSam_<时间戳>.apk` 并发布 `auto-<YYYYMMDD-HHMM>` release。
3. 管理器 APK 不来自这三个 fork：KernelSU 管理器取自 `tiann/KernelSU` 的 CI、
   KernelSU-Next 取自 `KernelSU-Next/KernelSU-Next` 的 CI、SukiSU 取自
   `SukiSU-Nova/SukiSU-Nova` 的 v3.0.0 release（maplesu 取自 `250965249/MapleSU` CI）。

## 边界：不是哪种关系

- 三个 producer **不是** GhostSam 的子目录、submodule，也不是它的 branch。四个仓库
  各自独立，靠 `latest-ksud` 的 release 资产和 `payloads.lock.json` 的 `source` 字段衔接。
- 三个 producer 之间互不依赖，互不 fork。
- GhostSam 的 `auto-build.yml` 只读取 producer 的 release，不向 producer 写代码。
- 官方仓库（`tiann/KernelSU`、`KernelSU-Next/KernelSU-Next`、`SukiSU-Nova/SukiSU-Nova`）
  不是本账号的 fork，只是 producer 的同步源。

## 如何核对

```bash
gh api repos/250965249/GhostSam       --jq '{fork,parent:.parent.full_name,source:.source.full_name,default_branch}'
gh api repos/250965249/KernelSU       --jq '{fork,parent:.parent.full_name,source:.source.full_name,default_branch}'
gh api repos/250965249/KernelSU-Next  --jq '{fork,parent:.parent.full_name,source:.source.full_name,default_branch}'
gh api repos/250965249/SukiSU-Ultra   --jq '{fork,parent:.parent.full_name,source:.source.full_name,default_branch}'
```

期望输出（2026-12-21 实测）：四个仓库 `fork: true`，`parent`/`source`/`default_branch`
与上表逐行一致。相关：构建体系细节见 README 的 Fork Build & Maintenance 章节，
事故记录见 [CI_INCIDENTS.md](CI_INCIDENTS.md)。
