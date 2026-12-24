# ADB payload test paths

The fastest loop depends on which execution domain must be checked.

## Shell precheck

`tools/uar_adb_shell_test.ps1` pushes `preload.so`, `su_daemon` and
`ksud-sukisu`, runs the UAR Shell backend with `LD_PRELOAD`, and saves the
complete output under `Uar\`.

```powershell
.\tools\uar_adb_shell_test.ps1
```

This takes seconds and is useful for checking compilation, Stage B ordering,
decoy completion and whether the dangerous reclaim path immediately crashes.
It does **not** reproduce the final App-domain heap and process layout, so it
cannot replace App-hosted validation before release.

## Native-only App-domain regression

`tools/uar_apk_payload_test.ps1` rebuilds only the CMake target `gsuar`
(`libgsuar.so`), replaces that single entry in an already signed template APK,
zipaligns and re-signs it, then installs it with data preserved. It skips the
Kotlin compiler, Android resources and R8.

```powershell
$env:GHOSTSAM_KEYSTORE = 'C:\path\ghostsam-test.jks'
$env:GHOSTSAM_KEYSTORE_PASS = '...'
$env:GHOSTSAM_KEY_PASS = '...'
.\tools\uar_apk_payload_test.ps1 -Launch
```

`-TemplateApk` defaults to the locally installed build 85 base APK. Pass a
different signed APK when that file is no longer present. The installed app
must have the same signing certificate. The script keeps the template's
version code and application data, so open GhostSam and start the UAR run as
usual after installation.

This still installs an APK, but avoids the expensive full Android build. A
true push-only App-domain loop would require a separate test-only payload
shuttle inside the App process; that entry point is not present in the current
release APK and should not be added to production solely for benchmark speed.

## Build freshness guarantees

Every run of `uar_apk_payload_test.ps1` now checks that the APK really carries
the code that was just built:

- the `gsuar` link output is resolved from the exact `build.ninja` that ninja
  just drove (UTF-8 and system ANSI path encodings are both accepted), instead
  of picking the newest `libgsuar.so` anywhere under the build tree;
- a `libgsuar.so` older than the newest `exploit/**` source file is rejected
  (remove `-SkipBuild` and rebuild);
- a template APK older than the newest file under `app/app/src/main` is
  rejected, because the template carries the Kotlin/Java DEX and resources.
  Pass `-AllowStaleTemplate` only when the app layer genuinely did not change;
- after replacing `lib/arm64-v8a/libgsuar.so` and again after signing, the
  script hashes the embedded entry and compares it with the freshly built
  binary. The verified hash is printed as
  `Payload: libgsuar.so sha256=... (embedded copy verified)`.

To confirm the build that is actually installed on the phone, pull the path
printed by `adb shell pm path com.snothin.ghostsam` and hash
`lib/arm64-v8a/libgsuar.so` from that APK; it must equal the printed hash.

## Why the payload cannot be pushed

`libgsuar.so` is the payload itself, and the App launches it straight from
`nativeLibraryDir` (`lib/arm64-v8a/`). That directory is only writable through
an install. On the test device (targetSdk 36, SELinux enforcing) the
`untrusted_app` domain has no `execute` permission on `app_data_file` and cannot
read `/data/local/tmp`, so a pushed `.so` cannot be dlopen'd or execve'd from
App storage. `uar_adb_shell_test.ps1` is the push-only path, but it runs in the
shell domain and therefore cannot stand in for App-hosted validation.

## Slim template

The slow part is the install, not the build. The stock template is ~42 MB
because it bundles four ksud variants and four device families. The UAR loop
needs one of each, so `uar_apk_payload_test.ps1` now builds a cached slim
template (~9 MB) that keeps `ksud-sukisu` and the s9380 payload, then swaps,
aligns, signs and installs that.

```powershell
.\tools\uar_apk_payload_test.ps1 -Serial <serial>
```

`-Slim` defaults to `$true`; disable it with `-Slim:$false`. Use
`-KeepKsudVariant default|next|sukisu|maplesu` when the device under test uses a
different variant, or `-SlimTemplate <apk>` to reuse a prepared template. The
template is rebuilt automatically when the source template is newer.

Measured on the S9380 over wireless ADB (single run, build included):

| stage | stock template (42 MB) | slim template (9.2 MB) |
| --- | --- | --- |
| build (`gsuar`) | 1.4 s | 1.4 s |
| swap + sign | ~1.1 s | 0.6 s |
| install | 6.5-11.1 s | 3.6 s |
| whole loop | 8.7 s (`-SkipBuild`) | 5.7 s (with build) |

The script prints per-stage timings for every run, and the install stays
`--no-incremental` because the exploit can reboot mid-install.
