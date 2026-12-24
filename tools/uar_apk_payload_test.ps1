[CmdletBinding()]
param(
    [string]$Serial,
    [switch]$SkipBuild,
    [switch]$SkipInstall,
    [switch]$Launch,
    [switch]$AllowStaleTemplate,
    [bool]$Slim = $true,
    [string]$KeepKsudVariant = "sukisu",
    [string]$SlimTemplate = "",
    [string]$TemplateApk = "$env:USERPROFILE\android-ndk-cache\dist\GhostSam-uar-opt6-signed.apk",
    [string]$OutputApk = "$env:USERPROFILE\android-ndk-cache\dist\GhostSam-uar-native-signed.apk",
    [string]$BuildDirectory = "",
    [string]$Ninja = "",
    [string]$AndroidSdk = "",
    [string]$Adb = "",
    [string]$Zipalign = "",
    [string]$Apksigner = "",
    [string]$Keystore = $env:GHOSTSAM_KEYSTORE,
    [string]$KeyAlias = "ghostsam",
    [string]$StorePass = $env:GHOSTSAM_KEYSTORE_PASS,
    [string]$KeyPass = $env:GHOSTSAM_KEY_PASS
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repo = Split-Path $PSScriptRoot -Parent
if (-not $AndroidSdk) {
    $AndroidSdk = if ($env:ANDROID_SDK_ROOT) {
        $env:ANDROID_SDK_ROOT
    } elseif ($env:ANDROID_HOME) {
        $env:ANDROID_HOME
    } else {
        Join-Path $env:USERPROFILE "android-sdk"
    }
}
if (-not $Adb) {
    $Adb = Join-Path $AndroidSdk "platform-tools\adb.exe"
}
if (-not $Zipalign) {
    $Zipalign = Get-ChildItem (Join-Path $AndroidSdk "build-tools") `
        -Recurse -Filter zipalign.exe |
        Sort-Object FullName -Descending |
        Select-Object -First 1 -ExpandProperty FullName
}
if (-not $Apksigner) {
    $tool = Get-ChildItem (Join-Path $AndroidSdk "build-tools") `
        -Recurse -Filter apksigner.bat |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if ($tool) {
        $Apksigner = $tool.FullName
    }
}
if (-not $Ninja) {
    $Ninja = Get-ChildItem (Join-Path $AndroidSdk "cmake") `
        -Recurse -Filter ninja.exe -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
}
if (-not $BuildDirectory) {
    $buildFile = Get-ChildItem (Join-Path $repo "app\app\.cxx") `
        -Recurse -Filter build.ninja |
        Where-Object { $_.FullName -match '\\arm64-v8a\\build\.ninja$' } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if (-not $buildFile) {
        throw "No configured arm64-v8a native build found. Run a Gradle native build once."
    }
    $BuildDirectory = $buildFile.DirectoryName
}

foreach ($item in @($Ninja, $Adb, $Zipalign, $Apksigner, $Keystore, $TemplateApk)) {
    if (-not $item -or -not (Test-Path -LiteralPath $item -PathType Leaf)) {
        throw "Required tool or file not found: $item"
    }
}
if (-not $StorePass -or -not $KeyPass) {
    throw "Set GHOSTSAM_KEYSTORE_PASS and GHOSTSAM_KEY_PASS, or pass -StorePass/-KeyPass."
}
$clock = [System.Diagnostics.Stopwatch]::StartNew()
$total = [System.Diagnostics.Stopwatch]::StartNew()

# The UAR loop only needs one ksud variant and one device family. Dropping the
# other bundled payload assets shrinks the APK from ~42 MB to ~11 MB, which is
# where nearly all of the install time goes.
if ($Slim) {
    $slimDir = Split-Path $OutputApk -Parent
    if ($SlimTemplate) {
        if (-not (Test-Path -LiteralPath $SlimTemplate -PathType Leaf)) {
            throw "Slim template not found: $SlimTemplate"
        }
        $TemplateApk = $SlimTemplate
    } else {
        $slimPath = Join-Path $slimDir "GhostSam-uar-slim-apk-$KeepKsudVariant.apk"
        $stale = (-not (Test-Path -LiteralPath $slimPath -PathType Leaf)) -or
            ((Get-Item -LiteralPath $slimPath).LastWriteTimeUtc -lt
             (Get-Item -LiteralPath $TemplateApk).LastWriteTimeUtc)
        if ($stale) {
            Write-Host "Building slim template ($KeepKsudVariant)..."
            $slimBuild = "$slimPath.tmp.apk"
            Copy-Item -LiteralPath $TemplateApk -Destination $slimBuild -Force
            $slimZip = [System.IO.Compression.ZipFile]::Open($slimBuild, "Update")
            try {
                foreach ($entry in @($slimZip.Entries)) {
                    $name = $entry.FullName
                    $isKsud = ($name -eq "assets/payloads/ksud/ksud") -or
                        ($name -like "assets/payloads/ksud/ksud-*")
                    $keepKsud = ($name -eq "assets/payloads/ksud/ksud-$KeepKsudVariant") -or
                        ($name -eq "assets/payloads/ksud/ksud" -and $KeepKsudVariant -eq "default")
                    $otherVendor = $name -match '^assets/payloads/(s22|s26|zf8)/'
                    if (($isKsud -and -not $keepKsud) -or $otherVendor) {
                        $entry.Delete()
                    }
                }
            } finally {
                $slimZip.Dispose()
            }
            Move-Item -LiteralPath $slimBuild -Destination $slimPath -Force
        }
        $TemplateApk = $slimPath
    }
    Write-Host ("Slim template: {0} ({1:n1} MB)" -f $TemplateApk,
        ((Get-Item -LiteralPath $TemplateApk).Length / 1MB))
}
if (-not $SkipBuild) {
    Write-Host "Building only native target gsuar..."
    & $Ninja -C $BuildDirectory gsuar
    if ($LASTEXITCODE -ne 0) {
        throw "Native gsuar build failed ($LASTEXITCODE)."
    }
}
Write-Host ("  build   : {0:n1}s" -f $clock.Elapsed.TotalSeconds); $clock.Restart()

# Resolve the exact link output recorded in the build.ninja that was just
# driven by ninja.  Picking the newest libgsuar.so anywhere under the build
# tree could silently package a stale binary from a different config/hash.
$ninjaFile = Join-Path $BuildDirectory "build.ninja"
$ansiEncoding = [System.Text.Encoding]::GetEncoding(
    [System.Globalization.CultureInfo]::CurrentCulture.TextInfo.ANSICodePage)
$runner = $null
foreach ($encoding in @([System.Text.Encoding]::UTF8, $ansiEncoding)) {
    $ninjaText = [System.IO.File]::ReadAllText($ninjaFile, $encoding)
    $runnerMatch = [regex]::Match($ninjaText, '(?m)^build gsuar: phony (.+)$')
    if (-not $runnerMatch.Success) {
        continue
    }
    $candidate = $runnerMatch.Groups[1].Value.Trim().Replace('$:', ':').Replace('$ ', ' ')
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        $runner = $candidate
        break
    }
}
if (-not $runner) {
    throw "build gsuar output not found or not produced (see $ninjaFile)"
}

function Get-Sha256Hex([string]$path) {
    (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Get-ZipEntrySha256Hex([string]$zipPath, [string]$entryName) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $entry = $archive.GetEntry($entryName)
        if (-not $entry) {
            throw "APK entry not found: $entryName"
        }
        $stream = $entry.Open()
        try {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $bytes = $sha.ComputeHash($stream)
                $hex = [System.BitConverter]::ToString($bytes) -replace '-', ''
                $hex.ToLowerInvariant()
            } finally {
                $sha.Dispose()
            }
        } finally {
            $stream.Dispose()
        }
    } finally {
        $archive.Dispose()
    }
}

$runnerInfo = Get-Item -LiteralPath $runner
$newestNativeSource = Get-ChildItem (Join-Path $repo "exploit") `
    -Recurse -File -Include *.c,*.h,*.inc,*.S |
    Sort-Object LastWriteTimeUtc -Descending |
    Select-Object -First 1
if ($newestNativeSource -and
    $runnerInfo.LastWriteTimeUtc -lt $newestNativeSource.LastWriteTimeUtc) {
    throw (("Refusing stale payload: libgsuar.so ({0:o}) is older than source " +
        "{1} ({2:o}). Re-run without -SkipBuild.") -f
        $runnerInfo.LastWriteTimeUtc, $newestNativeSource.FullName,
        $newestNativeSource.LastWriteTimeUtc)
}
$newestAppSource = Get-ChildItem (Join-Path $repo "app\app\src\main") `
    -Recurse -File |
    Sort-Object LastWriteTimeUtc -Descending |
    Select-Object -First 1
if (-not $AllowStaleTemplate -and $newestAppSource -and
    (Get-Item -LiteralPath $TemplateApk).LastWriteTimeUtc -lt
        $newestAppSource.LastWriteTimeUtc) {
    throw (("Template APK is older than app source {0} ({1:o}). Rebuild the " +
        "slim template so the APK contains the current app code, or pass " +
        "-AllowStaleTemplate for a native-only change.") -f
        $newestAppSource.FullName, $newestAppSource.LastWriteTimeUtc)
}
$runnerHash = Get-Sha256Hex $runner

$outputDirectory = Split-Path $OutputApk -Parent
if ($outputDirectory) {
    New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null
}
$unsigned = "$OutputApk.unsigned.tmp.apk"
$aligned = "$OutputApk.aligned.tmp.apk"
Copy-Item -LiteralPath $TemplateApk -Destination $unsigned -Force

Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open($unsigned, "Update")
try {
    foreach ($entry in @($zip.Entries)) {
        if ($entry.FullName -eq "lib/arm64-v8a/libgsuar.so" -or
            $entry.FullName -match '^META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|DSA|EC))$') {
            $entry.Delete()
        }
    }
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
        $zip,
        $runner,
        "lib/arm64-v8a/libgsuar.so",
        [System.IO.Compression.CompressionLevel]::Optimal
    ) | Out-Null
} finally {
    $zip.Dispose()
}
$embeddedHash = Get-ZipEntrySha256Hex $unsigned "lib/arm64-v8a/libgsuar.so"
if ($embeddedHash -ne $runnerHash) {
    throw "Packaged libgsuar.so hash mismatch: built=$runnerHash apk=$embeddedHash"
}
Write-Host ("  swap    : {0:n1}s" -f $clock.Elapsed.TotalSeconds); $clock.Restart()

& $Zipalign -P 16 -f 4 $unsigned $aligned
if ($LASTEXITCODE -ne 0) {
    throw "zipalign failed ($LASTEXITCODE)."
}
Write-Host ("  align   : {0:n1}s" -f $clock.Elapsed.TotalSeconds); $clock.Restart()
& $Apksigner sign `
    --v2-signing-enabled true `
    --v3-signing-enabled true `
    --ks $Keystore `
    --ks-key-alias $KeyAlias `
    --ks-pass "pass:$StorePass" `
    --key-pass "pass:$KeyPass" `
    --out $OutputApk `
    $aligned
if ($LASTEXITCODE -ne 0) {
    throw "apksigner failed ($LASTEXITCODE)."
}
$signedHash = Get-ZipEntrySha256Hex $OutputApk "lib/arm64-v8a/libgsuar.so"
if ($signedHash -ne $runnerHash) {
    throw "Signed APK libgsuar.so hash mismatch: built=$runnerHash apk=$signedHash"
}
Write-Host ("  sign    : {0:n1}s" -f $clock.Elapsed.TotalSeconds); $clock.Restart()

Write-Host "Runner : $runner"
Write-Host "APK    : $OutputApk"
Write-Host ("Payload: libgsuar.so sha256={0} (embedded copy verified)" -f $runnerHash)
if (-not $SkipInstall) {
    if (-not $Serial) {
        $online = @(
            & $Adb devices |
                Select-String -Pattern '^(\S+)\s+device$' |
                ForEach-Object { $_.Matches[0].Groups[1].Value }
        )
        if ($online.Count -ne 1) {
            throw "Expected exactly one online ADB device; pass -Serial. Online: $($online -join ', ')"
        }
        $Serial = $online[0]
    }
    # The exploit deliberately reboots while the test is running.  Do not use
    # adb's incremental installer here: an uncommitted incremental session can
    # leave the package without launchable components after the reboot.
    & $Adb -s $Serial install --no-incremental -r -d $OutputApk
    if ($LASTEXITCODE -ne 0) {
        throw "adb install failed ($LASTEXITCODE)."
    }
    Write-Host ("  install : {0:n1}s" -f $clock.Elapsed.TotalSeconds); $clock.Restart()
    if ($Launch) {
        & $Adb -s $Serial shell monkey -p com.snothin.ghostsam `
            -c android.intent.category.LAUNCHER 1 | Out-Host
    }
}
Write-Host ("  total   : {0:n1}s" -f $total.Elapsed.TotalSeconds)
