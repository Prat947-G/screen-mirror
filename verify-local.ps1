param(
    [switch]$SkipEmulator
)

$ErrorActionPreference = "Stop"
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
$env:JAVA_HOME = "C:\Program Files\Java\jdk-23"
$env:ANDROID_HOME = "D:\tea"
$env:ANDROID_NDK_HOME = "D:\tea\ndk\27.3.13750724"
$env:GRADLE_USER_HOME = "D:\tea\.gradle-home"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

Write-Host "=== 1. Rust host test & clippy ==="
cargo test --manifest-path native-core\Cargo.toml
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo clippy --manifest-path native-core\Cargo.toml -- -D warnings
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo clippy --manifest-path native-core\Cargo.toml --target aarch64-linux-android -- -D warnings
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 2. Core-Protocol (Java 8 API guard) + Android Lint + Debug APK ==="
.\gradlew.bat :core-protocol:test :app:lintDebug :app:assembleDebug --no-daemon
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($SkipEmulator) {
    Write-Host "=== Skipping emulator check (-SkipEmulator) ==="
    exit 0
}

$adb = Join-Path $env:ANDROID_HOME "platform-tools\adb.exe"
$emu = Join-Path $env:ANDROID_HOME "emulator\emulator.exe"
$apk = Join-Path $root "app\build\outputs\apk\debug\app-x86_64-debug.apk"

Write-Host "=== 3. Emulator TV Receiver + Sender smoke check ==="
$avds = & $emu -list-avds
if (-not $avds) {
    Write-Host "No AVDs found; skipping emulator check."
    exit 0
}
$avd = ($avds | Select-Object -First 1).Trim()
Start-Process -FilePath $emu -ArgumentList "-avd",$avd,"-no-window","-no-audio","-no-boot-anim" -WindowStyle Hidden
& $adb wait-for-device
for ($i = 0; $i -lt 45; $i++) {
    $booted = (& $adb shell getprop sys.boot_completed 2>$null).Trim()
    if ($booted -eq "1") { break }
    Start-Sleep -Seconds 2
}

try {
    & $adb install -r $apk
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $adb logcat -c
    & $adb shell am start -n "com.screenmirror/.receiver.TvReceiverActivity"
    Start-Sleep -Seconds 3
    & $adb shell input keyevent 22
    Start-Sleep -Milliseconds 300
    & $adb shell input keyevent 23
    Start-Sleep -Seconds 1
    & $adb shell am start -n "com.screenmirror/.sender.SenderActivity"
    Start-Sleep -Seconds 2
    $errs = & $adb logcat -d -s AndroidRuntime:E ScreenMirror:* TvReceiver:* SenderActivity:*
    if ($errs) {
        Write-Host $errs
        exit 1
    }
    Write-Host "Emulator check PASSED (0 errors in logcat)."
} finally {
    & $adb emu kill | Out-Null
}
