$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$env:GOPROXY = "https://proxy.golang.org,https://goproxy.cn,direct"
$env:GOSUMDB = "sum.golang.org"

$goCmd = Get-Command go -ErrorAction SilentlyContinue
if ($goCmd) {
    $goExe = $goCmd.Source
} else {
    $portableGo = Join-Path (Split-Path -Parent $root) "toolchain\go\bin\go.exe"
    if (Test-Path $portableGo) {
        $goExe = $portableGo
    } else {
        throw "Go toolchain not found in PATH or ..\toolchain\go\bin\go.exe"
    }
}

Push-Location $root
try {
    $windres = Get-Command windres -ErrorAction SilentlyContinue
    if ($windres -and (Test-Path (Join-Path $root "cmd\kordon\kordon.rc"))) {
        Write-Host "[1/5] Compiling Windows icon & UAC manifest resource..." -ForegroundColor Cyan
        Push-Location (Join-Path $root "cmd\kordon")
        try {
            & $windres.Source -i kordon.rc -O coff -o kordon_windows_amd64.syso
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally {
            Pop-Location
        }
    }

    Write-Host "[2/5] Tidying go.mod..." -ForegroundColor Cyan
    & $goExe mod tidy
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[3/5] Running go vet..." -ForegroundColor Cyan
    & $goExe vet ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[4/5] Running unit tests with race detector..." -ForegroundColor Cyan
    & $goExe test -race -count=1 ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[5/5] Building standalone Kordon.exe (-H=windowsgui, embedded engine + UI + icon + UAC)..." -ForegroundColor Cyan
    $distDir = Join-Path $root "dist"
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    $distExe = Join-Path $distDir "Kordon.exe"

    & $goExe build -trimpath -ldflags "-s -w -H=windowsgui" -o $distExe .\cmd\kordon
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    # Also refresh root kordon.exe when not locked by an active instance
    $rootExe = Join-Path $root "kordon.exe"
    try {
        Copy-Item -Force -Path $distExe -Destination $rootExe
        Write-Host "Updated root binary: $rootExe" -ForegroundColor DarkGray
    } catch {
        Write-Host "Note: root kordon.exe is currently running; new single-file build is ready at $distExe" -ForegroundColor Yellow
    }

    $sizeMB = [math]::Round((Get-Item $distExe).Length / 1MB, 2)
    Write-Host "Build succeeded: $distExe ($sizeMB MB)" -ForegroundColor Green
} finally {
    Pop-Location
}
