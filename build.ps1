$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$env:GOPROXY = "https://proxy.golang.org,direct"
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
    $rcDir = Join-Path $root "cmd\kordon"
    $rcPath = Join-Path $rcDir "kordon.rc"
    $manifestPath = Join-Path $rcDir "kordon.exe.manifest"
    $iconPath = Join-Path $rcDir "kordon.ico"
    $sysoPath = Join-Path $rcDir "kordon_windows_amd64.syso"

    $windresExe = $null
    $windresCmd = Get-Command windres -ErrorAction SilentlyContinue
    if ($windresCmd) {
        $windresExe = $windresCmd.Source
    } elseif (Test-Path "C:\Strawberry\c\bin\windres.exe") {
        $windresExe = "C:\Strawberry\c\bin\windres.exe"
    }

    if ($windresExe -and (Test-Path $rcPath)) {
        Write-Host "[1/5] Compiling Windows icon & UAC manifest resource..." -ForegroundColor Cyan
        Push-Location $rcDir
        try {
            & $windresExe -O coff -F pe-x86-64 -i kordon.rc -o kordon_windows_amd64.syso
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally {
            Pop-Location
        }
    } else {
        if (-not (Test-Path $sysoPath)) {
            throw "Missing $sysoPath and windres.exe not found (refusing to build without UAC manifest/icon)."
        }
        $sysoTime = (Get-Item $sysoPath).LastWriteTimeUtc
        foreach ($src in @($rcPath, $manifestPath, $iconPath)) {
            if ((Test-Path $src) -and (Get-Item $src).LastWriteTimeUtc -gt $sysoTime) {
                throw "Stale $sysoPath (older than $src) and windres.exe not found."
            }
        }
        Write-Host "[1/5] Using up-to-date $sysoPath (windres not installed)." -ForegroundColor DarkGray
    }

    Write-Host "[2/5] Verifying Go modules (read-only)..." -ForegroundColor Cyan
    & $goExe mod verify
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[3/5] Running go vet..." -ForegroundColor Cyan
    & $goExe vet ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[4/5] Running unit tests with race detector..." -ForegroundColor Cyan
    & $goExe test -race -timeout 90s -count=1 ./engine/... ./internal/...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    # Pass explicit .go files for cmd/kordon so kordon_windows_amd64.syso (requireAdministrator manifest)
    # does not block running unit tests from a non-elevated shell; step [5/5] links .syso into Kordon.exe.
    $cmdGoFiles = Get-ChildItem (Join-Path $root "cmd\kordon") -Filter "*.go" | Where-Object { $_.Name -notlike "*_other.go" } | ForEach-Object { $_.FullName }
    & $goExe test -race -timeout 90s -count=1 $cmdGoFiles
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[5/5] Building standalone Kordon.exe (-H=windowsgui, embedded engine + UI + icon + UAC)..." -ForegroundColor Cyan
    $distDir = Join-Path $root "dist"
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    $distExe = Join-Path $distDir "Kordon.exe"

    # If dist\Kordon.exe is currently running/locked, rotate it to .old so the fresh binary can be written cleanly.
    if (Test-Path $distExe) {
        $canOverwrite = $false
        try {
            $fs = [System.IO.File]::Open($distExe, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            $fs.Close()
            $canOverwrite = $true
        } catch {
            $canOverwrite = $false
        }
        if (-not $canOverwrite) {
            $oldExe = "$distExe.old"
            if (Test-Path $oldExe) {
                Remove-Item -Force -Path $oldExe -ErrorAction SilentlyContinue
            }
            if (Test-Path $oldExe) {
                $oldExe = "$distExe." + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + ".old"
            }
            Move-Item -Force -Path $distExe -Destination $oldExe
            Write-Host "Note: running dist\Kordon.exe rotated to $(Split-Path -Leaf $oldExe)" -ForegroundColor Yellow
        }
    }

    & $goExe build -trimpath -ldflags "-s -w -H=windowsgui" -o $distExe .\cmd\kordon
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $hash = (Get-FileHash -Algorithm SHA256 -Path $distExe).Hash.ToLowerInvariant()
    $sumsPath = Join-Path $distDir "SHA256SUMS.txt"
    [System.IO.File]::WriteAllText($sumsPath, "$hash  Kordon.exe`n", (New-Object System.Text.UTF8Encoding($false)))

    # Refresh root kordon.exe only when not locked by an active instance
    $rootExe = Join-Path $root "kordon.exe"
    try {
        Copy-Item -Force -Path $distExe -Destination $rootExe
        Write-Host "Updated root binary: $rootExe" -ForegroundColor DarkGray
    } catch {
        Write-Warning "kordon.exe is currently in use - latest build is ready at $distExe"
    }

    $sizeMB = [math]::Round((Get-Item $distExe).Length / 1MB, 2)
    Write-Host "Build succeeded: $distExe ($sizeMB MB)" -ForegroundColor Green
    Write-Host "SHA-256: $hash (saved to $sumsPath)" -ForegroundColor Green
} finally {
    Pop-Location
}
