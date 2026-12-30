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

$results = New-Object System.Collections.Generic.List[object]

function Add-CheckResult {
    param([string]$Name, [bool]$Passed, [string]$Detail)
    $results.Add([pscustomobject]@{ Name = $Name; Passed = $Passed; Detail = $Detail })
    if ($Passed) {
        Write-Host ("[PASS] {0}: {1}" -f $Name, $Detail) -ForegroundColor Green
    } else {
        Write-Host ("[FAIL] {0}: {1}" -f $Name, $Detail) -ForegroundColor Red
    }
}

Push-Location $root
try {
    # 1. go mod verify
    & $goExe mod verify | Out-Host
    Add-CheckResult "1. go mod verify" ($LASTEXITCODE -eq 0) "exit=$LASTEXITCODE"

    # 2. go vet ./...
    & $goExe vet ./... | Out-Host
    Add-CheckResult "2. go vet ./..." ($LASTEXITCODE -eq 0) "exit=$LASTEXITCODE"

    # 3. go test -race -timeout 90s -count=1 ./...
    & $goExe test -race -timeout 90s -count=1 ./engine/... ./internal/... | Out-Host
    $testRc = $LASTEXITCODE
    if ($testRc -eq 0) {
        $cmdGoFiles = Get-ChildItem (Join-Path $root "cmd\kordon") -Filter "*.go" | Where-Object { $_.Name -notlike "*_other.go" } | ForEach-Object { $_.FullName }
        & $goExe test -race -timeout 90s -count=1 $cmdGoFiles | Out-Host
        $testRc = $LASTEXITCODE
    }
    Add-CheckResult "3. go test -race ./..." ($testRc -eq 0) "exit=$testRc"

    # 4. staticcheck ./...
    $goPath = (& $goExe env GOPATH).Trim()
    $scExe = Join-Path $goPath "bin\staticcheck.exe"
    if (Test-Path $scExe) {
        & $scExe ./... | Out-Host
    } else {
        $scCmd = Get-Command staticcheck -ErrorAction SilentlyContinue
        if ($scCmd) {
            & $scCmd.Source ./... | Out-Host
        } else {
            & $goExe run honnef.co/go/tools/cmd/staticcheck@latest ./... | Out-Host
        }
    }
    Add-CheckResult "4. staticcheck ./..." ($LASTEXITCODE -eq 0) "exit=$LASTEXITCODE"

    # 5. govulncheck ./...
    $gvExe = Join-Path $goPath "bin\govulncheck.exe"
    if (Test-Path $gvExe) {
        & $gvExe ./... | Out-Host
    } else {
        $gvCmd = Get-Command govulncheck -ErrorAction SilentlyContinue
        if ($gvCmd) {
            & $gvCmd.Source ./... | Out-Host
        } else {
            & $goExe run golang.org/x/vuln/cmd/govulncheck@latest ./... | Out-Host
        }
    }
    Add-CheckResult "5. govulncheck ./..." ($LASTEXITCODE -eq 0) "exit=$LASTEXITCODE"

    # 6. Go static LPE / TLS scan (non-test .go files)
    $goFiles = Get-ChildItem -Path $root -Recurse -Filter "*.go" -File | Where-Object {
        $_.Name -notlike "*_test.go" -and $_.FullName -notlike "*\.git\*"
    }
    $scanHits = New-Object System.Collections.Generic.List[string]
    $bareCmdPattern = 'exec\.Command(?:Context)?\(\s*(?:[^,"()]+\s*,\s*)?"(?:netsh|powershell|sc|schtasks|reg|ipconfig|taskkill|rundll32)(?:\.exe)?"'
    foreach ($f in $goFiles) {
        $lines = [System.IO.File]::ReadAllLines($f.FullName, [System.Text.Encoding]::UTF8)
        $isWinsys = $f.FullName -like "*\internal\winsys\*"
        for ($i = 0; $i -lt $lines.Length; $i++) {
            $ln = $lines[$i]
            if ($ln -match '^\s*//') { continue }
            $rel = $f.FullName.Substring($root.Length).TrimStart('\')
            if ($ln -match '\bsyscall\.NewLazyDLL\b') {
                $scanHits.Add("${rel}:$($i+1): syscall.NewLazyDLL")
            }
            if ($ln -match 'InsecureSkipVerify\s*:\s*true') {
                $scanHits.Add("${rel}:$($i+1): InsecureSkipVerify: true")
            }
            if (-not $isWinsys -and $ln -match $bareCmdPattern) {
                $scanHits.Add("${rel}:$($i+1): bare system exec.Command")
            }
        }
    }
    if ($scanHits.Count -eq 0) {
        Add-CheckResult "6. Go LPE/TLS static scan" $true "0 hits across $($goFiles.Count) files"
    } else {
        Add-CheckResult "6. Go LPE/TLS static scan" $false ($scanHits -join "; ")
    }

    # 7. WebUI JS syntax check & XSS sink scan
    $htmlPath = Join-Path $root "internal\webui\ui\index.html"
    $html = [System.IO.File]::ReadAllText($htmlPath, [System.Text.Encoding]::UTF8)
    $m = [regex]::Match($html, '(?s)<script>(.*?)</script>')
    if (-not $m.Success) {
        Add-CheckResult "7. WebUI JS & XSS scan" $false "missing <script> block"
    } else {
        $js = $m.Groups[1].Value
        $tmpJs = Join-Path $env:TEMP ("kordon_ui_check_" + [guid]::NewGuid().ToString("N") + ".js")
        $nodeOk = $false
        try {
            [System.IO.File]::WriteAllText($tmpJs, $js, (New-Object System.Text.UTF8Encoding($false)))
            $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
            if (-not $nodeCmd) {
                throw "node.exe not found in PATH"
            }
            & $nodeCmd.Source --check $tmpJs | Out-Host
            $nodeOk = ($LASTEXITCODE -eq 0)
        } finally {
            Remove-Item -Force -ErrorAction SilentlyContinue $tmpJs
        }
        $xssHits = New-Object System.Collections.Generic.List[string]
        foreach ($pat in @('\beval\s*\(', '\bnew\s+Function\s*\(', '\bdocument\.write\s*\(', '\binsertAdjacentHTML\b', '\bouterHTML\b')) {
            if ($js -match $pat) { $xssHits.Add($pat) }
        }
        $ok7 = $nodeOk -and ($xssHits.Count -eq 0)
        $detail7 = if ($ok7) { "node --check ok, 0 forbidden sinks" } else { "nodeOk=$nodeOk, sinks=$($xssHits -join ',')" }
        Add-CheckResult "7. WebUI JS & XSS scan" $ok7 $detail7
    }

    # 8. Version & Windows resource freshness check
    $updaterPath = Join-Path $root "internal\updater\updater.go"
    $rcPath = Join-Path $root "cmd\kordon\kordon.rc"
    $manifestPath = Join-Path $root "cmd\kordon\kordon.exe.manifest"
    $iconPath = Join-Path $root "cmd\kordon\kordon.ico"
    $sysoPath = Join-Path $root "cmd\kordon\kordon_windows_amd64.syso"

    $updText = [System.IO.File]::ReadAllText($updaterPath, [System.Text.Encoding]::UTF8)
    $verMatch = [regex]::Match($updText, 'const\s+CurrentVersion\s*=\s*"([^"]+)"')
    $resIssues = New-Object System.Collections.Generic.List[string]
    if (-not $verMatch.Success) {
        $resIssues.Add("CurrentVersion not found")
    } else {
        $ver = $verMatch.Groups[1].Value
        $ver4 = "$ver.0"
        $verComma = ($ver4 -replace '\.', ',')
        $rcText = [System.IO.File]::ReadAllText($rcPath, [System.Text.Encoding]::UTF8)
        $mfText = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8)
        if ($rcText -notmatch [regex]::Escape("FILEVERSION $verComma")) { $resIssues.Add("kordon.rc FILEVERSION != $verComma") }
        if ($rcText -notmatch [regex]::Escape("PRODUCTVERSION $verComma")) { $resIssues.Add("kordon.rc PRODUCTVERSION != $verComma") }
        if ($rcText -notmatch [regex]::Escape("`"FileVersion`", `"$ver4`"")) { $resIssues.Add("kordon.rc FileVersion != $ver4") }
        if ($rcText -notmatch [regex]::Escape("`"ProductVersion`", `"$ver4`"")) { $resIssues.Add("kordon.rc ProductVersion != $ver4") }
        if ($mfText -notmatch [regex]::Escape("version=`"$ver4`"")) { $resIssues.Add("manifest version != $ver4") }
        if (-not (Test-Path $sysoPath)) {
            $resIssues.Add("missing kordon_windows_amd64.syso")
        } else {
            $sysoTime = (Get-Item $sysoPath).LastWriteTimeUtc
            foreach ($src in @($rcPath, $manifestPath, $iconPath)) {
                if ((Test-Path $src) -and (Get-Item $src).LastWriteTimeUtc -gt $sysoTime) {
                    $resIssues.Add("syso older than $(Split-Path -Leaf $src)")
                }
            }
        }
    }
    if ($resIssues.Count -eq 0) {
        Add-CheckResult "8. Version & Windows resources" $true "v$($verMatch.Groups[1].Value) in sync, syso fresh"
    } else {
        Add-CheckResult "8. Version & Windows resources" $false ($resIssues -join "; ")
    }

    # 9. Lua hygiene check
    $luaFiles = @("kordon-brain.lua", "wssize-retry.lua", "quic-upgrade.lua")
    $luaIssues = New-Object System.Collections.Generic.List[string]
    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    foreach ($lf in $luaFiles) {
        $lp = Join-Path $root ("engine\lua\" + $lf)
        if (-not (Test-Path $lp)) {
            $luaIssues.Add("missing $lf")
            continue
        }
        $bytes = [System.IO.File]::ReadAllBytes($lp)
        if ($bytes.Length -eq 0) {
            $luaIssues.Add("empty $lf")
            continue
        }
        try {
            $text = $strictUtf8.GetString($bytes)
        } catch {
            $luaIssues.Add("invalid UTF-8 in $lf")
            continue
        }
        if ($text.Contains('h:find("youtube.com")')) {
            $luaIssues.Add("substring youtube.com match in $lf")
        }
    }
    if ($luaIssues.Count -eq 0) {
        Add-CheckResult "9. Lua hygiene" $true "3 scripts valid UTF-8, clean host matching"
    } else {
        Add-CheckResult "9. Lua hygiene" $false ($luaIssues -join "; ")
    }

    Write-Host ""
    $passed = ($results | Where-Object { $_.Passed }).Count
    $total = $results.Count
    Write-Host "=== Audit Check Summary: $passed / $total PASS ===" -ForegroundColor $(if ($passed -eq $total) { "Green" } else { "Red" })
    if ($passed -ne $total) { exit 1 }
    exit 0
} finally {
    Pop-Location
}
