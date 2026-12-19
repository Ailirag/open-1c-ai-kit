<#
.SYNOPSIS
    Установщик, обновление и диагностика open-1c-ai-kit (и зависимых репо onec-lite, cc-1c-skills) для DSH, Codex и Antigravity.
#>
[CmdletBinding()]
param(
    [ValidateSet("init", "doctor", "mcp-setup", "update")]
    [string]$Command = "doctor",
    [string]$Clients = "dsh,codex,antigravity",
    [string]$Roles = "all",
    [string]$ProjectRoot = ".",
    [string]$OneCLiteRoot = "",
    [string]$OneCLiteWorkspace = "",
    [string]$OneCLiteCmd = "",
    [ValidateSet("local_stdio", "shared_http")]
    [string]$OneCLiteMode = "local_stdio",
    [ValidateSet("full", "lean", "review")]
    [string]$OneCLiteProfile = "full",
    [string]$OneCLitePlatformVersion = "",
    [string]$OneCLiteUrl = "",
    [string]$OneCLiteTokenEnv = "",
    [string]$OneCLiteFtsDir = "",
    [string]$OneCLiteState = "",
    [string]$InstallBaseDir = "",
    [string]$ToolsMirrorUrl = "",
    [string]$StandsFile = "",
    [string]$StandUrl = "",
    [string]$StandRole = "dev",
    [string]$StandUser = "",
    [string]$BslExe = "",
    [int]$BslHeapMb = 0,
    [string]$BslEngine = "",
    [string]$CodexConfig = "",
    [string]$AgyConfig = "",
    [string]$DshBundleDir = "",
    [string]$DshProfileDir = "",
    [string]$GlobalSkillsDir = "",
    [string]$ReposDir = "",
    [string]$OneCLiteRepoPath = "",
    [string]$CcSkillsRepoPath = "",
    [switch]$ApplyDshPatch,
    [switch]$InstallDshPlugin,
    [switch]$NoPnpm,
    [switch]$RdsMode,
    [switch]$GlobalSkills,
    [switch]$ForceCcSkills,
    [switch]$NoAutoOneCLite,
    [switch]$SkipExternalDeps,
    [switch]$NoSelfPull,
    [switch]$CheckUpdates,
    [switch]$Json
)

$ErrorActionPreference = "Stop"
[Console]::InputEncoding  = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$kitRepoRoot = Split-Path $PSScriptRoot -Parent
$projAbs = [System.IO.Path]::GetFullPath($ProjectRoot)

# Ensure uv tools (~/.local/bin) and kit binaries (~/.onec-ai/bin) are visible in PATH
foreach ($extraBin in @((Join-Path $HOME ".local\bin"), (Join-Path $HOME ".onec-ai\bin"))) {
    if ((Test-Path -LiteralPath $extraBin) -and ($env:Path -notlike "*$extraBin*")) {
        $env:Path = "$extraBin;$env:Path"
    }
}

if ($ToolsMirrorUrl) {
    $cleanMirror = $ToolsMirrorUrl.Trim().TrimEnd('/')
    $env:ONEC_AI_TOOLS_MIRROR_URL = $cleanMirror
    if (-not $env:ONEC_BSL_MIRROR_URL) {
        $env:ONEC_BSL_MIRROR_URL = "$cleanMirror/bsl-analyzer"
    }
}

if (-not $CodexConfig) { $CodexConfig = Join-Path $HOME ".codex\config.toml" }
if (-not $AgyConfig) { $AgyConfig = Join-Path $HOME ".gemini\config\mcp_config.json" }
if ($InstallBaseDir) {
    $env:ONEC_AI_HOME = $InstallBaseDir
    if (-not $DshBundleDir) { $DshBundleDir = Join-Path $InstallBaseDir "dsh-bundle" }
    if (-not $ReposDir) { $ReposDir = Join-Path $InstallBaseDir "repos" }
    $baseBin = Join-Path $InstallBaseDir "bin"
    if ((Test-Path -LiteralPath $baseBin) -and ($env:Path -notlike "*$baseBin*")) {
        $env:Path = "$baseBin;$env:Path"
    }
}
if (-not $DshBundleDir) { $DshBundleDir = Join-Path $HOME ".onec-ai\dsh-bundle" }
if (-not $DshProfileDir) { $DshProfileDir = Join-Path $HOME ".dsh\profiles\desktop" }
if (-not $GlobalSkillsDir) { $GlobalSkillsDir = Join-Path $HOME ".agents\skills" }
if (-not $ReposDir) { $ReposDir = Join-Path $HOME ".onec-ai\repos" }

function Find-PythonCmd {
    foreach ($cmd in @("python", "py")) {
        $found = Get-Command $cmd -ErrorAction SilentlyContinue
        if ($found) { return $found.Source }
    }
    throw "Python 3.11+ не найден в PATH."
}

function Clear-BrokenPnpmDlxCache {
    param(
        [string[]]$CacheDirs
    )
    if (-not $CacheDirs -or $CacheDirs.Count -eq 0) {
        $candidates = New-Object System.Collections.Generic.List[string]
        if ($env:LOCALAPPDATA) {
            $candidates.Add((Join-Path $env:LOCALAPPDATA "pnpm-cache\dlx"))
        }
        if ($env:XDG_CACHE_HOME) {
            $candidates.Add((Join-Path $env:XDG_CACHE_HOME "pnpm\dlx"))
        }
        $CacheDirs = @($candidates | Select-Object -Unique)
    }

    $removed = 0
    foreach ($cacheRoot in $CacheDirs) {
        if (-not $cacheRoot -or -not (Test-Path -LiteralPath $cacheRoot)) {
            continue
        }
        $entries = @(Get-ChildItem -LiteralPath $cacheRoot -Directory -Force -ErrorAction SilentlyContinue)
        foreach ($dir in $entries) {
            $pkgPath = Join-Path $dir.FullName "pkg"
            $pkgItem = Get-Item -LiteralPath $pkgPath -Force -ErrorAction SilentlyContinue
            $isValid = $false
            if ($null -ne $pkgItem) {
                $isReparse = (($pkgItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
                if ($isReparse) {
                    try {
                        $null = [System.IO.Directory]::GetFileSystemEntries($pkgPath)
                        $isValid = $true
                    } catch {
                        $isValid = $false
                    }
                } else {
                    $isValid = $true
                }
            }
            if (-not $isValid) {
                Write-Warning "Удаляю повреждённый pnpm dlx-кэш (отсутствует или битый pkg): $($dir.FullName)"
                Remove-Item -LiteralPath $dir.FullName -Recurse -Force -ErrorAction SilentlyContinue
                if (Test-Path -LiteralPath $dir.FullName) {
                    cmd.exe /c "rd /s /q `"$($dir.FullName)`"" 2>$null | Out-Null
                }
                $removed++
            }
        }
    }
    return $removed
}

function Invoke-PnpmNonTty {
    param(
        [Parameter(Mandatory = $true)][string]$PnpmExe,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [string]$WorkingDirectory = "",
        [int]$TimeoutSec = 300
    )
    $null = Clear-BrokenPnpmDlxCache
    $inFile = [System.IO.Path]::GetTempFileName()
    $outFile = [System.IO.Path]::GetTempFileName()
    $errFile = [System.IO.Path]::GetTempFileName()
    try {
        $argParts = @($Arguments | ForEach-Object {
            $s = [string]$_
            if ($s -match '[\s"]') { '"' + ($s -replace '"', '\"') + '"' } else { $s }
        })
        $startParams = @{
            FilePath               = $PnpmExe
            ArgumentList           = ($argParts -join " ")
            RedirectStandardInput  = $inFile
            RedirectStandardOutput = $outFile
            RedirectStandardError  = $errFile
            NoNewWindow            = $true
            PassThru               = $true
        }
        if ($WorkingDirectory -and (Test-Path -LiteralPath $WorkingDirectory)) {
            $startParams["WorkingDirectory"] = $WorkingDirectory
        }
        $proc = Start-Process @startParams
        $timedOut = $false
        $waitMs = [Math]::Max(5, $TimeoutSec) * 1000
        if ($null -ne $proc) {
            if (-not $proc.WaitForExit($waitMs)) {
                $timedOut = $true
                try { & taskkill.exe /PID $proc.Id /T /F 2>$null | Out-Null } catch {}
                try { $proc.Kill() } catch {}
                try { $proc.WaitForExit(5000) | Out-Null } catch {}
            } else {
                $proc.WaitForExit()
            }
        }
        $exitCode = if ($timedOut) { 124 } elseif ($null -ne $proc) { [int]$proc.ExitCode } else { 1 }
        $stdoutTxt = if (Test-Path -LiteralPath $outFile) { Get-Content -LiteralPath $outFile -Raw -ErrorAction SilentlyContinue } else { "" }
        $stderrTxt = if (Test-Path -LiteralPath $errFile) { Get-Content -LiteralPath $errFile -Raw -ErrorAction SilentlyContinue } else { "" }
        if ($timedOut) {
            $stderrTxt = ($stderrTxt + "`n[timeout] pnpm exceeded ${TimeoutSec}s and process tree was terminated.").Trim()
        }
        return [ordered]@{
            exitCode = $exitCode
            timedOut = $timedOut
            stdout   = $stdoutTxt
            stderr   = $stderrTxt
        }
    } finally {
        Remove-Item -LiteralPath $inFile, $outFile, $errFile -Force -ErrorAction SilentlyContinue
    }
}

function Write-DshRdsLauncher {
    param(
        [Parameter(Mandatory = $true)][string]$TargetDir
    )
    New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
    $launcherPath = Join-Path $TargetDir "start-dsh-rds.cmd"
    $desktopCandidates = @(
        (Join-Path $env:LOCALAPPDATA "Programs\DeepSeek Harness\DeepSeek Harness.exe"),
        (Join-Path $env:ProgramFiles "DeepSeek Harness\DeepSeek Harness.exe")
    )
    $desktopExe = $desktopCandidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    $launchLine = if ($desktopExe) {
        "start `"`" `"$desktopExe`" --disable-gpu --disable-gpu-compositing"
    } else {
        "dsh --disable-gpu --disable-gpu-compositing %*"
    }
    $cmdContent = @"
@echo off
chcp 65001 >nul
setlocal
if defined NODE_OPTIONS (
  echo(%NODE_OPTIONS% | findstr /I /C:"--max-old-space-size=" >nul || set "NODE_OPTIONS=%NODE_OPTIONS% --max-old-space-size=512"
) else (
  set "NODE_OPTIONS=--max-old-space-size=512"
)
$launchLine
"@
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($launcherPath, $cmdContent, $utf8NoBom)
    return $launcherPath
}

function Sync-ExternalDeps([bool]$AllowPull) {
    $py = Find-PythonCmd
    $depsMgr = Join-Path $kitRepoRoot "adapters\deps_manager.py"
    $argsList = @($depsMgr, "sync", "--repos-dir", $ReposDir)
    if ($OneCLiteRepoPath) { $argsList += @("--onec-lite-dir", $OneCLiteRepoPath) }
    if ($CcSkillsRepoPath) { $argsList += @("--cc-skills-dir", $CcSkillsRepoPath) }
    if (-not $AllowPull) { $argsList += "--no-pull" }
    $out = & $py @argsList
    if ($LASTEXITCODE -ne 0) { throw "Не удалось синхронизировать внешние репозитории." }
    return ($out | ConvertFrom-Json)
}

function Install-EditableUvTool([string]$ToolName, [string]$PkgPath, [string]$PythonVer = "") {
    $exePath = Join-Path (Join-Path $HOME ".local\bin") "$ToolName.exe"
    $running = Get-Process -Name $ToolName -ErrorAction SilentlyContinue
    if ((Test-Path -LiteralPath $exePath) -and $running) {
        Write-Host "$ToolName уже установлен (editable) и сейчас используется активным процессом — пересоздание venv пропущено."
        return
    }
    $uvArgs = @("tool", "install")
    if ($PythonVer) { $uvArgs += @("--python", $PythonVer) }
    $uvArgs += @("--force", "--editable", $PkgPath)
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = & uv @uvArgs 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prevPref
    $outText = ($out | ForEach-Object { $_.ToString() }) -join "`n"
    if ($outText) { Write-Host $outText }
    if ($code -ne 0) {
        if ((Test-Path -LiteralPath $exePath) -and ($outText -match "os error 5|Access is denied|Отказано в доступе")) {
            Write-Host "$ToolName уже установлен и заблокирован другим процессом — обновление пропущено."
            return
        }
        throw "Не удалось установить $ToolName (код $code)"
    }
}

function Install-UvTools([string]$OneCLiteDir) {
    $uv = Get-Command "uv" -ErrorAction SilentlyContinue
    if (-not $uv) {
        throw "uv не найден. Установите: winget install astral-sh.uv"
    }
    $bslPkg = Join-Path $kitRepoRoot "mcp\onec-bsl-mcp"
    $standPkg = Join-Path $kitRepoRoot "mcp\onec-stand-mcp"
    Write-Host "::STEP::bsl::Установка onec-bsl-mcp (uv tool install)..."
    Install-EditableUvTool "onec-bsl-mcp" $bslPkg
    Write-Host "::STEP::stand::Установка onec-stand-mcp (uv tool install)..."
    Install-EditableUvTool "onec-stand-mcp" $standPkg
    if ($OneCLiteDir -and (Test-Path -LiteralPath (Join-Path $OneCLiteDir "pyproject.toml"))) {
        Write-Host "::STEP::lite::Установка onec-lite (Python 3.12) из $OneCLiteDir..."
        Install-EditableUvTool "onec-lite" $OneCLiteDir "3.12"
    }
}

function Invoke-McpSetup {
    $liteDir = $OneCLiteRepoPath
    if (-not $SkipExternalDeps) {
        Write-Host "::STEP::sync::Синхронизация репозиториев onec-vecgraph и cc-1c-skills..."
        $syncRes = Sync-ExternalDeps $true
        $liteDir = [string]$syncRes.onec_lite.path
    }
    Install-UvTools $liteDir
    Write-Host "::STEP::done::Установка MCP-серверов завершена."
    Write-Host "Готово. Для загрузки BSL Analyzer выполните: onec-bsl-mcp setup"
}

function Invoke-Doctor {
    $checks = [ordered]@{}
    foreach ($tool in @("uv", "python", "git", "rg", "onec-lite", "onec-bsl-mcp", "onec-stand-mcp", "java")) {
        $cmd = Get-Command $tool -ErrorAction SilentlyContinue
        $checks[$tool] = [ordered]@{
            ok = [bool]$cmd
            path = if ($cmd) { $cmd.Source } else { "" }
        }
    }

    $hbkFound = @()
    foreach ($pf in @(${env:ProgramFiles}, ${env:ProgramFiles(x86)})) {
        if ($pf -and (Test-Path -LiteralPath (Join-Path $pf "1cv8"))) {
            Get-ChildItem -LiteralPath (Join-Path $pf "1cv8") -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $bin = Join-Path $_.FullName "bin"
                if ((Test-Path -LiteralPath $bin) -and (Get-ChildItem -LiteralPath $bin -Filter "*.hbk" -ErrorAction SilentlyContinue)) {
                    $hbkFound += $bin
                }
            }
        }
    }
    $checks["platform_hbk"] = [ordered]@{ ok = ($hbkFound.Count -gt 0); dirs = $hbkFound }

    $py = Find-PythonCmd
    $depsMgr = Join-Path $kitRepoRoot "adapters\deps_manager.py"
    $statusArgs = @($depsMgr, "status", "--repos-dir", $ReposDir)
    if ($OneCLiteRepoPath) { $statusArgs += @("--onec-lite-dir", $OneCLiteRepoPath) }
    if ($CcSkillsRepoPath) { $statusArgs += @("--cc-skills-dir", $CcSkillsRepoPath) }
    if ($CheckUpdates) { $statusArgs += "--check-updates" }
    $repoStatusRaw = & $py @statusArgs
    if ($LASTEXITCODE -ne 0) { throw "deps_manager.py status failed with exit code $LASTEXITCODE" }
    $repoStatus = $repoStatusRaw | ConvertFrom-Json

    $clientList = $Clients.Split(",") | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ }
    $clientStatus = [ordered]@{}
    if ($clientList -contains "codex") {
        $clientStatus["codex"] = [ordered]@{ config = $CodexConfig; exists = (Test-Path -LiteralPath $CodexConfig) }
    }
    if ($clientList -contains "antigravity") {
        $clientStatus["antigravity"] = [ordered]@{
            config = $AgyConfig
            exists = (Test-Path -LiteralPath $AgyConfig)
            rulesDir = (Test-Path -LiteralPath (Join-Path $projAbs ".agents\rules"))
        }
    }
    if ($clientList -contains "dsh") {
        $cordisPatch = Join-Path $DshProfileDir "cordis.patch.yml"
        $cordisPatched = $false
        if (Test-Path -LiteralPath $cordisPatch) {
            $cordisPatched = (Get-Content -LiteralPath $cordisPatch -Raw -Encoding UTF8) -match "OPEN-1C-AI-KIT-BEGIN"
        }
        $dshProfilePy = Join-Path $kitRepoRoot "adapters\dsh_profile.py"
        $pluginInstalled = $false
        if (Test-Path -LiteralPath $dshProfilePy) {
            $pCheckRaw = & $py $dshProfilePy --check --profile-dir $DshProfileDir
            if ($LASTEXITCODE -eq 0 -and $pCheckRaw) {
                $pCheck = $pCheckRaw | ConvertFrom-Json
                $pluginInstalled = [bool]$pCheck.installed
            }
        }
        $clientStatus["dsh"] = [ordered]@{
            bundleDir = $DshBundleDir
            patchExists = (Test-Path -LiteralPath (Join-Path $DshBundleDir "cordis.patch.yml"))
            profileCordisPatch = $cordisPatch
            profilePatched = $cordisPatched
            pluginInstalled = $pluginInstalled
            rdsLauncherExists = (Test-Path -LiteralPath (Join-Path $DshProfileDir "start-dsh-rds.cmd"))
        }
    }

    $report = [ordered]@{
        projectRoot = $projAbs
        tools = $checks
        repositories = $repoStatus
        clients = $clientStatus
    }
    if ($Json) {
        $report | ConvertTo-Json -Depth 6
    } else {
        Write-Host "=== open-1c-ai-kit doctor ==="
        foreach ($k in $checks.Keys) {
            $mark = if ($checks[$k].ok) { "[OK]" } else { "[--]" }
            Write-Host "  $mark $k"
        }
        Write-Host "Репозитории:"
        foreach ($rk in @("open_1c_ai_kit", "onec_lite", "cc_1c_skills")) {
            $r = $repoStatus.$rk
            $shaShort = if ($r.sha) { $r.sha.Substring(0, [Math]::Min(7, $r.sha.Length)) } else { "-" }
            $behindTxt = if ($null -ne $r.behind) { " behind=$($r.behind)" } else { "" }
            Write-Host "  - ${rk}: exists=$($r.exists) branch=$($r.branch) sha=$shaShort dirty=$($r.dirty)$behindTxt"
        }
        Write-Host "Клиенты:"
        foreach ($ck in $clientStatus.Keys) {
            Write-Host "  - ${ck}: $($clientStatus[$ck] | ConvertTo-Json -Compress)"
        }
    }
}

if ($Command -eq "mcp-setup") {
    Invoke-McpSetup
    exit 0
}
if ($Command -eq "doctor") {
    Invoke-Doctor
    exit 0
}

$effectiveLiteDir = $OneCLiteRepoPath
$effectiveCcDir = $CcSkillsRepoPath

if ($Command -eq "update") {
    Write-Host "::STEP::self::Проверка и обновление open-1c-ai-kit..."
    if (-not $NoSelfPull -and (Test-Path -LiteralPath (Join-Path $kitRepoRoot ".git"))) {
        $dirty = & git -C $kitRepoRoot status --porcelain
        if (-not $dirty) {
            Write-Host "Обновление open-1c-ai-kit (git pull --ff-only)..."
            & git -C $kitRepoRoot pull --ff-only
            if ($LASTEXITCODE -ne 0) { throw "Не удалось обновить open-1c-ai-kit" }
        } else {
            Write-Host "open-1c-ai-kit имеет локальные изменения — self-pull пропущен."
        }
    }
    if (-not $SkipExternalDeps) {
        Write-Host "::STEP::deps::Обновление onec-vecgraph и cc-1c-skills..."
        $syncRes = Sync-ExternalDeps $true
        $effectiveLiteDir = [string]$syncRes.onec_lite.path
        $effectiveCcDir = [string]$syncRes.cc_1c_skills.path
        if ($syncRes.onec_lite.updated) {
            Install-UvTools $effectiveLiteDir
        }
    }
    Write-Host "::STEP::render::Обновление правил и скиллов проекта..."
}

$py = Find-PythonCmd
$renderer = Join-Path $kitRepoRoot "adapters\render_client_config.py"
$pyArgs = @(
    $renderer,
    "--project-root", $projAbs,
    "--clients", $Clients,
    "--roles", $Roles,
    "--codex-config", $CodexConfig,
    "--agy-config", $AgyConfig,
    "--dsh-bundle-dir", $DshBundleDir
)
if ($Command -eq "update") { $pyArgs += "--update-only" }
if ($ApplyDshPatch) { $pyArgs += @("--dsh-cordis-patch", (Join-Path $DshProfileDir "cordis.patch.yml")) }
if ($GlobalSkills) { $pyArgs += @("--global-skills-dir", $GlobalSkillsDir) }
if ($ForceCcSkills) { $pyArgs += "--force-cc-skills" }
if ($NoAutoOneCLite) { $pyArgs += "--no-auto-onec-lite" }
if ($OneCLiteRoot) { $pyArgs += @("--onec-lite-root", $OneCLiteRoot) }
if ($OneCLiteWorkspace) { $pyArgs += @("--onec-lite-workspace", $OneCLiteWorkspace) }
if ($OneCLiteCmd) { $pyArgs += @("--onec-lite-cmd", $OneCLiteCmd) }
if ($OneCLiteMode) { $pyArgs += @("--onec-lite-mode", $OneCLiteMode) }
if ($OneCLiteProfile) { $pyArgs += @("--onec-lite-profile", $OneCLiteProfile) }
if ($OneCLitePlatformVersion) { $pyArgs += @("--onec-lite-platform-version", $OneCLitePlatformVersion) }
if ($OneCLiteUrl) { $pyArgs += @("--onec-lite-url", $OneCLiteUrl) }
if ($OneCLiteTokenEnv) { $pyArgs += @("--onec-lite-token-env", $OneCLiteTokenEnv) }
if ($OneCLiteFtsDir) { $pyArgs += @("--onec-lite-fts-dir", $OneCLiteFtsDir) }
if ($OneCLiteState) { $pyArgs += @("--onec-lite-state", $OneCLiteState) }
if ($InstallBaseDir) { $pyArgs += @("--onec-ai-home", $InstallBaseDir) }
if ($StandsFile) { $pyArgs += @("--stand-registry", $StandsFile) }
if ($StandUrl) { $pyArgs += @("--stand-url", $StandUrl, "--stand-role", $StandRole) }
if ($StandUser) { $pyArgs += @("--stand-user", $StandUser) }
if ($BslExe) { $pyArgs += @("--bsl-exe", $BslExe) }
if ($BslHeapMb -gt 0) { $pyArgs += @("--bsl-heap-mb", [string]$BslHeapMb) }
if ($BslEngine) { $pyArgs += @("--bsl-engine", $BslEngine) }
if (-not $effectiveCcDir) {
    $defaultCc = Join-Path $ReposDir "cc-1c-skills"
    if (Test-Path -LiteralPath $defaultCc) { $effectiveCcDir = $defaultCc }
}
if (-not $effectiveLiteDir) {
    $defaultLite = Join-Path $ReposDir "onec-vecgraph"
    if (Test-Path -LiteralPath $defaultLite) { $effectiveLiteDir = $defaultLite }
}
if ($effectiveCcDir) { $pyArgs += @("--cc-skills-dir", $effectiveCcDir) }
if ($effectiveLiteDir) { $pyArgs += @("--onec-lite-dir", $effectiveLiteDir) }

& $py @pyArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($InstallDshPlugin) {
    $null = Clear-BrokenPnpmDlxCache
    if (-not $NoPnpm) {
        $pnpmCmd = Get-Command "pnpm" -ErrorAction SilentlyContinue
        if ($pnpmCmd -and (Test-Path -LiteralPath (Join-Path $DshProfileDir "package.json"))) {
            $pnpmRes = Invoke-PnpmNonTty -PnpmExe $pnpmCmd.Source -Arguments @("install", "--offline", "--ignore-scripts") -WorkingDirectory $DshProfileDir
            if ($pnpmRes.exitCode -ne 0 -and $pnpmRes.stderr) {
                Write-Warning "pnpm offline install завершился с кодом $($pnpmRes.exitCode); dsh_profile.py выполнит fallback."
            }
        }
    }
    $dshProfilePy = Join-Path $kitRepoRoot "adapters\dsh_profile.py"
    $dshPluginDir = Join-Path $kitRepoRoot "adapters\dsh-plugin"
    $pArgs = @($dshProfilePy, "--plugin-dir", $dshPluginDir, "--profile-dir", $DshProfileDir)
    if ($NoPnpm) { $pArgs += "--no-pnpm" }
    & $py @pArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "UI-плагин @open-1c-ai/dsh-kit-manager зарегистрирован в профиле DSH ($DshProfileDir)."
}

if ($RdsMode -and ($Clients -match "(?i)\bdsh\b")) {
    $rdsLauncher = Write-DshRdsLauncher -TargetDir $DshProfileDir
    Write-Host "RDS-режим включён: создан лаунчер $rdsLauncher (--disable-gpu --disable-gpu-compositing, NODE_OPTIONS=--max-old-space-size=512)."
}

if ($ApplyDshPatch) {
    Write-Host "DSH cordis.patch.yml обновлён. Перезапустите DeepSeek Harness для подключения новых MCP."
}
