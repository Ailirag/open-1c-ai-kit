<#
.SYNOPSIS
    1-step bootstrap для установки open-1c-ai-kit + onec-lite + cc-1c-skills.
    Запуск: irm https://raw.githubusercontent.com/Ailirag/open-1c-ai-kit/main/bootstrap.ps1 | iex
#>
[CmdletBinding()]
param(
    [string]$Clients = "dsh",
    [string]$Roles = "all",
    [string]$ProjectRoot = ".",
    [string]$InstallDir = "",
    [string]$ToolsMirrorUrl = "",
    [switch]$ApplyDshPatch = $true,
    [switch]$InstallDshPlugin = $true,
    [switch]$GlobalSkills = $true,
    [switch]$RdsMode
)

$ErrorActionPreference = "Stop"
if (-not $InstallDir) { $InstallDir = Join-Path $HOME ".onec-ai\open-1c-ai-kit" }
$toolsBaseDir = Join-Path (Split-Path $InstallDir -Parent) "tools"

function Add-DirsToPathSafe {
    param(
        [Parameter(Mandatory = $true)][string[]]$Dirs,
        [switch]$UpdateUserPath
    )
    $existingDirs = @($Dirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
    $procAdded = @()
    $userAdded = @()
    if ($existingDirs.Count -eq 0) {
        return [ordered]@{ processAdded = @(); userAdded = @() }
    }

    # 1. Append to end of current process PATH (never shadow System32 or system Git)
    $procParts = @(([string]$env:Path) -split ";" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
    $procNorm = @{}
    foreach ($p in $procParts) { $procNorm[$p.TrimEnd("\", "/").ToLowerInvariant()] = $true }
    foreach ($d in $existingDirs) {
        $k = $d.TrimEnd("\", "/").ToLowerInvariant()
        if (-not $procNorm.ContainsKey($k)) {
            $procParts += $d
            $procNorm[$k] = $true
            $procAdded += $d
        }
    }
    if ($procAdded.Count -gt 0) {
        $env:Path = ($procParts -join ";")
    }

    # 2. Persistent Windows User PATH (HKCU\Environment\Path, zero admin/UAC, preserving REG_EXPAND_SZ)
    if ($UpdateUserPath) {
        $reg = $null
        try {
            $reg = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
            $rawCur = ""
            if ($reg) {
                $rawCur = [string]$reg.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            }
            if (-not $rawCur) {
                $rawCur = [string][Environment]::GetEnvironmentVariable("Path", "User")
            }
            $userParts = @()
            if ($rawCur) {
                $userParts = @($rawCur -split ";" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
            }
            $userNorm = @{}
            foreach ($p in $userParts) { $userNorm[$p.TrimEnd("\", "/").ToLowerInvariant()] = $true }
            foreach ($d in $existingDirs) {
                $k = $d.TrimEnd("\", "/").ToLowerInvariant()
                if (-not $userNorm.ContainsKey($k)) {
                    $userParts += $d
                    $userNorm[$k] = $true
                    $userAdded += $d
                }
            }
            if ($userAdded.Count -gt 0) {
                $joined = ($userParts -join ";")
                if ($rawCur -match "%[^%]+%" -and $reg) {
                    $reg.SetValue("Path", $joined, [Microsoft.Win32.RegistryValueKind]::ExpandString)
                } elseif ($reg) {
                    $reg.SetValue("Path", $joined, [Microsoft.Win32.RegistryValueKind]::String)
                } else {
                    [Environment]::SetEnvironmentVariable("Path", $joined, "User")
                }
            }
        } catch {
            Write-Warning "Не удалось обновить пользовательский PATH Windows: $($_.Exception.Message)"
        } finally {
            if ($reg) { $reg.Dispose() }
        }
    }

    return [ordered]@{
        processAdded = $procAdded
        userAdded    = $userAdded
    }
}

function Ensure-PortableGit {
    param(
        [Parameter(Mandatory = $true)][string]$ToolsDir,
        [string]$MirrorUrl = ""
    )
    $existingGit = Get-Command "git" -ErrorAction SilentlyContinue
    if ($existingGit) {
        return $existingGit.Source
    }

    $targetDir = Join-Path $ToolsDir "git"
    $managedGit = Join-Path $targetDir "cmd\git.exe"
    if (Test-Path -LiteralPath $managedGit) {
        $null = Add-DirsToPathSafe -Dirs @((Join-Path $targetDir "cmd"), (Join-Path $targetDir "bin")) -UpdateUserPath
        return $managedGit
    }

    # Check common system Git installation locations before downloading
    $sysRoots = @(
        (Join-Path $env:ProgramFiles "Git"),
        $(if (${env:ProgramFiles(x86)}) { Join-Path ${env:ProgramFiles(x86)} "Git" } else { "" }),
        $(if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "Programs\Git" } else { "" })
    ) | Where-Object { $_ }
    foreach ($rootDir in $sysRoots) {
        $cand = Join-Path $rootDir "cmd\git.exe"
        if (Test-Path -LiteralPath $cand) {
            $null = Add-DirsToPathSafe -Dirs @((Join-Path $rootDir "cmd"), (Join-Path $rootDir "bin"))
            return $cand
        }
    }

    Write-Host "Git не найден в PATH — устанавливаю PortableGit (~70 МБ, без прав администратора)..."
    $tmpSfx = Join-Path $env:TEMP ("open-1c-portable-git-" + [Guid]::NewGuid().ToString("N").Substring(0, 8) + ".7z.exe")
    $downloaded = $false
    $mirrorErr = ""
    $effectiveMirror = if ($MirrorUrl) { $MirrorUrl.Trim().TrimEnd("/") } elseif ($env:ONEC_AI_TOOLS_MIRROR_URL) { $env:ONEC_AI_TOOLS_MIRROR_URL.Trim().TrimEnd("/") } else { "" }

    try {
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

        if ($effectiveMirror) {
            try {
                $gitMirror = "$effectiveMirror/git-bash"
                $manifest = Invoke-RestMethod -Uri "$gitMirror/manifest.json" -TimeoutSec 20 -Headers @{ "User-Agent" = "open-1c-ai-kit" }
                $fileName = if ($manifest.files.win32.fileName) { [string]$manifest.files.win32.fileName } else { "PortableGit-64-bit.7z.exe" }
                $expectedSha = if ($manifest.files.win32.sha256) { ([string]$manifest.files.win32.sha256).Trim().ToLowerInvariant() } else { "" }
                Invoke-WebRequest -Uri "$gitMirror/$fileName" -OutFile $tmpSfx -UseBasicParsing -TimeoutSec 240 -Headers @{ "User-Agent" = "open-1c-ai-kit" }
                if ($expectedSha) {
                    $actualSha = (Get-FileHash -LiteralPath $tmpSfx -Algorithm SHA256).Hash.ToLowerInvariant()
                    if ($actualSha -ne $expectedSha) {
                        throw "SHA-256 mismatch for $fileName (expected $expectedSha, got $actualSha)"
                    }
                }
                $downloaded = $true
            } catch {
                $mirrorErr = $_.Exception.Message
            }
        }

        if (-not $downloaded) {
            $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/git-for-windows/git/releases/latest" -TimeoutSec 30 -Headers @{
                "Accept"     = "application/vnd.github+json"
                "User-Agent" = "open-1c-ai-kit"
            }
            $asset = $rel.assets | Where-Object { $_.name -match "^PortableGit-.*-64-bit\.7z\.exe$" } | Select-Object -First 1
            if (-not $asset -or -not $asset.browser_download_url) {
                throw "Не найден 64-битный архив PortableGit в последнем релизе git-for-windows/git (mirror: $mirrorErr)"
            }
            Write-Host "Скачивание $($asset.name) ($($rel.tag_name))..."
            Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tmpSfx -UseBasicParsing -TimeoutSec 300 -Headers @{ "User-Agent" = "open-1c-ai-kit" }
            $downloaded = $true
        }

        New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
        Write-Host "Распаковка PortableGit в $targetDir..."
        $proc = Start-Process -FilePath $tmpSfx -ArgumentList @("-o$targetDir", "-y") -Wait -PassThru -NoNewWindow
        if ($proc.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $managedGit)) {
            throw "Распаковка PortableGit завершилась с кодом $($proc.ExitCode)"
        }

        $null = Add-DirsToPathSafe -Dirs @((Join-Path $targetDir "cmd"), (Join-Path $targetDir "bin")) -UpdateUserPath
        Write-Host "PortableGit установлен в $targetDir и добавлен в пользовательский PATH."
        return $managedGit
    } finally {
        Remove-Item -LiteralPath $tmpSfx -Force -ErrorAction SilentlyContinue
    }
}

if (-not (Get-Command "uv" -ErrorAction SilentlyContinue)) {
    Write-Host "Установка uv..."
    if (Get-Command "winget" -ErrorAction SilentlyContinue) {
        winget install --id astral-sh.uv -e --accept-source-agreements --accept-package-agreements
        if ($LASTEXITCODE -ne 0) { throw "Не удалось установить uv через winget." }
    } else {
        irm https://astral.sh/uv/install.ps1 | iex
    }
    $machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $localBin = Join-Path $HOME ".local\bin"
    $env:Path = "$localBin;$userPath;$machinePath"
}

$gitExe = Ensure-PortableGit -ToolsDir $toolsBaseDir -MirrorUrl $ToolsMirrorUrl

$repoUrl = "https://github.com/Ailirag/open-1c-ai-kit.git"
if (Test-Path -LiteralPath (Join-Path $InstallDir ".git")) {
    Write-Host "Обновление $InstallDir..."
    & $gitExe -C $InstallDir pull --ff-only
    if ($LASTEXITCODE -ne 0) { throw "Не удалось обновить $InstallDir" }
} else {
    New-Item -ItemType Directory -Force -Path (Split-Path $InstallDir -Parent) | Out-Null
    Write-Host "Клонирование $repoUrl -> $InstallDir..."
    & $gitExe clone --branch main --single-branch $repoUrl $InstallDir
    if ($LASTEXITCODE -ne 0) { throw "Не удалось клонировать $repoUrl" }
}

$installer = Join-Path $InstallDir "scripts\install.ps1"
$setupArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $installer, "-Command", "mcp-setup")
if ($ToolsMirrorUrl) { $setupArgs += @("-ToolsMirrorUrl", $ToolsMirrorUrl) }
& powershell @setupArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$initArgs = @(
    "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $installer,
    "-Command", "init",
    "-Clients", $Clients,
    "-Roles", $Roles,
    "-ProjectRoot", $ProjectRoot
)
if ($ApplyDshPatch) { $initArgs += "-ApplyDshPatch" }
if ($InstallDshPlugin -and ($Clients -match "(?i)\bdsh\b")) { $initArgs += "-InstallDshPlugin" }
if ($GlobalSkills) { $initArgs += "-GlobalSkills" }
if ($RdsMode) { $initArgs += "-RdsMode" }
if ($ToolsMirrorUrl) { $initArgs += @("-ToolsMirrorUrl", $ToolsMirrorUrl) }
& powershell @initArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& powershell -NoProfile -ExecutionPolicy Bypass -File $installer -Command doctor -Clients $Clients -ProjectRoot $ProjectRoot
