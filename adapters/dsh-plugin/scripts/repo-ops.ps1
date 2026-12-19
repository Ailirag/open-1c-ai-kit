<#
.SYNOPSIS
  Safe clean-room wrapper for 1C Configuration Repository (CR Server) operations.
  Passwords are read ONLY from environment variables ONEC_CR_REPO_PASSWORD / ONEC_IB_PASSWORD and never logged.
#>
param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('status', 'history', 'diff', 'lock', 'update', 'commit', 'unlock', 'dump', 'dump-files', 'load-files', 'update-db')]
  [string]$Operation,

  [Parameter(Mandatory = $true)]
  [Alias('ExePath')]
  [string]$PlatformExe,

  [Alias('RepoUrl')]
  [string]$RepoAddress = '',

  [Alias('IbPath')]
  [string]$FilePath = '',
  [Alias('IbServer')]
  [string]$Server = '',
  [Alias('IbRef')]
  [string]$Ref = '',
  [ValidateSet('auto', 'os', '1c', 'none')]
  [string]$IbAuthMode = 'auto',
  [string]$IbUser = '',
  [string]$RepoUser = '',
  [string]$Objects = '',
  [string]$Comment = '',
  [string]$OutputPath = '',
  [string]$SourceDir = '',
  [string]$Files = '',
  [string]$VersionFrom = '',
  [string]$VersionTo = '',
  [string]$Extension = '',
  [string]$JobFile = '',
  [switch]$IncludeSubordinate,
  [switch]$AllowRootConfig,
  [switch]$UpdateDb,
  [switch]$SkipRepo,
  [switch]$FullImport,
  [switch]$Force,
  [switch]$ClearCache,
  [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
# In headless / non-console background spawns, PowerShell 5.1 throws Invalid Handle on [Console]::OutputEncoding.
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$ibPwd = [string]$env:ONEC_IB_PASSWORD
$repoPwd = [string]$env:ONEC_CR_REPO_PASSWORD
$Extension = [string]$Extension
if ($Extension) {
  $Extension = $Extension.Trim()
  if ($Extension -match '[\r\n\0/\\]' -or $Extension -match '\.\.') {
    throw "Blocked by safety guard: invalid -Extension name '$Extension'."
  }
}

# Safety gate: forbid wildcard / whole-configuration locking or committing
$objList = @()
if ($Objects) {
  $objList = @($Objects.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}
foreach ($o in $objList) {
  if ($o -eq '*' -or $o -eq '.*' -or $o -ieq 'Configuration' -or $o -ieq 'Конфигурация') {
    throw "Blocked by safety guard: wildcard or whole-configuration target '$o' is forbidden."
  }
}
if ($Operation -in @('lock', 'commit', 'unlock') -and $objList.Count -eq 0) {
  throw "Operation '$Operation' requires explicit -Objects list."
}
if ($Operation -eq 'commit' -and $Comment.Trim().Length -lt 5) {
  throw "Operation 'commit' requires a descriptive -Comment (at least 5 chars)."
}

# Parse and validate -Files list (for dump-files / load-files)
$fileList = @()
if ($Files) {
  $fileList = @($Files.Split(',') | ForEach-Object { $_.Trim() -replace '\\', '/' } | Where-Object { $_ })
  foreach ($f in $fileList) {
    if ($f -match '(^|/)\.\.(/|$)' -or $f -match '^[A-Za-z]:' -or $f.StartsWith('/')) {
      throw "Blocked by safety guard: invalid relative path '$f' in -Files."
    }
    if ($f -match '[\r\n\0]') {
      throw "Blocked by safety guard: control characters are forbidden in -Files."
    }
  }
}

if ($SkipRepo -and $Operation -notin @('load-files', 'dump-files', 'update-db')) {
  throw "Switch -SkipRepo is only allowed for operations 'load-files', 'dump-files' and 'update-db' (detached Base B sandbox)."
}
if (-not $SkipRepo -and -not $RepoAddress) {
  throw "Operation '$Operation' requires -RepoAddress."
}

if ($Operation -eq 'dump-files' -and -not $OutputPath) {
  throw "Operation 'dump-files' requires -OutputPath (target XML directory)."
}
if ($Operation -eq 'load-files') {
  if (-not $SourceDir) {
    throw "Operation 'load-files' requires -SourceDir (XML workspace directory)."
  }
  if (-not $FullImport -and $fileList.Count -eq 0) {
    throw "Operation 'load-files' requires a non-empty -Files list of relative paths (or -FullImport)."
  }
  if (-not $AllowRootConfig) {
    foreach ($f in $fileList) {
      if ($f -ieq 'Configuration.xml' -or $f -imatch '^Ext/(ManagedApplicationModule|SessionModule|ExternalConnectionModule|OrdinaryApplicationModule|CommandInterface|MainSectionCommandInterface|HomePageWorkArea|ClientApplicationInterface)\.(bsl|xml)$') {
        throw "Blocked by safety guard: root configuration file '$f' cannot be loaded without explicit -AllowRootConfig confirmation."
      }
    }
  }
}

$logFile = Join-Path ([System.IO.Path]::GetTempPath()) ("onec-cr-repo-" + [guid]::NewGuid().ToString('N') + ".log")
$tmpObjXml = ''
$reportOut = ''
# /DumpResult: 1C writes the batch operation result code here (0 = success).
# 1cv8.exe exit codes in batch mode can be unreliable, and $proc.ExitCode in PowerShell 5.1 can be $null without caching Handle.
$dumpResultFile = Join-Path ([System.IO.Path]::GetTempPath()) ("onec-cr-result-" + [guid]::NewGuid().ToString('N') + ".txt")

function Quote-1cArg {
  param([string]$Value)
  if ($null -eq $Value) { return '""' }
  $clean = $Value -replace '[\r\n\0]', ' '
  $escaped = $clean -replace '"', '""'
  # Always wrap value arguments in double quotes so 1C /@ parser can never interpret them as CLI switches
  return "`"$escaped`""
}

$argsFile = Join-Path ([System.IO.Path]::GetTempPath()) ("onec-cr-args-" + [guid]::NewGuid().ToString('N') + ".txt")
try {
  $paramTokens = @('DESIGNER')
  if ($FilePath) {
    $paramTokens += @('/F', (Quote-1cArg $FilePath))
  } elseif ($Server -and $Ref) {
    $paramTokens += @('/S', (Quote-1cArg "$Server\$Ref"))
  } else {
    throw 'Either -FilePath or (-Server and -Ref) must be specified.'
  }

  if ($IbAuthMode -eq 'os') {
    $paramTokens += '/WA+'
  } elseif ($IbAuthMode -eq '1c') {
    $paramTokens += '/WA-'
    if ($IbUser) { $paramTokens += @('/N', (Quote-1cArg $IbUser)) }
    if ($ibPwd) { $paramTokens += @('/P', (Quote-1cArg $(if ($DryRun) { '***' } else { $ibPwd }))) }
  } elseif ($IbAuthMode -eq 'auto') {
    if ($IbUser) { $paramTokens += @('/N', (Quote-1cArg $IbUser)) }
    if ($ibPwd) { $paramTokens += @('/P', (Quote-1cArg $(if ($DryRun) { '***' } else { $ibPwd }))) }
  }
  if (-not $SkipRepo) {
    $paramTokens += @('/ConfigurationRepositoryF', (Quote-1cArg $RepoAddress))
    if ($RepoUser) { $paramTokens += @('/ConfigurationRepositoryN', (Quote-1cArg $RepoUser)) }
    if ($repoPwd) { $paramTokens += @('/ConfigurationRepositoryP', (Quote-1cArg $(if ($DryRun) { '***' } else { $repoPwd }))) }
  }

  $includeChildAttr = if ($IncludeSubordinate) { 'true' } else { 'false' }
  $objXmlPreview = ''
  if ($objList.Count -gt 0) {
    $tmpObjXml = Join-Path ([System.IO.Path]::GetTempPath()) ("onec-cr-objs-" + [guid]::NewGuid().ToString('N') + ".xml")
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<?xml version="1.0" encoding="UTF-8"?>')
    [void]$sb.AppendLine('<Objects xmlns="http://v8.1c.ru/8.3/config/objects" version="1.0">')
    foreach ($obj in $objList) {
      $escaped = [System.Security.SecurityElement]::Escape($obj)
      [void]$sb.AppendLine("  <Object fullName=`"$escaped`" includeChildObjects=`"$includeChildAttr`" />")
    }
    [void]$sb.AppendLine('</Objects>')
    $objXmlPreview = $sb.ToString()
    if (-not $DryRun) {
      [System.IO.File]::WriteAllText($tmpObjXml, $objXmlPreview, (New-Object System.Text.UTF8Encoding($true)))
    }
  }

  switch ($Operation) {
    'status' {
      $reportOut = if ($OutputPath) { $OutputPath } else { Join-Path ([System.IO.Path]::GetTempPath()) ("onec-cr-status-" + [guid]::NewGuid().ToString('N') + ".txt") }
      $paramTokens += @('/ConfigurationRepositoryReport', (Quote-1cArg $reportOut), '-GroupByObject', '-ReportFormat', 'txt')
      if ($Extension) { $paramTokens += @('-Extension', (Quote-1cArg $Extension)) }
    }
    'history' {
      $reportOut = if ($OutputPath) { $OutputPath } else { Join-Path ([System.IO.Path]::GetTempPath()) ("onec-cr-history-" + [guid]::NewGuid().ToString('N') + ".txt") }
      $paramTokens += @('/ConfigurationRepositoryReport', (Quote-1cArg $reportOut), '-ReportFormat', 'txt')
      if ($VersionFrom) {
        if ($VersionFrom -notmatch '^\d{1,9}$') { throw "Invalid -VersionFrom '$VersionFrom'." }
        $paramTokens += @('-NBegin', $VersionFrom)
      }
      if ($VersionTo) {
        if ($VersionTo -notmatch '^\d{1,9}$') { throw "Invalid -VersionTo '$VersionTo'." }
        $paramTokens += @('-NEnd', $VersionTo)
      }
      if ($Extension) { $paramTokens += @('-Extension', (Quote-1cArg $Extension)) }
    }
    'diff' {
      $reportOut = if ($OutputPath) { $OutputPath } else { Join-Path ([System.IO.Path]::GetTempPath()) ("onec-cr-diff-" + [guid]::NewGuid().ToString('N') + ".txt") }
      $diffVer = if ($VersionTo) {
        if ($VersionTo -notmatch '^-?\d{1,9}$') { throw "Invalid -VersionTo '$VersionTo'." }
        $VersionTo
      } else { '-1' }
      $paramTokens += @('/CompareCfg', '-FirstConfigurationType', 'ConfigurationRepository', '-FirstVersion', $diffVer, '-SecondConfigurationType', 'MainConfiguration', '-ReportFormat', 'txt', '-ReportFile', (Quote-1cArg $reportOut))
      if ($Extension) { $paramTokens += @('-Extension', (Quote-1cArg $Extension)) }
    }
    'update' {
      $paramTokens += @('/ConfigurationRepositoryUpdateCfg', '-revised')
      if ($VersionTo) { $paramTokens += @('-v', (Quote-1cArg $VersionTo)) }
      if ($Force) { $paramTokens += '-force' }
      if ($Extension) { $paramTokens += @('-Extension', (Quote-1cArg $Extension)) }
    }
    'lock' {
      $paramTokens += @('/ConfigurationRepositoryLock', '-Objects', (Quote-1cArg $tmpObjXml))
      if ($Extension) { $paramTokens += @('-Extension', (Quote-1cArg $Extension)) }
    }
    'commit' {
      $paramTokens += @('/ConfigurationRepositoryCommit', '-Objects', (Quote-1cArg $tmpObjXml), '-comment', (Quote-1cArg $Comment))
      if ($Extension) { $paramTokens += @('-Extension', (Quote-1cArg $Extension)) }
    }
    'unlock' {
      $paramTokens += @('/ConfigurationRepositoryUnlock', '-Objects', (Quote-1cArg $tmpObjXml))
      if ($Force) { $paramTokens += '-force' }
      if ($Extension) { $paramTokens += @('-Extension', (Quote-1cArg $Extension)) }
    }
    'dump' {
      if (-not $OutputPath) { throw "Operation 'dump' requires -OutputPath." }
      $paramTokens += @('/ConfigurationRepositoryDumpCfg', (Quote-1cArg $OutputPath))
      if ($VersionTo) { $paramTokens += @('-v', (Quote-1cArg $VersionTo)) }
      if ($Extension) { $paramTokens += @('-Extension', (Quote-1cArg $Extension)) }
    }
    'dump-files' {
      if (-not $DryRun -and -not (Test-Path $OutputPath)) {
        New-Item -ItemType Directory -Force -Path $OutputPath | Out-Null
      }
      $paramTokens += @('/DumpConfigToFiles', (Quote-1cArg $OutputPath))
      if ($fileList.Count -gt 0) {
        $paramTokens += @('-files', (Quote-1cArg ($fileList -join ',')))
      } elseif (Test-Path (Join-Path $OutputPath 'ConfigDumpInfo.xml')) {
        $paramTokens += '-update'
      }
      $paramTokens += @('-format', 'Hierarchical')
      if ($Extension) { $paramTokens += @('-Extension', (Quote-1cArg $Extension)) }
    }
    'load-files' {
      if ($FullImport) {
        $paramTokens += @('/LoadConfigFromFiles', (Quote-1cArg $SourceDir), '-updateConfigDumpInfo')
      } else {
        $paramTokens += @('/LoadConfigFromFiles', (Quote-1cArg $SourceDir), '-files', (Quote-1cArg ($fileList -join ',')), '-updateConfigDumpInfo')
      }
      if ($Extension) { $paramTokens += @('-Extension', (Quote-1cArg $Extension)) }
      if ($UpdateDb) {
        $paramTokens += '/UpdateDBCfg'
        if ($Extension) { $paramTokens += @('-Extension', (Quote-1cArg $Extension)) }
      }
    }
    'update-db' {
      $paramTokens += '/UpdateDBCfg'
      if ($Extension) { $paramTokens += @('-Extension', (Quote-1cArg $Extension)) }
    }
  }

  if ($ClearCache) { $paramTokens += '/ClearCache' }
  $paramTokens += @('/DisableStartupDialogs', '/DisableStartupMessages', '/Out', (Quote-1cArg $logFile), '/DumpResult', (Quote-1cArg $dumpResultFile))
  $joinedArgs = ($paramTokens -join ' ')

  if ($DryRun) {
    $preview = [PSCustomObject]@{
      dryRun = $true
      operation = $Operation
      platformExe = $PlatformExe
      extension = $Extension
      argsLine = $joinedArgs
      includeSubordinate = [bool]$IncludeSubordinate
      objectsXml = $objXmlPreview
    }
    Write-Output ($preview | ConvertTo-Json -Depth 4)
    exit 0
  }

  # Create empty /@ file and lock NTFS ACL to current user SID BEFORE writing secrets (eliminates TOCTOU)
  [System.IO.File]::WriteAllText($argsFile, '', (New-Object System.Text.UTF8Encoding($true)))
  try {
    $curSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($curSid) {
      & icacls.exe $argsFile /inheritance:r /grant:r "*${curSid}:(F)" | Out-Null
    }
  } catch { }
  [System.IO.File]::WriteAllText($argsFile, $joinedArgs, (New-Object System.Text.UTF8Encoding($true)))

  $proc = $null
  $jobStartedAt = (Get-Date).ToUniversalTime().ToString('o')
  # PowerShell writes its own status exclusively to "<JobFile>.ps.json" to eliminate
  # read-modify-rename races with Node.js on Windows.
  $script:psJobState = @{}
  function Write-JobState([hashtable]$Patch) {
    if (-not $JobFile) { return }
    foreach ($k in $Patch.Keys) {
      $script:psJobState[$k] = $Patch[$k]
    }
    $psStateFile = "$JobFile.ps.json"
    $lastErr = ''
    for ($attempt = 1; $attempt -le 10; $attempt++) {
      try {
        $parent = Split-Path -Parent $psStateFile
        if ($parent -and -not (Test-Path $parent)) {
          New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $tmpJob = "$psStateFile.tmp.$PID"
        $json = ($script:psJobState | ConvertTo-Json -Depth 10 -Compress)
        [System.IO.File]::WriteAllText($tmpJob, $json, (New-Object System.Text.UTF8Encoding($false)))
        Move-Item -LiteralPath $tmpJob -Destination $psStateFile -Force -ErrorAction Stop
        return
      } catch {
        $lastErr = $_.Exception.Message
        Start-Sleep -Milliseconds (50 * $attempt)
      }
    }
    [Console]::Error.WriteLine("ONEC_CR_JOB_STATE_WRITE_FAILED: failed to write job state to $psStateFile ($lastErr)")
  }

  if (-not ("OnecWinProbe" -as [type])) {
    try {
      Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class OnecWinProbe {
  private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

  [DllImport("user32.dll")]
  private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

  [DllImport("user32.dll")]
  private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

  [DllImport("user32.dll", CharSet = CharSet.Unicode)]
  private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

  [DllImport("user32.dll")]
  private static extern bool IsWindowVisible(IntPtr hWnd);

  public static string[] GetVisibleWindowTitles(int pid) {
    var titles = new List<string>();
    EnumWindows((hWnd, lParam) => {
      if (!IsWindowVisible(hWnd)) return true;
      uint wPid = 0;
      GetWindowThreadProcessId(hWnd, out wPid);
      if ((int)wPid != pid) return true;
      var sb = new StringBuilder(512);
      int len = GetWindowText(hWnd, sb, sb.Capacity);
      if (len > 0) {
        var t = sb.ToString().Trim();
        if (t.Length > 0) titles.Add(t);
      }
      return true;
    }, IntPtr.Zero);
    return titles.ToArray();
  }
}
"@ -ErrorAction SilentlyContinue
    } catch { }
  }

  $modalPattern = '(Авторизация доступа к информационной базе|Идентификация пользователя|Доступ к информационной базе|Подключение к хранилищу|Аутентификация|Предупреждение безопасности)'
  $modalErrorMsg = ''

  try {
    $proc = Start-Process -FilePath $PlatformExe -ArgumentList ("/@ `"$argsFile`"") -NoNewWindow -PassThru
    # Cache process handle immediately so $proc.ExitCode is never $null in Windows PowerShell 5.1
    $null = $proc.Handle
    Write-JobState @{
      status = 'running'
      operation = $Operation
      platformPid = [int]$proc.Id
      wrapperPid = [int]$PID
      outputPath = $OutputPath
      sourceDir = $SourceDir
      logFile = $logFile
      startedAt = $jobStartedAt
    }

    $hasProbe = $null -ne ("OnecWinProbe" -as [type])
    $modalSince = $null
    $modalTitle = ''
    while (-not $proc.HasExited) {
      if ($proc.WaitForExit(1000)) { break }
      if (-not $hasProbe) { continue }
      $matched = ''
      try {
        $winTitles = [OnecWinProbe]::GetVisibleWindowTitles([int]$proc.Id)
        foreach ($wt in $winTitles) {
          if ($wt -imatch $modalPattern) {
            $matched = $wt
            break
          }
        }
      } catch { }
      if ($matched) {
        if ($null -eq $modalSince) {
          $modalSince = [DateTime]::UtcNow
        }
        $modalTitle = $matched
        $heldSec = ([DateTime]::UtcNow - $modalSince).TotalSeconds
        if ($heldSec -ge 6) {
          $actionHint = if ($modalTitle -imatch 'Подключение к хранилищу') {
            'Проверьте логин и пароль пользователя Хранилища конфигураций 1С в настройках / переменных окружения (ONEC_CR_REPO_PASSWORD).'
          } elseif ($modalTitle -imatch 'Предупреждение безопасности') {
            'Разрешите запуск файла/обработки в окне «Предупреждение безопасности 1С» или добавьте путь в conf.cfg (DisableUnsafeActionProtection).'
          } else {
            'Переключите авторизацию Базы А с «Без авторизации» на «Доменная ОС (/WA+)» или «Логин и пароль 1С (/N /P)», либо активируйте пользователя ibcmd.'
          }
          $modalErrorMsg = "Обнаружено зависание 1cv8.exe на модальном окне «$modalTitle» (>= 6 с). Процесс принудительно завершён. $actionHint"
          try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch { }
          try { [void]$proc.WaitForExit(3000) } catch { }
          break
        }
      } else {
        $modalSince = $null
        $modalTitle = ''
      }
    }
    if (-not $modalErrorMsg) {
      $proc.WaitForExit()
    }
  } catch {
    $errMsg = $_.Exception.Message
    Write-JobState @{
      status = 'failed'
      exitCode = -1
      wrapperPid = [int]$PID
      finishedAt = (Get-Date).ToUniversalTime().ToString('o')
      error = $errMsg
    }
    throw
  }

  if ($modalErrorMsg) {
    Write-JobState @{
      status = 'failed'
      exitCode = 2
      platformPid = [int]$proc.Id
      wrapperPid = [int]$PID
      finishedAt = (Get-Date).ToUniversalTime().ToString('o')
      logTail = $modalErrorMsg
      error = $modalErrorMsg
    }
    [Console]::Error.WriteLine($modalErrorMsg)
    exit 2
  }

  $logText = if (Test-Path $logFile) { [System.IO.File]::ReadAllText($logFile, [System.Text.Encoding]::UTF8) } else { '' }
  $logTail = if ($logText.Length -gt 8000) { $logText.Substring($logText.Length - 8000) } else { $logText }

  # Final exit code: prefer /DumpResult, then process ExitCode. Unknown result is never treated as success.
  $rawExit = $null
  try { $rawExit = $proc.ExitCode } catch { $rawExit = $null }
  $dumpResultCode = $null
  if (Test-Path $dumpResultFile) {
    try {
      $drText = ([System.IO.File]::ReadAllText($dumpResultFile)).Trim([char]0xFEFF, ' ', "`r", "`n", "`t")
      if ($drText -match '^-?\d+') { $dumpResultCode = [int]$Matches[0] }
    } catch { }
  }
  $effExit = 0
  $failReason = ''
  if ($null -ne $dumpResultCode -and $dumpResultCode -ne 0) {
    $effExit = $dumpResultCode
  } elseif ($null -ne $rawExit -and [int]$rawExit -ne 0) {
    $effExit = [int]$rawExit
  } elseif ($null -eq $rawExit -and $null -eq $dumpResultCode) {
    $effExit = 1
    $failReason = '1cv8.exe завершился, но код результата не получен (нет ни кода выхода, ни файла /DumpResult).'
  }

  # Status report must exist and be non-empty; otherwise 1cv8 failed to connect to CR
  if ($effExit -eq 0 -and $Operation -eq 'status' -and $reportOut) {
    $repLen = if (Test-Path $reportOut) { (Get-Item $reportOut).Length } else { 0 }
    if ($repLen -le 0) {
      $effExit = 3
      $failReason = 'Отчёт Хранилища конфигураций не сформирован: 1cv8.exe не смог подключиться к Хранилищу или прочитать его (проверьте адрес ХР, логин и пароль пользователя ХР в настройках / переменных окружения).'
    }
  }

  # On partial load (-files), 1cv8 may skip unknown metadata objects, log an error to /Out, and still exit 0
  if ($effExit -eq 0 -and $Operation -eq 'load-files' -and $logText) {
    $loadErr = [regex]::Match($logText, '(?im)^.*(?:Неизвестный объект метаданных|Unknown metadata object|не найден в конфигурации|не соответствует конфигурации).*$')
    if ($loadErr.Success) {
      $effExit = 4
      $failReason = "1cv8.exe завершился с кодом 0, но в журнале загрузки есть ошибка: $($loadErr.Value.Trim())"
    }
  }
  # Full/incremental dump-files (without -files) must produce Configuration.xml; otherwise 1cv8 exported nothing
  if ($effExit -eq 0 -and $Operation -eq 'dump-files' -and $fileList.Count -eq 0 -and -not $DryRun) {
    if (-not (Test-Path -LiteralPath (Join-Path $OutputPath 'Configuration.xml'))) {
      $effExit = 5
      $failReason = "1cv8.exe завершился с кодом 0, но выгрузка пуста: в «$OutputPath» нет Configuration.xml. XML не выгружен (проверьте, что Конфигуратор Базы А не занят другим процессом и у пользователя 1С есть роль «Администратор»)."
      if (Test-Path -LiteralPath (Join-Path $OutputPath 'ConfigDumpInfo.xml')) {
        $failReason += " В папке остался ConfigDumpInfo.xml от прерванной выгрузки, поэтому 1С выполняла инкрементальную выгрузку (-update) поверх неполной папки: удалите ConfigDumpInfo.xml и повторите выгрузку."
      }
    }
  }
  # Fatal 1C errors that may still exit 0 on load-files / update-db
  if ($effExit -eq 0 -and $Operation -in @('load-files', 'update-db') -and $logText) {
    $fatalErr = [regex]::Match($logText, '(?im)^.*(?:Нарушена целостность структуры конфигурации|редактирование объекта метаданных.*запрещено|требуется разблокировать все объекты|Длина ключа индекса превышает).*$')
    if ($fatalErr.Success) {
      $effExit = 4
      $failReason = "1cv8.exe завершился с кодом 0, но в журнале есть ошибка: $($fatalErr.Value.Trim())"
    }
  }

  $finalStatus = if ($effExit -eq 0) { 'completed' } else { 'failed' }
  $errText = ''
  if ($effExit -ne 0) {
    $errParts = @()
    if ($failReason) { $errParts += $failReason }
    if ($logTail.Trim()) { $errParts += $logTail.Trim() }
    if ($errParts.Count -eq 0) { $errParts += "1cv8.exe exited with code $effExit" }
    $errText = ($errParts -join "`n")
  }
  Write-JobState @{
    status = $finalStatus
    exitCode = [int]$effExit
    platformPid = [int]$proc.Id
    wrapperPid = [int]$PID
    finishedAt = (Get-Date).ToUniversalTime().ToString('o')
    logTail = $logTail
    error = $errText
  }

  if ($reportOut -and (Test-Path $reportOut) -and -not $OutputPath) {
    $repText = [System.IO.File]::ReadAllText($reportOut, [System.Text.Encoding]::UTF8)
    Remove-Item -Force -ErrorAction SilentlyContinue $reportOut
    if ($repText.Length -gt 65536 -or $Operation -eq 'status') {
      $lines = $repText -split "`r?`n"
      $totalLines = $lines.Length
      if ($Operation -eq 'status' -and $totalLines -gt 60) {
        $verMatches = [regex]::Matches($repText, '(?:Версия(?:\s+хранилища)?|Version)\s*(?::|№|#)?\s*(\d+)')
        $maxVer = 0
        foreach ($m in $verMatches) {
          $v = [int]$m.Groups[1].Value
          if ($v -gt $maxVer) { $maxVer = $v }
        }
        Write-Output "ONEC_CR_REPORT_META lines=$totalLines maxVersion=$maxVer truncated=true"
        Write-Output ($lines[0..24] -join "`n")
        Write-Output "... [truncated $($totalLines - 50) lines] ..."
        Write-Output ($lines[($totalLines - 25)..($totalLines - 1)] -join "`n")
      } elseif ($Operation -eq 'history' -and $repText.Length -gt 65536) {
        $verMatches = [regex]::Matches($repText, '(?:Версия(?:\s+хранилища)?|Version)\s*(?::|№|#)?\s*(\d+)')
        $maxVer = 0
        foreach ($m in $verMatches) {
          $v = [int]$m.Groups[1].Value
          if ($v -gt $maxVer) { $maxVer = $v }
        }
        Write-Output "ONEC_CR_REPORT_META lines=$totalLines maxVersion=$maxVer truncated=true"
        Write-Output $repText.Substring($repText.Length - 65536)
      } elseif ($repText.Length -gt 65536) {
        Write-Output ($repText.Substring(0, 65536) + "`n... [truncated]")
      } else {
        Write-Output $repText
      }
    } else {
      Write-Output $repText
    }
  }
  if ($effExit -ne 0) {
    if ($reportOut -and (Test-Path $reportOut) -and -not $OutputPath) { Remove-Item -Force -ErrorAction SilentlyContinue $reportOut }
    [Console]::Error.WriteLine($errText)
    exit $effExit
  }
  if ($logText) { Write-Output $logText }
} finally {
  if ($argsFile -and (Test-Path $argsFile)) { Remove-Item -Force -ErrorAction SilentlyContinue $argsFile }
  if ($logFile -and (Test-Path $logFile)) { Remove-Item -Force -ErrorAction SilentlyContinue $logFile }
  if ($tmpObjXml -and (Test-Path $tmpObjXml)) { Remove-Item -Force -ErrorAction SilentlyContinue $tmpObjXml }
  if ($dumpResultFile -and (Test-Path $dumpResultFile)) { Remove-Item -Force -ErrorAction SilentlyContinue $dumpResultFile }
}
