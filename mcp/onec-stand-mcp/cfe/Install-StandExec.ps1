﻿<#
.SYNOPSIS
    Устанавливает и настраивает расширение stand-exec (ИсполнительСтенда) на тестовой базе 1С.

.DESCRIPTION
    Самодостаточный скрипт без внешних зависимостей:
    1) Загружает XML-расширение из cfe/extension через 1cv8 DESIGNER (если не указан -SkipLoad);
    2) Снимает БезопасныйРежим и ЗащитаОтОпасныхДействий через V83.COMConnector (Соединение 1);
    3) Включает метку стенда ИС_МеткаСтенда и при необходимости публикует OData (Соединение 2).
#>
[CmdletBinding()]
param(
    [string]$BasePath = "",
    [string]$ServerName = "",
    [string]$InfobaseName = "",
    [string]$UserName = "",
    [string]$Password = "",
    [string]$V8Path = "",
    [string]$ExtensionName = "ИсполнительСтенда",
    [switch]$ArmExecutor,
    [switch]$PublishOData,
    [switch]$SkipLoad
)

$ErrorActionPreference = "Stop"

function Resolve-1CV8Executable([string]$ExplicitPath) {
    if ($ExplicitPath) {
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            throw "1cv8.exe не найден по пути: $ExplicitPath"
        }
        return $ExplicitPath
    }
    $roots = @(
        "${env:ProgramFiles}\1cv8",
        "${env:ProgramFiles(x86)}\1cv8"
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) }

    $found = @()
    foreach ($r in $roots) {
        $found += Get-ChildItem -LiteralPath $r -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName "bin\1cv8.exe" } |
            Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }
    }
    $picked = $found | Sort-Object -Descending | Select-Object -First 1
    if (-not $picked) {
        throw "Не найден 1cv8.exe. Укажите путь параметром -V8Path."
    }
    return $picked
}

if (-not $BasePath -and (-not $ServerName -or -not $InfobaseName)) {
    throw "Укажите -BasePath (файловая ИБ) либо -ServerName и -InfobaseName (серверная ИБ)."
}

$extSource = Join-Path $PSScriptRoot "extension"
if (-not $SkipLoad -and -not (Test-Path -LiteralPath (Join-Path $extSource "Configuration.xml") -PathType Leaf)) {
    throw "Не найдены исходники расширения: $extSource"
}

$connParts = @()
$cliConnArgs = @()
if ($BasePath) {
    $absBase = [System.IO.Path]::GetFullPath($BasePath)
    $connParts += "File=""$absBase"""
    $cliConnArgs += @("/F", $absBase)
} else {
    $connParts += "Srvr=""$ServerName"""
    $connParts += "Ref=""$InfobaseName"""
    $cliConnArgs += @("/S", "$ServerName/$InfobaseName")
}
if ($UserName) {
    $connParts += "Usr=""$UserName"""
    $connParts += "Pwd=""$Password"""
    $cliConnArgs += @("/N", $UserName)
    if ($Password) { $cliConnArgs += @("/P", $Password) }
}
$connectionString = $connParts -join ";"

if (-not $SkipLoad) {
    $v8 = Resolve-1CV8Executable $V8Path
    $logFile = Join-Path ([System.IO.Path]::GetTempPath()) ("install-stand-exec-" + [Guid]::NewGuid().ToString("N") + ".log")
    $designerArgs = @("DESIGNER") + $cliConnArgs + @(
        "/LoadConfigFromFiles", $extSource,
        "-Extension", $ExtensionName,
        "-updateDBCfg",
        "/DisableStartupDialogs",
        "/DisableStartupMessages",
        "/Out", $logFile
    )
    Write-Host "Загрузка расширения $ExtensionName..."
    $proc = Start-Process -FilePath $v8 -ArgumentList $designerArgs -Wait -PassThru -NoNewWindow
    if ($proc.ExitCode -ne 0) {
        $logText = if (Test-Path -LiteralPath $logFile) { Get-Content -LiteralPath $logFile -Raw } else { "" }
        throw "Ошибка загрузки расширения (exit $($proc.ExitCode)): $logText"
    }
    Write-Host "Расширение $ExtensionName загружено и применено."
}

$com = New-Object -ComObject "V83.COMConnector"
$conn1 = $com.Connect($connectionString)
try {
    $ext = $conn1.РасширенияКонфигурации.Получить($ExtensionName)
    if ($null -eq $ext) {
        throw "Расширение '$ExtensionName' не найдено в базе."
    }
    $ext.БезопасныйРежим = $false
    $ext.ЗащитаОтОпасныхДействий = $false
    $ext.Записать()
    Write-Host "Безопасный режим и защита от опасных действий сняты для '$ExtensionName'."
}
finally {
    if ($null -ne $conn1) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($conn1) }
}

if ($ArmExecutor -or $PublishOData) {
    $conn2 = $com.Connect($connectionString)
    try {
        if ($ArmExecutor) {
            $res = [string]$conn2.ИС_МеткаСтенда.ВключитьИсполнение()
            if ($res -ne "OK") {
                throw "Не удалось выставить метку стенда: $res"
            }
            if (-not [bool]$conn2.ИС_МеткаСтенда.ИсполнениеРазрешено()) {
                throw "Метка стенда записана, но не подтверждается чтением."
            }
            Write-Host "Метка стенда ИС_МеткаСтенда включена."
        }
        if ($PublishOData) {
            $count = [int]$conn2.ИС_ODataСтенда.ОпубликоватьВсё()
            Write-Host "В OData опубликовано объектов: $count"
        }
    }
    finally {
        if ($null -ne $conn2) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($conn2) }
    }
}
