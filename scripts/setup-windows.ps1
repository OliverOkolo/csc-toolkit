<#
.SYNOPSIS
Installs the CSC Toolkit command-line tools through WinGet.
.EXAMPLE
.\scripts\setup-windows.ps1 -DryRun
.EXAMPLE
.\scripts\setup-windows.ps1 -Check
#>
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Check')]
    [switch] $Check,

    [Parameter(ParameterSetName = 'Plan')]
    [switch] $DryRun
)

$ErrorActionPreference = 'Stop'
# Handle the documented WinGet return codes explicitly in PowerShell 7 as well as 5.1.
$PSNativeCommandUseErrorActionPreference = $false

if ($env:OS -ne 'Windows_NT') {
    throw 'Run this installer in PowerShell on Windows.'
}

$packages = @(
    'Python.Python.3.13',
    'Git.Git',
    'BurntSushi.ripgrep.MSVC',
    'jqlang.jq',
    'SQLite.SQLite',
    'OliverBetz.ExifTool',
    'WiresharkFoundation.Wireshark',
    '7zip.7zip'
)
$options = @(
    '--exact', '--source', 'winget', '--no-upgrade', '--silent',
    '--disable-interactivity', '--accept-package-agreements', '--accept-source-agreements'
)

function Find-Executable {
    param([string] $Name, [string[]] $Paths = @())
    $onPath = @(Get-Command $Name -CommandType Application -All -ErrorAction SilentlyContinue |
        ForEach-Object { $_.Source })
    foreach ($path in ($onPath + $Paths | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        if ($Name -eq 'python.exe') {
            if ($path -like '*\Microsoft\WindowsApps\*') { continue }
            & $path -I -c 'import sys; raise SystemExit(sys.version_info < (3, 13))'
            if ($LASTEXITCODE -ne 0) { continue }
        }
        return $path
    }
}

if ($Check) {
    $programRoots = @($env:ProgramFiles, $env:ProgramW6432, ${env:ProgramFiles(x86)}) |
        Where-Object { $_ } | Select-Object -Unique
    $userPrograms = Join-Path $env:LOCALAPPDATA 'Programs'
    $locations = [ordered]@{
        'python.exe'   = @((@($userPrograms) + $programRoots) | ForEach-Object {
            Join-Path $_ 'Python\Python313\python.exe'
            Join-Path $_ 'Python313\python.exe'
        })
        'git.exe'      = @($programRoots | ForEach-Object { Join-Path $_ 'Git\cmd\git.exe' })
        'rg.exe'       = @()
        'jq.exe'       = @()
        'sqlite3.exe'  = @()
        'exiftool.exe' = @((@($userPrograms) + $programRoots) | ForEach-Object {
            Join-Path $_ 'ExifTool\exiftool.exe'
        })
        'tshark.exe'   = @($programRoots | ForEach-Object { Join-Path $_ 'Wireshark\tshark.exe' })
        '7z.exe'       = @($programRoots | ForEach-Object { Join-Path $_ '7-Zip\7z.exe' })
    }

    $missing = $false
    foreach ($entry in $locations.GetEnumerator()) {
        $path = Find-Executable $entry.Key $entry.Value
        if ($path) {
            Write-Output ('OK      {0} {1}' -f $entry.Key, $path)
        }
        else {
            Write-Output ('MISSING {0}' -f $entry.Key)
            $missing = $true
        }
    }
    if ($missing) { exit 1 }
    exit 0
}

if ($DryRun) {
    foreach ($id in $packages) {
        Write-Output ('+ winget install --id {0} {1}' -f $id, ($options -join ' '))
    }
    exit 0
}

$winget = Find-Executable 'winget.exe'
if (-not $winget) {
    throw 'WinGet is required. Install or update Microsoft App Installer, then reopen PowerShell.'
}

$failed = @()
foreach ($id in $packages) {
    Write-Host ("Installing $id")
    & $winget install --id $id @options
    # 0x8A15002B and 0x8A15010D indicate an existing installation.
    if ($LASTEXITCODE -notin @(0, -1978335189, -1978334963)) {
        $failed += "$id ($LASTEXITCODE)"
    }
}

if ($failed.Count) {
    throw ('Package installation failed for {0}. Rerun after resolving the listed errors.' -f ($failed -join ', '))
}
Write-Output 'Open a fresh PowerShell session and run .\scripts\setup-windows.ps1 -Check.'
