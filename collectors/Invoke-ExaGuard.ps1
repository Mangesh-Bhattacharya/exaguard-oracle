<#
.SYNOPSIS
    Collect ExaGuard evidence from one or more Exadata hosts over SSH and scan it,
    from a Windows admin workstation (also runs under PowerShell 7 on macOS/Linux).

.DESCRIPTION
    Most Exadata assessment work happens from a laptop, not on the rack. This
    script does the round trip in one command:

      1. streams collectors/exaguard-collect.sh to each host over ssh and runs it
         there with bash (nothing is installed or left behind on the host)
      2. copies the resulting bundle back with scp
      3. deletes the remote bundle directory
      4. runs `exaguard scan --bundle` locally and writes one report per host

    It uses the OpenSSH client that ships with Windows 10/11 and Server 2019+,
    so there is nothing extra to install. Authentication is whatever your ssh
    config already does (keys, agent, ProxyJump); this script never handles a
    password.

    With -BundlePath it skips collection and only scans bundles you already have.

.PARAMETER Target
    One or more ssh destinations, e.g. root@exacel01 or an alias from ~/.ssh/config.

.PARAMETER BundlePath
    Existing bundle directories to scan instead of collecting.

.PARAMETER OutputDir
    Where bundles and reports go. Defaults to .\exaguard-run-<timestamp>.

.PARAMETER Format
    Report format passed to exaguard: console, json, md, html or sarif. Default html.

.PARAMETER FailOn
    Severity threshold passed to --fail-on. Default high.

.PARAMETER NoAI
    Skip the local LLM advisor (rule-based briefing only).

.EXAMPLE
    .\collectors\Invoke-ExaGuard.ps1 -Target root@exacel01, root@exacel02

.EXAMPLE
    .\collectors\Invoke-ExaGuard.ps1 -BundlePath .\exacel01-bundle -Format sarif

.NOTES
    Bundles and reports contain hostnames, management IPs and the controls a
    rack fails. Treat the output directory like a penetration test report.
#>
[CmdletBinding(DefaultParameterSetName = 'Collect')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Collect')]
    [string[]] $Target,

    [Parameter(Mandatory, ParameterSetName = 'Scan')]
    [string[]] $BundlePath,

    [string] $OutputDir = (Join-Path (Get-Location) ("exaguard-run-{0:yyyyMMdd-HHmmss}" -f (Get-Date))),

    [ValidateSet('console', 'json', 'md', 'html', 'sarif')]
    [string] $Format = 'html',

    [ValidateSet('critical', 'high', 'medium', 'low', 'info', 'none')]
    [string] $FailOn = 'high',

    [ValidateRange(1, 3600)]
    [int] $Timeout = 30,

    [switch] $NoAI
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Find-Tool([string] $Name) {
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Get-ExaGuardCommand {
    # Prefer the installed entry point; fall back to `python -m exaguard` so a
    # plain `git clone` works without `pip install -e .`.
    $exe = Find-Tool 'exaguard'
    if ($exe) { return , @($exe) }
    foreach ($py in 'py', 'python', 'python3') {
        $p = Find-Tool $py
        if ($p) {
            $pyArgv = if ($py -eq 'py') { @($p, '-3', '-m', 'exaguard') } else { @($p, '-m', 'exaguard') }
            return , $pyArgv
        }
    }
    throw "exaguard is not installed and no Python was found. Run 'pip install -e .' in the repo first."
}

function Invoke-Native([string[]] $Argv, [string] $StdIn = $null) {
    $exe = $Argv[0]
    $rest = @($Argv | Select-Object -Skip 1)
    # Send the tool's output to the console, not down the pipeline, so the
    # function returns only the exit code.
    if ($null -ne $StdIn) {
        $StdIn | & $exe @rest | Out-Host
    } else {
        & $exe @rest | Out-Host
    }
    return $LASTEXITCODE
}

function Get-SafeName([string] $Text) {
    return ($Text -replace '[^A-Za-z0-9._-]', '_')
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$exaguard = Get-ExaGuardCommand
$bundles = New-Object System.Collections.Generic.List[string]

if ($PSCmdlet.ParameterSetName -eq 'Collect') {
    foreach ($tool in 'ssh', 'scp') {
        if (-not (Find-Tool $tool)) {
            throw "$tool not found. On Windows: Settings > Optional features > OpenSSH Client."
        }
    }
    $collector = Join-Path $PSScriptRoot 'exaguard-collect.sh'
    if (-not (Test-Path $collector)) { throw "collector script not found at $collector" }
    # Normalise to LF: a CRLF checkout would make bash choke on every line.
    $script = (Get-Content -Raw -Path $collector) -replace "`r`n", "`n"

    foreach ($t in $Target) {
        $name = Get-SafeName $t
        $remoteDir = "/tmp/exaguard-bundle-$([guid]::NewGuid().ToString('N').Substring(0, 12))"
        $localDir = Join-Path $OutputDir "$name-bundle"
        Write-Host "[$t] collecting evidence..." -ForegroundColor Cyan

        $rc = Invoke-Native @('ssh', '-o', 'BatchMode=yes', $t, 'bash', '-s', '--', '-t', "$Timeout", $remoteDir) $script
        if ($rc -ne 0) {
            Write-Warning "[$t] collection failed (ssh exit $rc) - skipping this host"
            continue
        }
        $rc = Invoke-Native @('scp', '-r', '-q', '-o', 'BatchMode=yes', "${t}:$remoteDir", $localDir)
        # Always try to clean up, even if the copy failed.
        Invoke-Native @('ssh', '-o', 'BatchMode=yes', $t, 'rm', '-rf', '--', $remoteDir) | Out-Null
        if ($rc -ne 0) {
            Write-Warning "[$t] could not copy the bundle back (scp exit $rc)"
            continue
        }
        $bundles.Add($localDir)
    }
} else {
    foreach ($b in $BundlePath) {
        if (-not (Test-Path -PathType Container $b)) { throw "bundle not found: $b" }
        $bundles.Add((Resolve-Path $b).Path)
    }
}

if ($bundles.Count -eq 0) {
    Write-Error 'no bundles to scan'
    exit 2
}

$worst = 0
$ext = @{ console = 'txt'; json = 'json'; md = 'md'; html = 'html'; sarif = 'sarif' }[$Format]
foreach ($b in $bundles) {
    $report = Join-Path $OutputDir ("{0}.{1}" -f (Get-SafeName (Split-Path -Leaf $b)), $ext)
    $argv = @($exaguard) + @('scan', '--bundle', $b, '--fail-on', $FailOn, '-f', $Format, '-o', $report)
    if ($NoAI) { $argv += '--no-ai' }
    Write-Host "scanning $b" -ForegroundColor Cyan
    $rc = Invoke-Native $argv
    # exaguard exit codes: 0 clean, 1 findings at/above threshold, 2 usage, 3 interrupted
    if ($rc -gt $worst) { $worst = $rc }
    Write-Host "  report: $report"
}

Write-Host "done - output in $OutputDir"
exit $worst
