param(
    [Parameter(Position = 0)]
    [ValidateSet("build", "run-server", "run-client", "genkey", "clean", "help")]
    [string]$Target = "help"
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$BinDir = Join-Path $Root "bin"
$Binary = Join-Path $BinDir "whitenoise.exe"
$CmdPath = "./cmd/whitenoize"
$ConfigPath = Join-Path $Root "config.json"
$DefaultToolchain = "go1.25.4+auto"

function Get-JsonProperty {
    param(
        $Object,
        [string]$Name,
        $Default
    )
    if ($null -eq $Object) {
        return $Default
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) {
        return $Default
    }
    $val = $prop.Value
    if ($null -eq $val -or ($val -is [string] -and $val.Trim() -eq "")) {
        return $Default
    }
    return $val
}

function Read-AppConfig {
    param([string]$Path)

    if (-not (Test-Path $Path)) {
        throw "config file not found: $Path"
    }

    $text = Get-Content -Raw -Path $Path
    $cfg = $text | ConvertFrom-Json

    $serverListen = [string](Get-JsonProperty -Object $cfg -Name "serverListen" -Default "0.0.0.0:8443")
    $clientListen = [string](Get-JsonProperty -Object $cfg -Name "clientListen" -Default "127.0.0.1:1080")
    $serverAddr = [string](Get-JsonProperty -Object $cfg -Name "serverAddr" -Default "127.0.0.1:8443")
    $transport = [string](Get-JsonProperty -Object $cfg -Name "transport" -Default "tcp")
    $to = Get-JsonProperty -Object $cfg -Name "timeout" -Default 30
    $timeout = [int]$to
    $pskKey = [string](Get-JsonProperty -Object $cfg -Name "pskKey" -Default "")

    $verboseRaw = Get-JsonProperty -Object $cfg -Name "verbose" -Default $false
    $verbose = $false
    if ($verboseRaw -is [bool]) {
        $verbose = $verboseRaw
    } elseif ($verboseRaw -eq 1 -or $verboseRaw -eq "1" -or $verboseRaw -eq "true") {
        $verbose = $true
    }

    return [pscustomobject]@{
        ServerListen = $serverListen
        ClientListen = $clientListen
        ServerAddr   = $serverAddr
        Transport    = $transport
        Timeout      = $timeout
        Verbose      = $verbose
        PskKey       = $pskKey
    }
}

function Ensure-Built {
    if (-not (Test-Path $BinDir)) {
        New-Item -ItemType Directory -Path $BinDir | Out-Null
    }

    if (-not $env:GOTOOLCHAIN) {
        $env:GOTOOLCHAIN = $DefaultToolchain
    }

    Write-Host "Building $Binary ..."
    & go build -o $Binary $CmdPath
    if ($LASTEXITCODE -ne 0) {
        throw "go build failed with exit code $LASTEXITCODE"
    }
}

function Require-Key {
    param([string]$Key)
    if (-not $Key -or $Key -eq "REPLACE_WITH_64_HEX_CHARS") {
        throw "pskKey is empty or placeholder. Set pskKey in config.json or generate with .\build.ps1 genkey"
    }
}

function Show-Help {
    Write-Host "Usage: .\build.ps1 <target>"
    Write-Host ""
    Write-Host "Targets:"
    Write-Host "  build       Build binary to .\bin\whitenoise.exe"
    Write-Host "  run-server  Run server with config.json values"
    Write-Host "  run-client  Run client with config.json values"
    Write-Host "  genkey      Generate random 32-byte PSK (hex)"
    Write-Host "  clean       Remove .\bin directory"
    Write-Host "  help        Show this help"
}

$AppCfg = Read-AppConfig -Path $ConfigPath

$VerboseFlag = @()
if ($AppCfg.Verbose) {
    $VerboseFlag = @("-v")
}

switch ($Target) {
    "build" {
        Ensure-Built
    }
    "run-server" {
        Ensure-Built
        Require-Key -Key $AppCfg.PskKey
        & $Binary "server" $AppCfg.PskKey "--listen" $AppCfg.ServerListen "-T" $AppCfg.Transport "-t" $AppCfg.Timeout @VerboseFlag
    }
    "run-client" {
        Ensure-Built
        Require-Key -Key $AppCfg.PskKey
        & $Binary "client" "--config" $ConfigPath @VerboseFlag
    }
    "genkey" {
        Ensure-Built
        & $Binary "genkey"
    }
    "clean" {
        if (Test-Path $BinDir) {
            Remove-Item -Path $BinDir -Recurse -Force
        }
    }
    default {
        Show-Help
    }
}
