<#
.SYNOPSIS
    Exporta los inicios de sesión (4624) y fallos (4625) del registro de Seguridad
    de Windows en formato JSON Lines para analizarlos con logsentinel.

.DESCRIPTION
    Requiere una consola de PowerShell como administrador (el registro de Seguridad
    está protegido). Solo se exportan los campos necesarios: fecha (UTC), id de
    evento, usuario, IP de origen y tipo de inicio de sesión.

.EXAMPLE
    .\export-windows-events.ps1 -Hours 48 -Output security.jsonl
    logsentinel analyze security.jsonl
#>
param(
    [int]$Hours = 24,
    [string]$Output = "security.jsonl"
)

$ErrorActionPreference = "Stop"

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Ejecuta este script en una consola de PowerShell como administrador: el registro de Seguridad está protegido."
    exit 1
}
$since = (Get-Date).AddHours(-$Hours)

try {
    $events = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4624, 4625; StartTime = $since }
} catch [System.Exception] {
    if ($_.Exception.Message -match "No events were found|No se encontraron") {
        Write-Warning "No hay eventos 4624/4625 en las últimas $Hours horas."
        exit 0
    }
    throw
}

$lines = foreach ($evt in $events) {
    $xml = [xml]$evt.ToXml()
    $data = @{}
    foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
    [pscustomobject]@{
        TimeCreated    = $evt.TimeCreated.ToUniversalTime().ToString("o")
        Id             = $evt.Id
        TargetUserName = $data["TargetUserName"]
        IpAddress      = $data["IpAddress"]
        LogonType      = [int]$data["LogonType"]
    } | ConvertTo-Json -Compress
}

$lines | Set-Content -Path $Output -Encoding utf8
Write-Host "Exportados $($lines.Count) eventos a $Output"
