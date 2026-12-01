<#
.SYNOPSIS
    Exports DC01 logon and Kerberos events from the Security log to CSV for analysis in KQL.

.DESCRIPTION
    Flattens each event's EventData into columns named like Microsoft Sentinel's SecurityEvent
    table, so queries written against the export carry over to Sentinel with few changes.
    Run it in an elevated PowerShell on the domain controller.

    Raw exports contain lab account names, so they are kept out of the repository (.gitignore).

.EXAMPLE
    .\Export-SecurityEvents.ps1
    Exports the last 7 days.

.EXAMPLE
    .\Export-SecurityEvents.ps1 -Since '2026-12-01 18:40' -OutFile C:\LabExport\dc01-attack.csv
    Exports the Phase 4 attack window.
#>
param(
    [datetime]$Since   = (Get-Date).AddDays(-7),
    # 4624/4625 logon success/failure, 4648 explicit credentials, 4768 TGT, 4769 service ticket,
    # 4771 Kerberos pre-authentication failure, 4740 lockout, 4776 NTLM credential validation
    [int[]]$EventId    = @(4624, 4625, 4648, 4768, 4769, 4771, 4740, 4776),
    [string]$OutFile   = 'C:\LabExport\dc01-security.csv'
)

New-Item -ItemType Directory -Path (Split-Path $OutFile) -Force | Out-Null

$events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $EventId; StartTime = $Since } -ErrorAction SilentlyContinue

$rows = foreach ($e in $events) {
    $x = [xml]$e.ToXml()
    $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    [pscustomobject]@{
        TimeGenerated        = $e.TimeCreated.ToUniversalTime().ToString('o')
        Computer             = $e.MachineName
        EventID              = $e.Id
        TargetUserName       = $d['TargetUserName']
        TargetDomainName     = $d['TargetDomainName']
        TargetAccount        = if ($d['TargetUserName']) { "$($d['TargetDomainName'])\$($d['TargetUserName'])" } else { '' }
        IpAddress            = "$($d['IpAddress'])" -replace '^::ffff:', ''
        LogonType            = $d['LogonType']
        Status               = $d['Status']
        SubStatus            = $d['SubStatus']
        ServiceName          = $d['ServiceName']
        TicketEncryptionType = $d['TicketEncryptionType']
        WorkstationName      = if ($d['WorkstationName']) { $d['WorkstationName'] } else { $d['Workstation'] }
        AuthPackage          = $d['AuthenticationPackageName']
    }
}

$rows | Export-Csv -Path $OutFile -NoTypeInformation -Encoding UTF8
"Exported $(@($rows).Count) events to $OutFile"
# Keep these counts: they should match a summarize-by-EventID query after ingestion.
$rows | Group-Object EventID | Sort-Object Name | Format-Table Name, Count -AutoSize
