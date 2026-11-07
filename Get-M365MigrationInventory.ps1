#requires -Version 5.1
<#
.SYNOPSIS
  Read-only inventory for small Windows workgroup-to-M365 migration planning.
.EXAMPLE
  .\Get-M365MigrationInventory.ps1 -Local
.EXAMPLE
  .\Get-M365MigrationInventory.ps1 -ComputerName PC01,PC02 -AdminUser localadmin
.EXAMPLE
  .\Get-M365MigrationInventory.ps1 -ComputerList .\computers.txt -AdminUser localadmin
.NOTES
  Remote mode requires WinRM configured on targets. Does not enable WinRM,
  change TrustedHosts, store passwords, or alter endpoint configuration.
  Keep outputs restricted: usernames, software and network details are sensitive.
#>
[CmdletBinding(DefaultParameterSetName='Remote')]
param(
    [Parameter(ParameterSetName='Local',Mandatory)][switch]$Local,
    [Parameter(ParameterSetName='Remote')][string[]]$ComputerName,
    [Parameter(ParameterSetName='Remote')][string]$ComputerList,
    [Parameter(ParameterSetName='Remote')][string]$AdminUser,
    [string]$OutputPath = (Join-Path (Get-Location) ('M365Inventory-' + (Get-Date -Format 'yyyyMMdd-HHmmss')))
)
$ErrorActionPreference = 'Stop'
New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null
$collector = {
    $ErrorActionPreference = 'SilentlyContinue'
    function Safe { param([scriptblock]$Action) try { & $Action } catch { $null } }
    $os = Safe { Get-CimInstance Win32_OperatingSystem }
    $cs = Safe { Get-CimInstance Win32_ComputerSystem }
    $bios = Safe { Get-CimInstance Win32_BIOS }
    $cpu = Safe { Get-CimInstance Win32_Processor | Select-Object -First 1 }
    $regOS = Safe { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' }
    $tpm = Safe { Get-Tpm }
    $secureBoot = Safe { Confirm-SecureBootUEFI }
    $joinText = Safe { (& dsregcmd /status 2>$null) -join "`n" }
    $join = @{}
    foreach ($key in 'AzureAdJoined','DomainJoined','WorkplaceJoined','TenantName','MdmUrl') {
        $match = [regex]::Match([string]$joinText, '(?m)^\s*' + $key + '\s*:\s*(.*)$')
        $join[$key] = if ($match.Success) { $match.Groups[1].Value.Trim() } else { $null }
    }
    $localUsers = @(Safe { Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordRequired,PasswordExpires })
    $localAdmins = @(Safe { Get-LocalGroupMember -Group 'Administrators' | Select-Object Name,ObjectClass,PrincipalSource })
    $profiles = @(Safe { Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special } |
        Select-Object LocalPath,SID,LastUseTime,Loaded })
    $office = @(Safe { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' |
        Select-Object ProductReleaseIds,VersionToReport,Platform,UpdateChannel,CDNBaseUrl,ClientFolder })
    $av = Safe { Get-MpComputerStatus | Select-Object AMRunningMode,AntivirusEnabled,RealTimeProtectionEnabled,
        AntispywareEnabled,IsTamperProtected,AMProductVersion,AntivirusSignatureLastUpdated }
    $avPref = Safe { Get-MpPreference | Select-Object EnableNetworkProtection,PUAProtection }
    $bitlocker = @(Safe { Get-BitLockerVolume | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage,EncryptionMethod })
    $firewall = @(Safe { Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction })
    $disks = @(Safe { Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' |
        Select-Object DeviceID,Size,FreeSpace })
    $physicalDisks = @(Safe { Get-CimInstance Win32_DiskDrive | Select-Object Model,Size,InterfaceType })
    $adapters = @(Safe { Get-NetIPConfiguration | Where-Object IPv4Address | ForEach-Object {
        [pscustomobject]@{ InterfaceAlias=$_.InterfaceAlias;IPv4=$_.IPv4Address.IPAddress;
          Gateway=($_.IPv4DefaultGateway.NextHop -join ',');DNS=($_.DNSServer.ServerAddresses -join ',') }
    } })
    $networkProfiles = @(Safe { Get-NetConnectionProfile | Select-Object InterfaceAlias,NetworkCategory })
    $shares = @(Safe { Get-SmbMapping | Select-Object LocalPath,RemotePath,Status,Persistent })
    $connections = @(Safe { Get-SmbConnection | Select-Object ServerName,ShareName,UserName,Dialect,Encrypted })
    $printers = @(Safe { Get-Printer | Select-Object Name,DriverName,PortName,Shared })
    $services = @(Safe { Get-Service -Name 'WinRM','Sense','WinDefend' | Select-Object Name,Status,StartType })
    $activation = @(Safe { Get-CimInstance SoftwareLicensingProduct -Filter "Name like 'Windows%' and PartialProductKey is not null" |
        Select-Object Name,LicenseStatus,Description })
    $apps = @()
    foreach ($p in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        $apps += @(Safe { Get-ItemProperty $p | Where-Object DisplayName |
            Select-Object DisplayName,DisplayVersion,Publisher,InstallDate })
    }
    $apps = @($apps | Sort-Object DisplayName,DisplayVersion -Unique)
    $mdmTasks = @(Safe { Get-ScheduledTask -TaskPath '\Microsoft\Windows\EnterpriseMgmt\*' |
        Select-Object TaskName,TaskPath,State })
    [pscustomobject]@{
        CollectedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
        ComputerName = $env:COMPUTERNAME
        Manufacturer = $cs.Manufacturer; Model = $cs.Model; SerialNumber = $bios.SerialNumber
        CPU = $cpu.Name; RAM_GB = [math]::Round($cs.TotalPhysicalMemory/1GB,1)
        WindowsCaption = $os.Caption; WindowsVersion = $os.Version; WindowsBuild = $os.BuildNumber
        WindowsEdition = $regOS.EditionID; DisplayVersion = $regOS.DisplayVersion
        OSInstallDate = $os.InstallDate; LastBoot = $os.LastBootUpTime
        TPMPresent = $tpm.TpmPresent; TPMReady = $tpm.TpmReady; TPMSpecVersion = $tpm.ManufacturerVersion
        SecureBoot = $secureBoot
        Domain = $cs.Domain; PartOfDomain = $cs.PartOfDomain; JoinState = $join
        LocalUsers = $localUsers; LocalAdministrators = $localAdmins; UserProfiles = $profiles
        OfficeClickToRun = $office; Defender = $av; DefenderPreferences = $avPref
        BitLocker = $bitlocker; Firewall = $firewall; Disks = $disks; PhysicalDisks = $physicalDisks
        Network = $adapters; NetworkProfiles = $networkProfiles; SMBMappings = $shares
        SMBConnections = $connections; Printers = $printers; Services = $services
        WindowsActivation = $activation; InstalledApps = $apps; MDMEnrollmentTasks = $mdmTasks
    }
}
$targets = @()
if (-not $Local) {
    $targets += @($ComputerName | Where-Object { $_ })
    if ($ComputerList) { $targets += @(Get-Content -LiteralPath $ComputerList | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') } | ForEach-Object { $_.Trim() }) }
    $targets = @($targets | Sort-Object -Unique)
    if (-not $targets.Count) { throw 'Provide -ComputerName, -ComputerList, or -Local.' }
    if (-not $AdminUser) { throw 'Specify -AdminUser (the common local administrator username).' }
    $password = Read-Host 'Common local administrator password (not saved)' -AsSecureString
}
$summary = [System.Collections.Generic.List[object]]::new()
$failures = [System.Collections.Generic.List[object]]::new()
if ($Local) { $targets = @('LOCAL') }
foreach ($target in $targets) {
    Write-Host "Collecting $target ..."
    try {
        if ($Local) { $record = & $collector }
        else {
            $credential = [pscredential]::new("$target\$AdminUser",$password)
            $record = Invoke-Command -ComputerName $target -Credential $credential -ScriptBlock $collector -ErrorAction Stop
        }
        $safeName = ($record.ComputerName -replace '[^a-zA-Z0-9_.-]','_')
        $record | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $OutputPath "$safeName.json") -Encoding UTF8
        $summary.Add([pscustomobject]@{
            Computer=$record.ComputerName;Manufacturer=$record.Manufacturer;Model=$record.Model
            SerialNumber=$record.SerialNumber;CPU=$record.CPU;RAM_GB=$record.RAM_GB
            Windows=$record.WindowsCaption;Edition=$record.WindowsEdition;Version=$record.DisplayVersion
            Build=$record.WindowsBuild;TPM=$record.TPMPresent;TPMReady=$record.TPMReady
            SecureBoot=$record.SecureBoot;EntraJoined=$record.JoinState.AzureAdJoined
            DomainJoined=$record.JoinState.DomainJoined;MDMUrlPresent=[bool]$record.JoinState.MdmUrl
            OfficeVersion=$record.OfficeClickToRun.VersionToReport
            OfficeProducts=$record.OfficeClickToRun.ProductReleaseIds
            DefenderRealtime=$record.Defender.RealTimeProtectionEnabled
            NetworkProtection=$record.DefenderPreferences.EnableNetworkProtection
            LocalUsers=(@($record.LocalUsers | ForEach-Object Name) -join '; ')
            LocalAdmins=(@($record.LocalAdministrators | ForEach-Object Name) -join '; ')
            Profiles=(@($record.UserProfiles | ForEach-Object LocalPath) -join '; ')
            NASMappings=(@($record.SMBMappings | ForEach-Object RemotePath) -join '; ')
            SMBConnections=(@($record.SMBConnections | ForEach-Object ServerName) | Sort-Object -Unique) -join '; '
        })
    } catch {
        Write-Warning "Failed $target : $($_.Exception.Message)"
        $failures.Add([pscustomobject]@{Computer=$target;Error=$_.Exception.Message})
    }
}
$summary | Export-Csv (Join-Path $OutputPath 'Summary.csv') -NoTypeInformation -Encoding UTF8
$failures | Export-Csv (Join-Path $OutputPath 'Failures.csv') -NoTypeInformation -Encoding UTF8
Write-Host "Finished. Results: $OutputPath" -ForegroundColor Green
Write-Host "Success: $($summary.Count) | Failed: $($failures.Count)"
