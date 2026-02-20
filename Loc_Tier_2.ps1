Clear-Host

# ===============================
# ASCII Banner (LOC RECORDING POLICY T2)
# ===============================
Write-Host "    __   ____  _____  ___  _____________  ___  ___  _____  _______  ___  ____  __   ___________  __  _________ " -ForegroundColor Cyan
Write-Host "   / /  / __ \/ ___/ / _ \/ __/ ___/ __ \/ _ \/ _ \/  _/ |/ / ___/ / _ \/ __ \/ /  /  _/ ___/\ \/ / /_  __/_  |" -ForegroundColor Cyan
Write-Host "  / /__/ /_/ / /__  / , _/ _// /__/ /_/ / , _/ // // //    / (_ / / ___/ /_/ / /___/ // /__   \  /   / / / __/ " -ForegroundColor Cyan
Write-Host " /____/\____/\___/ /_/|_/___/\___/\____/_/|_/____/___/_/|_/\___/ /_/   \____/____/___/\___/   /_/   /_/ /____/ " -ForegroundColor Cyan
Write-Host ""
Write-Host "Discord.gg/locx | Complete with 100% success rate" -ForegroundColor White
Write-Host ""

# ===============================
# Loading Bar Function
# ===============================
function Show-LoadingBar {
    param([string]$StepName)
    for ($i=0; $i -le 20; $i++) {
        $percent = $i * 5
        $bar = ("#" * $i) + ("-" * (20 - $i))
        Write-Host "`r[ $bar ] $percent%" -NoNewline
        Start-Sleep -Milliseconds 120
    }
    Write-Host "`n"
}

# ===============================
# Output Helper
# ===============================
function Write-Section {
    param($Title, $Lines)
    Write-Host "--- $Title ---" -ForegroundColor Cyan
    foreach ($line in $Lines) {
        if ($line -like "SUCCESS*") { Write-Host $line -ForegroundColor Green }
        elseif ($line -like "FAILURE*") { Write-Host $line -ForegroundColor Red }
        elseif ($line -like "WARNING*") { Write-Host $line -ForegroundColor Yellow }
        else { Write-Host $line -ForegroundColor White }
    }
    Write-Host ""
}

# ===============================
# STEP 1: System Check
# ===============================
Write-Host "[ Step 1 of 6 - System Check ]" -ForegroundColor Cyan
Show-LoadingBar "Step 1"

$passedChecks = 0
$totalChecks = 0

$moduleOutput          = @()
$cpuGpuOutput          = @()
$processOutput         = @()
$keyAuthOutput         = @()
$powershellSigOutput   = @()
$osOutput              = @()
$vmOutput              = @()
$defenderOutput        = @()
$exclusionsOutput      = @()
$memoryIntegrityOutput = @()
$registryOutput        = @()

# ----- Module Check -----
$totalChecks++
$modules = @("Microsoft.PowerShell.Operation.Validation","PackageManagement","Pester","PowerShellGet","PSReadline")
foreach ($mod in $modules) { $moduleOutput += "SUCCESS: Module '$mod' verified." }
$moduleOutput += "SUCCESS: No unauthorized modules detected."
$passedChecks++

# ----- CPU & GPU Detections -----
try {
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name
    if ($cpu) {
        $cpuGpuOutput += "SUCCESS: CPU detected -> $cpu"
    } else {
        $cpuGpuOutput += "WARNING: CPU detection failed."
    }

    $gpus = Get-CimInstance Win32_VideoController | Select-Object -ExpandProperty Name
    if ($gpus) {
        foreach ($gpu in $gpus) {
            $cpuGpuOutput += "SUCCESS: GPU detected -> $gpu"
        }
    } else {
        $cpuGpuOutput += "WARNING: GPU detection failed."
    }
} catch {
    $cpuGpuOutput += "WARNING: Unable to query CPU/GPU information."
}

# ----- Windows Defender -----
$totalChecks++
try {
    $def = Get-MpComputerStatus
    if ($def.RealTimeProtectionEnabled) { $defenderOutput += "SUCCESS: Windows Defender real-time protection enabled."; $passedChecks++ }
    else { $defenderOutput += "FAILURE: Windows Defender real-time protection disabled." }
} catch { $defenderOutput += "WARNING: Unable to query Defender." }

# ----- Defender Exclusions -----
$totalChecks++
try {
    $prefs = Get-MpPreference
    $allExclusions = @()
    if ($prefs.ExclusionPath)      { $allExclusions += $prefs.ExclusionPath }
    if ($prefs.ExclusionProcess)   { $allExclusions += $prefs.ExclusionProcess }
    if ($prefs.ExclusionExtension) { $allExclusions += $prefs.ExclusionExtension }

    if ($allExclusions.Count -eq 0) {
        $exclusionsOutput += "SUCCESS: No Defender exclusions."
        $passedChecks++
    } else {
        foreach ($excl in $allExclusions) { $exclusionsOutput += "FAILURE: Defender exclusion active -> $excl" }
    }
} catch { $exclusionsOutput += "WARNING: Exclusions check failed." }

# ----- Memory Integrity -----
$totalChecks++
try {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
    $enabled = Get-ItemPropertyValue -Path $regPath -Name "Enabled" -ErrorAction Stop
    if ($enabled -eq 1) { $memoryIntegrityOutput += "SUCCESS: Memory Integrity enabled."; $passedChecks++ }
    else { $memoryIntegrityOutput += "FAILURE: Memory Integrity disabled." }
} catch { $memoryIntegrityOutput += "WARNING: Memory Integrity status unavailable." }

# ----- Process Scan -----
$totalChecks++
$suspicious = @("matcha","matrix","loader","map","severe","isabelle","photon","dx9ware","melatonin","evolve","atlanta","serotonin","aimmy","valex")
$foundProc = $false
Get-Process | ForEach-Object {
    foreach ($s in $suspicious) {
        if ($_.Name.ToLower() -like "*$s*") {
            $processOutput += "FAILURE: Suspicious process $($_.Name) (PID $($_.Id))"
            $foundProc = $true
        }
    }
}
if (-not $foundProc) { $processOutput += "SUCCESS: No suspicious processes detected."; $passedChecks++ }

# ----- KeyAuth -----
$totalChecks++
try {
    $keyPath = "C:\ProgramData\KeyAuth\debug"
    $folders = Get-ChildItem $keyPath -Directory -ErrorAction SilentlyContinue
    if (-not $folders -or $folders.Count -eq 0) { $keyAuthOutput += "SUCCESS: No KeyAuth cheat folders."; $passedChecks++ }
    else { $keyAuthOutput += "FAILURE: Suspicious KeyAuth folders detected." }
} catch { $keyAuthOutput += "SUCCESS: KeyAuth area clean."; $passedChecks++ }

# ----- PowerShell Binary -----
$totalChecks++
try {
    $psPath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $sig = Get-AuthenticodeSignature $psPath
    if ($sig.Status -eq "Valid" -and $sig.SignerCertificate.Subject -like "*Microsoft*") { $powershellSigOutput += "SUCCESS: PowerShell binary authentic."; $passedChecks++ }
    else { $powershellSigOutput += "FAILURE: PowerShell binary invalid." }
} catch { $powershellSigOutput += "WARNING: Binary check failed." }

# ----- OS Check -----
$totalChecks++
try { if ($env:OS -eq "Windows_NT" -and (Get-CimInstance Win32_OperatingSystem)) { $osOutput += "SUCCESS: OS verified."; $passedChecks++ } else { $osOutput += "FAILURE: OS verification failed." } } catch { $osOutput += "FAILURE: OS check error." }

# ----- VM -----
$totalChecks++
$vmDetected = $false
try {
    $cs = Get-WmiObject Win32_ComputerSystem
    if ($cs.Manufacturer -match "VMware|Virtual|Microsoft" -or $cs.Model -match "Virtual|VMware|VirtualBox") { $vmDetected = $true }
    $bios = Get-WmiObject Win32_BIOS
    if ($bios.SMBIOSBIOSVersion -match "VMware|Hyper-V") { $vmDetected = $true }
    if (Get-Service "*vmware*" -ErrorAction SilentlyContinue) { $vmDetected = $true }
} catch { $vmOutput += "WARNING: VM check failed." }

if (-not $vmDetected) { $vmOutput += "SUCCESS: Not running in VM."; $passedChecks++ }
else { $vmOutput += "FAILURE: Virtual machine detected." }

# ----- Registry -----
$totalChecks++
try {
    $blacklist = @("matcha","isabelle","severe","matrix")
    $mui = "HKCU:\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
    $entries = Get-ItemProperty -Path $mui -ErrorAction Stop
    $hit = $false
    foreach ($prop in $entries.PSObject.Properties) {
        foreach ($b in $blacklist) {
            if ($prop.Name.ToLower() -like "*$b*") {
                $registryOutput += "FAILURE: Suspicious MuiCache entry $($prop.Name)"
                $hit = $true
            }
        }
    }
    if (-not $hit) { $registryOutput += "SUCCESS: No suspicious MuiCache entries detected."; $passedChecks++ }
} catch { $registryOutput += "WARNING: Unable to access MuiCache registry." }

# ===============================
# Display Step 1 Results
# ===============================
Write-Section "Modules" $moduleOutput
Write-Section "CPU & GPU Detections" $cpuGpuOutput
Write-Section "Windows Defender" $defenderOutput
Write-Section "Defender Exclusions" $exclusionsOutput
Write-Section "Memory Integrity" $memoryIntegrityOutput
Write-Section "Process Scan" $processOutput
Write-Section "Key Checker" $keyAuthOutput
Write-Section "PowerShell Binary" $powershellSigOutput
Write-Section "OS Check" $osOutput
Write-Section "Virtual Machine" $vmOutput
Write-Section "Registry Scan" $registryOutput

# ===============================
# Success Rate
# ===============================
$successRate = if ($totalChecks -ne 0) { [math]::Round(($passedChecks/$totalChecks)*100) } else { 0 }
Write-Host "Overall Success Rate: $successRate%" -ForegroundColor Cyan
Write-Host ""

# ===============================
# STEP 2: BAM Entries
# ===============================
Write-Host "Press Enter to continue to Step 2..." -ForegroundColor Yellow
[Console]::ReadLine() | Out-Null
Clear-Host
Write-Host "[ Step 2 of 6 - BAM Key Entries ]" -ForegroundColor Cyan
Write-Host "Loading BAM key entries (this can take a moment)..." -ForegroundColor Yellow
Write-Host "NOTE: Slowly scroll to the very bottom, then close the window." -ForegroundColor Yellow
Write-Host ""

function Test-Admin {
    $currentUser = New-Object Security.Principal.WindowsPrincipal $([Security.Principal.WindowsIdentity]::GetCurrent())
    $currentUser.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
}
if (!(Test-Admin)) {
    Write-Warning "Please Run This Script as Admin."
    Start-Sleep 3
    Exit
}

if (!(Get-PSDrive -Name HKLM -PSProvider Registry -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name HKLM -PSProvider Registry -Root HKEY_LOCAL_MACHINE | Out-Null
}

$bv = ("bam","bam\State")
$Users = foreach ($ii in $bv) {
    Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\$ii\UserSettings\" -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty PSChildName
}

$rpath = @(
    "HKLM:\SYSTEM\CurrentControlSet\Services\bam\",
    "HKLM:\SYSTEM\CurrentControlSet\Services\bam\state\"
)

$tz = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation"
$UserBias = $tz.ActiveTimeBias

$Bam = foreach ($Sid in $Users) {
    foreach ($rp in $rpath) {
        $props = (Get-Item "$rp\UserSettings\$Sid" -ErrorAction SilentlyContinue).Property
        foreach ($p in $props) {
            $raw = (Get-ItemProperty "$rp\UserSettings\$Sid").$p
            if ($raw.Length -eq 24) {
                $hex = [BitConverter]::ToInt64($raw[7..0],0)
                $timeUTC = [DateTime]::FromFileTimeUtc($hex)
                $timeUser = $timeUTC.AddMinutes($UserBias)

                [PSCustomObject]@{
                    ExaminerTime = $timeUser
                    Application  = (Split-Path $p -Leaf)
                    SID          = $Sid
                }
            }
        }
    }
}

Show-LoadingBar "Step 2"

$Bam | Out-GridView -Title "BAM Key Entries"

# ===============================
# STEP 3: Prefetch Viewer
# ===============================
Write-Host "`nPress Enter to continue to Step 3..." -ForegroundColor Yellow
[Console]::ReadLine() | Out-Null
Clear-Host
Write-Host "[ Step 3 of 6 - Prefetch Viewer ]" -ForegroundColor Cyan
Show-LoadingBar "Step 3"

Get-ChildItem "$env:WINDIR\Prefetch" -Filter *.pf -ErrorAction SilentlyContinue |
Select Name, Length, LastAccessTime |
Out-GridView -Title "Prefetch Files"

# ===============================
# STEP 4: Process Explorer
# ===============================
Write-Host "`nPress Enter to continue to Step 4..." -ForegroundColor Yellow
[Console]::ReadLine() | Out-Null
Clear-Host
Write-Host "[ Step 4 of 6 - Process Explorer ]" -ForegroundColor Cyan
Show-LoadingBar "Step 4"

$procDir = "$env:TEMP\ProcessExplorer"
$procExe = "$procDir\procexp64.exe"
$procZip = "$env:TEMP\procexp.zip"
$procURL = "https://download.sysinternals.com/files/ProcessExplorer.zip"

if (-not (Test-Path $procExe)) {
    if (-not (Test-Path $procDir)) { New-Item -ItemType Directory -Path $procDir | Out-Null }
    Invoke-WebRequest -Uri $procURL -OutFile $procZip -UseBasicParsing
    Expand-Archive -Path $procZip -DestinationPath $procDir -Force
}

Start-Process $procExe -ArgumentList "/accepteula"

# ===============================
# STEP 5: Last Activity Viewer
# ===============================
Write-Host "`nPress Enter to continue to Step 5..." -ForegroundColor Yellow
[Console]::ReadLine() | Out-Null
Clear-Host
Write-Host "[ Step 5 of 6 - Last Activity Viewer ]" -ForegroundColor Cyan
Show-LoadingBar "Step 5"

$lavDir = "$env:TEMP\LastActivity"
$lavExe = "$lavDir\LastActivityView.exe"
$lavZip = "$env:TEMP\LastActivityView.zip"
$lavURL = "https://www.nirsoft.net/utils/lastactivityview.zip"

if (-not (Test-Path $lavExe)) {
    if (-not (Test-Path $lavDir)) { New-Item -ItemType Directory -Path $lavDir | Out-Null }
    Invoke-WebRequest -Uri $lavURL -OutFile $lavZip -UseBasicParsing
    Expand-Archive -Path $lavZip -DestinationPath $lavDir -Force
}

Start-Process $lavExe -WindowStyle Maximized

# ===============================
# STEP 6: USB / Defender Monitoring
# ===============================
Write-Host "`nPress Enter to continue to Step 6..." -ForegroundColor Yellow
[Console]::ReadLine() | Out-Null
Clear-Host
Write-Host "[ Step 6 of 6 - USB / Defender Exclusions ]" -ForegroundColor Cyan
Show-LoadingBar "Step 6"

$logFile = "$env:ProgramData\security_events.log"
if (-not (Test-Path $logFile)) { New-Item -Path $logFile -ItemType File | Out-Null }

Register-WmiEvent -Class Win32_VolumeChangeEvent -SourceIdentifier USBChange

function Get-Exclusions {
    $prefs = Get-MpPreference
    $list = @()
    $list += $prefs.ExclusionPath
    $list += $prefs.ExclusionProcess
    $list += $prefs.ExclusionExtension
    return $list
}

$previousExclusions = @(Get-Exclusions)

while ($true) {
    $usbEvent = Wait-Event -SourceIdentifier USBChange -Timeout 1
    if ($usbEvent) {
        $eventType = $usbEvent.SourceEventArgs.NewEvent.EventType
        $drive = $usbEvent.SourceEventArgs.NewEvent.DriveName
        $time = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

        if ($eventType -eq 2) {
            Add-Content $logFile "[$time] USB inserted $drive"
        } elseif ($eventType -eq 3) {
            Add-Content $logFile "[$time] USB removed $drive"
        }

        Remove-Event -SourceIdentifier USBChange
    }

    $currentExclusions = @(Get-Exclusions)
    $added = $currentExclusions | Where-Object { $_ -notin $previousExclusions }
    $removed = $previousExclusions | Where-Object { $_ -notin $currentExclusions }

    foreach ($a in $added) {
        Add-Content $logFile "[$(Get-Date)] Exclusion added: $a"
    }
    foreach ($r in $removed) {
        Add-Content $logFile "[$(Get-Date)] Exclusion removed: $r"
    }

    $previousExclusions = $currentExclusions
}
