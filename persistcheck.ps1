<#
.SYNOPSIS
    Lists the places a Windows computer starts programs automatically, and flags the odd ones.

.DESCRIPTION
    Attackers who get onto a computer want to survive a reboot. They do that by registering
    something to start automatically. persistcheck reads the common places for that and checks
    each entry with a few simple rules (is it in a folder any user can write to, does it launch a
    script host with encoded or hidden commands, does the file even exist, and so on).

    Places it reads: Run and RunOnce registry keys, Startup folders, scheduled tasks (not the
    ones Microsoft ships), automatic services, Winlogon (Shell and Userinit), Image File
    Execution Options debuggers, and WMI command-line event consumers.

    It only reads. It never changes or deletes anything.

    A "Review" result means "a person should look at this". Plenty of legitimate software
    triggers it. A "Suspicious" result means a stronger pattern, but it is still not proof of
    malware. This is a triage aid, not an antivirus.

    The script has two halves on purpose:
      * Get-PersistItems     reads the system and returns plain data (the only part that touches Windows)
      * Test-PersistItem     looks at one item and returns findings (pure logic, easy to test)

.PARAMETER Format
    Text (default) or Json.

.PARAMETER OutFile
    Write the report to this file instead of the screen.

.PARAMETER All
    Also list entries with no findings (a full inventory).

.PARAMETER NoColor
    Do not use colors in text output.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\persistcheck.ps1

.EXAMPLE
    .\persistcheck.ps1 -All -Format Json -OutFile persistence.json

.NOTES
    Exit code: 0 when nothing suspicious was found, 1 when at least one entry is Suspicious.
    Run from an elevated (administrator) prompt to read scheduled tasks and WMI fully.
#>
[CmdletBinding()]
param(
    [ValidateSet('Text', 'Json')]
    [string]$Format = 'Text',

    [string]$OutFile,

    [switch]$All,

    [switch]$NoColor
)

$script:PersistCheckVersion = '0.1.0'

# MITRE ATT&CK technique for each place we read.
$script:MitreFor = @{
    'RunKey'        = 'T1547.001'
    'StartupFolder' = 'T1547.001'
    'ScheduledTask' = 'T1053.005'
    'Service'       = 'T1543.003'
    'Winlogon'      = 'T1547.004'
    'IFEO'          = 'T1546.012'
    'WmiConsumer'   = 'T1546.003'
}

# ------------------------------------------------------------------ pure helpers (no Windows access)

# Pull the program path out of a command line, including paths that contain spaces.
function Get-CommandExecutable {
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    $c = $Command.Trim()
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 1) { return $c.Substring(1, $end - 1) }
        return $c.Substring(1)
    }
    $m = [regex]::Match($c, '^(.*?\.(exe|bat|cmd|com|scr|vbs|vbe|js|jse|wsf|ps1|msi|dll|cpl|lnk))(\s|$)', 'IgnoreCase')
    if ($m.Success) { return $m.Groups[1].Value }
    return ($c -split '\s+', 2)[0]
}

# Is this path in a place an ordinary user (or malware running as one) can write to?
function Test-UserWritablePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $p = $Path.Replace('/', '\')
    if ($p -match '\\ProgramData\\Microsoft\\Windows Defender\\') { return $false }
    $patterns = @(
        '\\Users\\[^\\]+\\AppData\\',
        '\\Users\\Public\\',
        '\\Users\\[^\\]+\\Downloads\\',
        '\\Users\\[^\\]+\\Desktop\\',
        '\\Users\\[^\\]+\\Documents\\',
        '\\Temp\\',
        '\\ProgramData\\',
        '\\\$Recycle\.Bin\\',
        '^[A-Za-z]:\\Windows\\Tasks\\'
    )
    foreach ($x in $patterns) { if ($p -match $x) { return $true } }
    return $false
}

# Look at one entry and return an object with Level (OK, Review or Suspicious) and the reasons.
function Test-PersistItem {
    param([Parameter(Mandatory)]$Item)

    $findings = New-Object System.Collections.ArrayList
    $add = {
        param($level, $rule, $reason)
        [void]$findings.Add([pscustomobject]@{ Level = $level; Rule = $rule; Reason = $reason })
    }

    $source = [string]$Item.Source
    $cmd = [string]$Item.Command
    $lower = $cmd.ToLower()
    $exe = Get-CommandExecutable $cmd
    $exeName = ''
    if ($exe) { $exeName = (($exe -split '[\\/]')[-1]).ToLower() }
    $sig = $Item.Signature
    $runAs = [string]$Item.RunAs
    $isSystem = ($runAs -match '^(SYSTEM|NT AUTHORITY\\SYSTEM|LocalSystem|S-1-5-18)$')

    if ($source -eq 'Winlogon') {
        if ($Item.Name -eq 'Shell') {
            if ($lower.Trim() -ne 'explorer.exe') {
                & $add 'Suspicious' 'P-10' "Winlogon Shell is '$cmd' instead of explorer.exe"
            }
        } elseif ($Item.Name -eq 'Userinit') {
            $parts = @($lower -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $isDefault = ($parts.Count -eq 1 -and $parts[0] -match '^[a-z]:\\windows\\system32\\userinit\.exe$')
            if (-not $isDefault) {
                & $add 'Suspicious' 'P-10' "Winlogon Userinit is '$cmd'; the default is only userinit.exe"
            }
        }
    } elseif ($source -eq 'IFEO') {
        if ($exeName -eq 'vsjitdebugger.exe') {
            & $add 'Review' 'P-11' "an Image File Execution Options debugger is set (Visual Studio JIT debugger): $cmd"
        } else {
            & $add 'Suspicious' 'P-11' "an Image File Execution Options debugger runs '$cmd' whenever '$($Item.Name)' starts"
        }
    } else {
        if ($source -eq 'WmiConsumer') {
            & $add 'Suspicious' 'P-12' 'a WMI event consumer that runs commands or scripts exists (rare, used for fileless persistence, but some management software uses it)'
        }

        # P-01 runs from a folder that users can write to
        if (Test-UserWritablePath $exe) {
            if ($sig -eq 'HashMismatch') {
                & $add 'Suspicious' 'P-01' 'runs from a user-writable folder and its digital signature does not match the file (it was changed)'
            } elseif ($isSystem -and $sig -ne 'Valid') {
                & $add 'Suspicious' 'P-01' 'runs as SYSTEM from a user-writable folder and is not validly signed'
            } elseif ($sig -ne 'Valid') {
                & $add 'Review' 'P-01' 'runs from a user-writable folder and is not validly signed'
            }
        }

        # P-02 script hosts and download tools used the way attackers use them
        if ($lower -match '(powershell|pwsh)') {
            if ($lower -match '\s-(e|ec|enc|encodedcommand)\s' -or
                $lower -match '-w(indowstyle)?\s+hidden' -or
                $lower -match 'downloadstring|downloadfile|invoke-expression|frombase64string|invoke-webrequest|net\.webclient|\biex\b') {
                & $add 'Suspicious' 'P-02' 'PowerShell is started with encoded, hidden or download-and-run options'
            }
        }
        if ($lower -match 'mshta' -and $lower -match 'https?:|javascript:|vbscript:') {
            & $add 'Suspicious' 'P-02' 'mshta runs remote or inline script'
        } elseif ($exeName -eq 'mshta.exe') {
            & $add 'Review' 'P-02' 'mshta (HTML application host) starts automatically'
        }
        if ($lower -match 'regsvr32' -and $lower -match '/i:https?|scrobj\.dll') {
            & $add 'Suspicious' 'P-02' 'regsvr32 loads a remote or scriptlet file'
        }
        if ($lower -match 'rundll32' -and $lower -match 'javascript:|https?:') {
            & $add 'Suspicious' 'P-02' 'rundll32 runs script or a remote file'
        }
        if ($lower -match 'certutil' -and $lower -match '-urlcache|-decode|-encode') {
            & $add 'Suspicious' 'P-02' 'certutil is used to download or decode a file'
        }
        if ($lower -match 'bitsadmin' -and $lower -match '/transfer|/addfile') {
            & $add 'Suspicious' 'P-02' 'bitsadmin is used to transfer a file'
        }
        if ($exeName -eq 'wscript.exe' -or $exeName -eq 'cscript.exe') {
            & $add 'Review' 'P-02' 'a Windows Script Host program starts automatically'
        }

        # P-03 a web address in the command
        if ($lower -match 'https?://') {
            & $add 'Review' 'P-03' 'the command contains a web address'
        }

        # P-04 the program is not there
        if ($Item.Exists -eq $false) {
            & $add 'Review' 'P-04' 'the program file was not found (leftover from removed software, or something that was deleted)'
        }

        # P-05 unquoted service path with spaces
        if ($source -eq 'Service' -and $exe -and -not $cmd.Trim().StartsWith('"') -and $exe -match '\s') {
            & $add 'Review' 'P-05' 'the service path has spaces and is not in quotes (unquoted service path weakness)'
        }
    }

    $level = 'OK'
    foreach ($f in $findings) {
        if ($f.Level -eq 'Suspicious') { $level = 'Suspicious'; break }
        if ($f.Level -eq 'Review') { $level = 'Review' }
    }
    [pscustomobject]@{
        Level    = $level
        Source   = $source
        Name     = [string]$Item.Name
        Location = [string]$Item.Location
        Command  = $cmd
        Mitre    = $script:MitreFor[$source]
        Findings = @($findings.ToArray())
    }
}

# ------------------------------------------------------------------ collecting entries (touches Windows)

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-PersistItem {
    param([string]$Source, [string]$Name, [string]$Location, [string]$Command, [string]$RunAs = '')
    [pscustomobject]@{
        Source = $Source; Name = $Name; Location = $Location; Command = $Command
        RunAs = $RunAs; Exists = $null; Signature = $null
    }
}

# Fill in whether the program exists and whether it is signed.
function Add-TargetInfo {
    param($Item)
    $exe = Get-CommandExecutable $Item.Command
    if (-not $exe) { return }
    try {
        $expanded = [Environment]::ExpandEnvironmentVariables($exe)
        $resolved = $null
        if (Test-Path -LiteralPath $expanded -ErrorAction SilentlyContinue) {
            $resolved = $expanded
        } else {
            $g = Get-Command $expanded -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($g -and $g.Source) { $resolved = $g.Source }
        }
        $Item.Exists = [bool]$resolved
        if ($resolved -and ($resolved -notlike "$env:windir\*")) {
            try { $Item.Signature = [string](Get-AuthenticodeSignature -LiteralPath $resolved -ErrorAction Stop).Status }
            catch { $Item.Signature = $null }
        }
    } catch {
        $Item.Exists = $null
    }
}

function Get-RunKeyItems {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($p in $paths) {
        $key = Get-Item -Path $p -ErrorAction SilentlyContinue
        if ($null -eq $key) { continue }
        foreach ($name in $key.GetValueNames()) {
            if ([string]::IsNullOrEmpty($name)) { continue }
            $item = New-PersistItem 'RunKey' $name $p ([string]$key.GetValue($name))
            Add-TargetInfo $item
            $item
        }
    }
}

function Get-StartupFolderItems {
    $folders = @(
        (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')
    )
    foreach ($folder in $folders) {
        if (-not (Test-Path -LiteralPath $folder)) { continue }
        $files = Get-ChildItem -LiteralPath $folder -Force -ErrorAction SilentlyContinue |
            Where-Object { -not $_.PSIsContainer -and $_.Name -ne 'desktop.ini' }
        foreach ($file in $files) {
            $cmd = '"' + $file.FullName + '"'
            if ($file.Extension -eq '.lnk') {
                try {
                    $shell = New-Object -ComObject WScript.Shell
                    $lnk = $shell.CreateShortcut($file.FullName)
                    $cmd = ('"{0}" {1}' -f $lnk.TargetPath, $lnk.Arguments).Trim()
                } catch {
                    $cmd = '"' + $file.FullName + '"'
                }
            }
            $item = New-PersistItem 'StartupFolder' $file.Name $folder $cmd
            Add-TargetInfo $item
            $item
        }
    }
}

function Get-ScheduledTaskItems {
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })
    } catch {
        return
    }
    foreach ($t in $tasks) {
        foreach ($a in @($t.Actions)) {
            if (-not $a.Execute) { continue }
            $ex = [Environment]::ExpandEnvironmentVariables([string]$a.Execute)
            if ($ex -match '\s' -and -not $ex.StartsWith('"')) { $ex = '"' + $ex + '"' }
            $cmd = ("$ex $($a.Arguments)").Trim()
            $item = New-PersistItem 'ScheduledTask' $t.TaskName $t.TaskPath $cmd ([string]$t.Principal.UserId)
            Add-TargetInfo $item
            $item
        }
    }
}

function Get-ServiceItems {
    try {
        $services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop |
            Where-Object { $_.StartMode -eq 'Auto' -and $_.PathName })
    } catch {
        return
    }
    foreach ($s in $services) {
        $item = New-PersistItem 'Service' $s.Name $s.DisplayName ([string]$s.PathName) ([string]$s.StartName)
        Add-TargetInfo $item
        $item
    }
}

function Get-WinlogonItems {
    $path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $key = Get-Item -Path $path -ErrorAction SilentlyContinue
    if ($null -eq $key) { return }
    foreach ($name in 'Shell', 'Userinit') {
        $v = $key.GetValue($name)
        if ($null -ne $v) { New-PersistItem 'Winlogon' $name $path ([string]$v) }
    }
}

function Get-IfeoItems {
    $base = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    $subs = Get-ChildItem -Path $base -ErrorAction SilentlyContinue
    foreach ($sub in $subs) {
        $dbg = $sub.GetValue('Debugger')
        if ($dbg) { New-PersistItem 'IFEO' $sub.PSChildName $base ([string]$dbg) }
    }
}

function Get-WmiConsumerItems {
    foreach ($cls in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        try {
            $found = @(Get-CimInstance -Namespace 'root\subscription' -ClassName $cls -ErrorAction Stop)
        } catch {
            continue
        }
        foreach ($c in $found) {
            if ($cls -eq 'CommandLineEventConsumer') {
                $cmd = [string]$c.CommandLineTemplate
            } else {
                $text = [string]$c.ScriptText
                if ($text.Length -gt 120) { $text = $text.Substring(0, 120) + '...' }
                $cmd = '[script] ' + $text
            }
            $item = New-PersistItem 'WmiConsumer' $c.Name 'root\subscription' $cmd
            if ($cls -eq 'CommandLineEventConsumer') { Add-TargetInfo $item }
            $item
        }
    }
}

function Get-PersistItems {
    $items = New-Object System.Collections.ArrayList
    $collectors = 'Get-RunKeyItems', 'Get-StartupFolderItems', 'Get-ScheduledTaskItems',
                  'Get-ServiceItems', 'Get-WinlogonItems', 'Get-IfeoItems', 'Get-WmiConsumerItems'
    foreach ($c in $collectors) {
        try {
            foreach ($i in @(& $c)) { if ($null -ne $i) { [void]$items.Add($i) } }
        } catch {
            # one place failing to read must not stop the others
        }
    }
    return $items.ToArray()
}

# ------------------------------------------------------------------ output

function Format-PersistText {
    param($Results, [int]$TotalScanned, [bool]$IsAdmin, [bool]$ShowAll)
    $lines = New-Object System.Collections.ArrayList
    [void]$lines.Add("persistcheck $script:PersistCheckVersion")
    [void]$lines.Add("target: $env:COMPUTERNAME")
    if (-not $IsAdmin) { [void]$lines.Add('note: not running as administrator, so scheduled tasks and WMI may be incomplete') }
    [void]$lines.Add('')
    $shown = @($Results | Where-Object { $ShowAll -or $_.Level -ne 'OK' })
    $order = @{ 'Suspicious' = 0; 'Review' = 1; 'OK' = 2 }
    foreach ($r in ($shown | Sort-Object { $order[$_.Level] }, Source, Name)) {
        [void]$lines.Add(('{0,-10}  {1,-13} {2}   [{3}]' -f $r.Level.ToUpper(), $r.Source, $r.Name, $r.Mitre))
        [void]$lines.Add('            where:   ' + $r.Location)
        [void]$lines.Add('            command: ' + $r.Command)
        foreach ($f in $r.Findings) { [void]$lines.Add(('            {0}: {1}' -f $f.Rule, $f.Reason)) }
    }
    $sus = @($Results | Where-Object { $_.Level -eq 'Suspicious' }).Count
    $rev = @($Results | Where-Object { $_.Level -eq 'Review' }).Count
    [void]$lines.Add('')
    [void]$lines.Add("$TotalScanned entries checked: $sus suspicious, $rev to review.")
    if ($sus -eq 0 -and $rev -eq 0) { [void]$lines.Add('Nothing stood out.') }
    else { [void]$lines.Add('Review means "a person should look". It is not proof of malware.') }
    return $lines.ToArray()
}

function Write-PersistLine {
    param([string]$Line, [bool]$Color)
    if ($Color -and $Line.StartsWith('SUSPICIOUS')) { Write-Host $Line -ForegroundColor Red }
    elseif ($Color -and $Line.StartsWith('REVIEW')) { Write-Host $Line -ForegroundColor Yellow }
    else { Write-Host $Line }
}

function Invoke-PersistCheck {
    $isAdmin = Test-IsAdmin
    $items = @(Get-PersistItems)
    $results = @($items | ForEach-Object { Test-PersistItem -Item $_ })

    if ($Format -eq 'Json') {
        $shown = @($results | Where-Object { $All -or $_.Level -ne 'OK' })
        $doc = [ordered]@{
            tool       = 'persistcheck'
            version    = $script:PersistCheckVersion
            target     = $env:COMPUTERNAME
            isAdmin    = $isAdmin
            scanned    = $items.Count
            results    = @($shown | ForEach-Object {
                [ordered]@{
                    level = $_.Level; source = $_.Source; name = $_.Name; location = $_.Location
                    command = $_.Command; mitre = $_.Mitre
                    findings = @($_.Findings | ForEach-Object { [ordered]@{ rule = $_.Rule; level = $_.Level; reason = $_.Reason } })
                }
            })
        }
        $text = ConvertTo-Json -InputObject $doc -Depth 6
        if ($OutFile) { Set-Content -Path $OutFile -Value $text -Encoding UTF8 } else { Write-Output $text }
    } else {
        $lines = Format-PersistText -Results $results -TotalScanned $items.Count -IsAdmin $isAdmin -ShowAll ([bool]$All)
        if ($OutFile) {
            Set-Content -Path $OutFile -Value $lines -Encoding UTF8
        } else {
            foreach ($line in $lines) { Write-PersistLine -Line $line -Color (-not $NoColor) }
        }
    }

    $sus = @($results | Where-Object { $_.Level -eq 'Suspicious' }).Count
    if ($sus -gt 0) { exit 1 } else { exit 0 }
}

# Dot-sourcing (. .\persistcheck.ps1) only loads the functions, which is what the tests do.
if ($MyInvocation.InvocationName -ne '.') { Invoke-PersistCheck }
