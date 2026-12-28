# Copyright 2026 Maruf Yunus
# SPDX-License-Identifier: Apache-2.0
<#
.SYNOPSIS
exposewright collector for Windows servers with PowerShell 5.1 or later.

.DESCRIPTION
It reads the configuration of IIS, Apache and nginx and the names of the files
in their web folders, and writes one JSON file. It changes nothing, opens no
network connection and needs no module. Passwords, keys and comments are taken
out before anything is written. Run it as administrator, because only
administrators may read the IIS configuration.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File collect.ps1
Writes exposewright-<host>.json in the current folder.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File collect.ps1 -Config D:\web\nginx\conf\nginx.conf
Also reads an nginx or Apache configuration in an unusual place.
#>
param([string]$Out = '', [string[]]$Config = @())

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$Risky = New-Object Text.RegularExpressions.Regex('@RISKY@', 'IgnoreCase')
$Static = '\.(css|js|png|jpg|jpeg|gif|svg|ico|txt|html?|woff2?|webp|xml|json|pdf)$'
$Index = '^(index|default|iisstart|home)\.\w+$'
$Skip = @('node_modules', 'objects', '__pycache__')
$MaxFiles = 300000; $MaxRisky = 5000; $MaxDirs = 3000; $MaxText = 2000000
$Notes = New-Object 'Collections.Generic.List[string]'

function Add-Note([string]$Text) { if (-not $Notes.Contains($Text)) { $Notes.Add($Text) } }

# ---- taking secrets out ----------------------------------------------------

$SecretName = '[\w.-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|credential)[\w.-]*'
$UrlLogin = '://[^/\s:@"'']+:[^/\s@"'']+@'

function Clear-Xml([string]$Text) {
    $Text = [regex]::Replace($Text, '(?s)<!--.*?-->', {
        param($m) '<!--' + ("`n" * ($m.Value.Split("`n").Count - 1)) + '-->' })
    $Text = [regex]::Replace($Text, '(?is)(\b(?:validationKey|decryptionKey)\s*=\s*)(["''])(.*?)\2', {
        param($m)
        if ($m.Groups[3].Value -match '^autogenerate') { $m.Value }
        else { $m.Groups[1].Value + $m.Groups[2].Value + '***' + $m.Groups[2].Value } })
    $Text = [regex]::Replace($Text, "(?is)(\b(?:connectionString|sessionKey|cookieValue|$SecretName)\s*=\s*)([`"']).*?\2", '$1$2***$2')
    foreach ($section in 'appSettings', 'environmentVariables', 'connectionStrings') {
        $Text = [regex]::Replace($Text, "(?is)<$section\b.*?</$section\s*>", {
            param($m) [regex]::Replace($m.Value, '(?is)(\bvalue\s*=\s*)(["'']).*?\2', '$1$2***$2') })
    }
    [regex]::Replace($Text, $UrlLogin, '://***@')
}

function Clear-Lines([string]$Text) {
    $secretMap = $false
    $lines = foreach ($line in $Text.Split("`n")) {
        if ($line.TrimStart().StartsWith('#')) { '#'; continue }
        if ($secretMap) { # the values that a map compares a key or token with
            if ($line.Contains('}')) { $secretMap = $false; '}' } else { '' }
            continue
        }
        $line = $line -replace "^(\s*map\s+[`"']?\`$$SecretName[`"']?\s+\S+\s*\{).*\}", '$1}'
        $secretMap = $line -match "^\s*map\s+[`"']?\`$$SecretName[`"']?\s+\S+\s*\{\s*$"
        $line = $line -replace "(\`$$SecretName[`"']?\s*!?[=~]\*?\s*)(`"[^`"]*`"|'[^']*'|[^)\s]+)", '$1"***"'
        $line = $line -replace $UrlLogin, '://***@'
        $line = $line -replace '(\bauthorization\b["'']?\s+)("[^"]*"|''[^'']*''|[^;\s]+(?:\s+[^;\s]+)?)', '$1"***"'
        $line = $line -replace '^(\s*AuthLDAPBindPassword\s+).*', '$1***'
        $line = $line -replace '^(\s*(?:DBDParams|SSLPassPhraseDialog|secure_link_md5|SessionCryptoPassphrase)\s+)[^;]*', '$1***'
        $line = $line -replace "((?:^|\s)\`$?(?!proxy_pass|fastcgi_pass|uwsgi_pass|scgi_pass|grpc_pass|ssl_)$SecretName[`"']?\s+)(`"[^`"]*`"|'[^']*'|[^;\s]+)", '$1"***"'
        $line
    }
    @($lines) -join "`n"
}

function Read-Config([string]$Path, [switch]$Xml) {
    try {
        if ((New-Object IO.FileInfo($Path)).Length -gt $MaxText) { Add-Note "Too large to read: $Path"; return $null }
        $stream = New-Object IO.FileStream($Path, 'Open', 'Read', 'ReadWrite')
        $reader = New-Object IO.StreamReader($stream, [Text.Encoding]::UTF8, $true)
        $text = $reader.ReadToEnd().Replace("`r`n", "`n")
        $reader.Close()
    } catch {
        Add-Note "Cannot read $Path ($($_.Exception.InnerException.Message))"
        return $null
    }
    if ($Xml) { Clear-Xml $text } else { Clear-Lines $text }
}

# ---- finding the servers -----------------------------------------------------

function Expand-Variables([string]$Text, [hashtable]$Variables) {
    [regex]::Replace($Text, '\$\{(\w+)\}', {
        param($m)
        if ($Variables.ContainsKey($m.Groups[1].Value)) { $Variables[$m.Groups[1].Value] } else { $m.Value } })
}

function Read-WithIncludes([string]$Start, [string]$Pattern, [string]$Base, [hashtable]$Variables) {
    $files = New-Object Collections.Specialized.OrderedDictionary
    $queue = New-Object 'Collections.Generic.Queue[string]'
    $queue.Enqueue($Start)
    while ($queue.Count -gt 0 -and $files.Count -lt 2000) {
        $path = $queue.Dequeue()
        if ($files.Contains($path) -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $text = Read-Config $path
        if ($null -eq $text) { continue }
        $files.Add($path, $text)
        foreach ($m in [regex]::Matches($text, '(?im)^\s*Define\s+(\w+)\s+"?([^"\n]+)')) {
            $Variables[$m.Groups[1].Value] = $m.Groups[2].Value.Trim()
        }
        $root = [regex]::Match($text, '(?im)^\s*ServerRoot\s+"?([^"\n]+)')
        if ($root.Success) { $Base = Expand-Variables $root.Groups[1].Value.Trim() $Variables }
        foreach ($m in [regex]::Matches($text, $Pattern)) {
            $target = Expand-Variables $m.Groups[1].Value.Trim().Trim('"', "'") $Variables
            if (-not [IO.Path]::IsPathRooted($target)) { $target = Join-Path $Base $target }
            if (Test-Path -LiteralPath $target -PathType Container) { $target = Join-Path $target '*' }
            Get-ChildItem -Path $target -File -ErrorAction SilentlyContinue | Sort-Object FullName |
                ForEach-Object { $queue.Enqueue($_.FullName) }
        }
    }
    @{ files = $files; base = $Base }
}

function New-Server($Kind, $Version, $Main, $Base, $Files, $Running, $Variables) {
    $list = New-Object 'Collections.Generic.List[object]'
    foreach ($path in $Files.Keys) { $list.Add(@{ path = $path; text = [string]$Files[$path] }) }
    @{ kind = $Kind; version = $Version; main = $Main; base = $Base; running = [bool]$Running
       files = $list.ToArray(); variables = $Variables }
}

function Get-StartFiles([string]$Name, [string[]]$Patterns) {
    $starts = New-Object 'Collections.Generic.List[string]'
    foreach ($item in $Config) { if (($item -match 'nginx') -eq ($Name -eq 'nginx')) { $starts.Add($item) } }
    foreach ($process in @(Get-Process -Name $Name -ErrorAction SilentlyContinue)) {
        if ($process.Path) {
            $folder = Split-Path $process.Path
            foreach ($up in $folder, (Split-Path $folder)) { $starts.Add((Join-Path $up "conf\$Name.conf")) }
        }
    }
    Get-ChildItem -Path $Patterns -File -ErrorAction SilentlyContinue | ForEach-Object { $starts.Add($_.FullName) }
    foreach ($start in $starts) { if (Test-Path -LiteralPath $start -PathType Leaf) { return $start } }
}

function Find-Nginx {
    $start = Get-StartFiles 'nginx' @('C:\nginx*\conf\nginx.conf', 'C:\Program Files\nginx*\conf\nginx.conf', 'C:\tools\nginx*\conf\nginx.conf')
    if (-not $start) { return }
    $folder = Split-Path $start
    $read = Read-WithIncludes $start '(?m)^\s*include\s+([^;]+);' $folder @{}
    New-Server 'nginx' '' $start (Split-Path $folder) $read.files (Get-Process nginx -ErrorAction SilentlyContinue) @{}
}

function Find-Apache {
    $start = Get-StartFiles 'httpd' @('C:\Apache*\conf\httpd.conf', 'C:\xampp\apache\conf\httpd.conf', 'C:\tools\Apache*\conf\httpd.conf', 'C:\Program Files\Apache*\*\conf\httpd.conf')
    if (-not $start) { return }
    $variables = @{}
    $read = Read-WithIncludes $start '(?im)^\s*Include(?:Optional)?\s+([^\n]+)' (Split-Path (Split-Path $start)) $variables
    New-Server 'apache' '' $start $read.base $read.files (Get-Process httpd -ErrorAction SilentlyContinue) $variables
}

function Find-Iis {
    $system = 'System32'
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $system = 'Sysnative' }
    $start = Join-Path $env:windir "$system\inetsrv\config\applicationHost.config"
    if (-not (Test-Path (Join-Path $env:windir "$system\inetsrv\appcmd.exe"))) { return }
    $text = Read-Config $start -Xml
    if ($null -eq $text) { Add-Note 'The IIS configuration can only be read as administrator'; return }
    $files = New-Object Collections.Specialized.OrderedDictionary
    $files.Add($start, $text)
    $version = Get-Setting 'HKLM:\SOFTWARE\Microsoft\InetStp' 'VersionString'
    $service = Get-Service W3SVC -ErrorAction SilentlyContinue
    New-Server 'iis' ($version -replace 'Version ', '') $start '' $files ($service -and $service.Status -eq 'Running') @{}
}

function Get-Setting([string]$Key, [string]$Name) {
    $item = Get-ItemProperty -Path $Key -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $item) { '' } else { [string]$item.$Name }
}

function Get-WindowsSettings {
    $settings = @{}
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    foreach ($protocol in 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3') {
        foreach ($name in 'Enabled', 'DisabledByDefault') {
            $settings["$protocol $name"] = Get-Setting "$base\$protocol\Server" $name
        }
    }
    $settings['8.3 names'] = Get-Setting 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' 'NtfsDisable8dot3NameCreation'
    $settings['windows'] = Get-Setting 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'ProductName'
    $settings
}

# ---- web folders --------------------------------------------------------------

function Get-WebFolders($Servers) {
    $folders = New-Object 'Collections.Generic.List[string]'
    foreach ($server in $Servers) {
        $patterns = switch ($server.kind) {
            'nginx' { '(?m)(?:^|[{;])\s*(?:root|alias)\s+"?([^;"]+)"?\s*;' }
            'apache' { '(?im)^\s*DocumentRoot\s+"?([^"\n]+)'; '(?im)^\s*Alias\s+\S+\s+"?([^"\n]+)' }
            'iis' { '(?i)\bphysicalPath\s*=\s*["'']([^"'']+)' }
        }
        foreach ($file in $server.files) { foreach ($pattern in $patterns) {
            foreach ($m in [regex]::Matches($file.text, $pattern)) {
                $path = [Environment]::ExpandEnvironmentVariables((Expand-Variables $m.Groups[1].Value.Trim() $server.variables))
                if ($path.Contains('$')) { Add-Note "A web folder is chosen by a variable and was not listed: $path"; continue }
                if (-not [IO.Path]::IsPathRooted($path)) { $path = Join-Path $server.base $path }
                try { $path = [IO.Path]::GetFullPath($path).TrimEnd('\') } catch { continue }
                if ($path -match '^[A-Za-z]:$') { Add-Note "The whole disk is a web folder, and was not listed: $path" }
                elseif ((Test-Path -LiteralPath $path -PathType Container) -and -not $folders.Contains($path)) { $folders.Add($path) }
            }
        } }
    }
    foreach ($folder in $folders) {
        $inside = $false
        foreach ($other in $folders) {
            if ($folder -ne $other -and $folder.StartsWith($other + '\', 'OrdinalIgnoreCase')) { $inside = $true }
        }
        if (-not $inside) { $folder }
    }
}

$Sha = [Security.Cryptography.SHA256]::Create()

# Gives the size and a short fingerprint of the first 256 bytes, never the content.
function Get-Description([IO.FileInfo]$File, [string]$Relative) {
    $entry = @{ path = $Relative; size = $File.Length; mark = '' }
    try {
        $stream = New-Object IO.FileStream($File.FullName, 'Open', 'Read', 'ReadWrite')
        $head = New-Object byte[] 256
        $length = $stream.Read($head, 0, 256)
        $stream.Close()
        $entry.mark = ([BitConverter]::ToString($Sha.ComputeHash($head, 0, $length)) -replace '-', '').Substring(0, 8).ToLowerInvariant()
        if ([Text.Encoding]::ASCII.GetString($head, 0, $length).Contains('PRIVATE KEY')) { $entry.kind = 'private key' }
    } catch { }
    $entry
}

$FolderConfigs = New-Object 'Collections.Generic.List[object]'

function Get-FolderList([string]$Root) {
    $listed = New-Object 'Collections.Generic.List[object]'  # names differ from $Risky, as case is ignored
    $dirs = New-Object 'Collections.Generic.List[object]'
    $count = 0; $complete = $true
    $queue = New-Object 'Collections.Generic.Queue[string]'
    $queue.Enqueue($Root)
    while ($queue.Count -gt 0) {
        $path = $queue.Dequeue()
        $inside = $path.Substring($Root.Length).TrimStart('\').Replace('\', '/')
        try {
            $info = New-Object IO.DirectoryInfo($path)
            $files = @($info.GetFiles() | Sort-Object Name)
            $children = @($info.GetDirectories() | Where-Object {
                $Skip -notcontains $_.Name -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Sort-Object Name)
        } catch { Add-Note "Cannot list $path"; continue }
        foreach ($child in $children) { $queue.Enqueue($child.FullName) }
        $count += $files.Count
        $sample = $null; $hasIndex = $false
        foreach ($file in $files) {
            $relative = if ($inside) { "$inside/$($file.Name)" } else { $file.Name }
            if ($file.Name -match $Index) { $hasIndex = $true }
            if ($file.Name -eq 'web.config' -or $file.Name -eq '.htaccess') {
                $text = Read-Config $file.FullName -Xml:($file.Name -eq 'web.config')
                if ($null -ne $text -and $FolderConfigs.Count -lt 1000) { $FolderConfigs.Add(@{ path = $file.FullName; text = [string]$text }) }
            }
            if ($Risky.IsMatch("/$relative")) {
                if ($listed.Count -lt $MaxRisky) { $listed.Add((Get-Description $file $relative)) }
            } elseif ($null -eq $sample -and $file.Name -match $Static -and $file.Name -notmatch $Index) {
                $sample = Get-Description $file $relative
            }
        }
        if ($dirs.Count -lt $MaxDirs -and "/$inside" -notmatch '/\.git') {
            $names = @(@($files | ForEach-Object { $_.Name }) + @($children | ForEach-Object { $_.Name }) | Where-Object { $_ } | Select-Object -First 8)
            $entry = @{ path = $inside; index = $hasIndex; names = $names }
            if ($sample) { $entry.sample = $sample }
            $dirs.Add($entry)
        }
        if ($count -gt $MaxFiles) { $complete = $false; Add-Note "Only the first $MaxFiles files were listed in $Root"; break }
    }
    @{ path = $Root; risky = $listed.ToArray(); dirs = $dirs.ToArray(); count = $count; complete = $complete }
}

# ---- everything together -----------------------------------------------------------

$servers = @(@(Find-Nginx), @(Find-Apache), @(Find-Iis) | ForEach-Object { $_ } | Where-Object { $_ })
$folders = @(Get-WebFolders $servers | ForEach-Object { Get-FolderList $_ })
$network = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
$listeners = @($network.GetActiveTcpListeners() | ForEach-Object { @{ address = $_.Address.ToString(); port = $_.Port } })
$addresses = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
    ForEach-Object { $_.GetIPProperties().UnicastAddresses } | ForEach-Object { $_.Address } |
    Where-Object { -not [Net.IPAddress]::IsLoopback($_) -and -not $_.IsIPv6LinkLocal } | ForEach-Object { $_.ToString() } | Sort-Object -Unique)
$user = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$snapshot = @{
    format = 1; host = $env:COMPUTERNAME; os = 'windows'
    time = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    admin = $user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    servers = $servers; folders = $folders; folderConfigs = $FolderConfigs.ToArray()
    listeners = $listeners; addresses = $addresses
    windows = Get-WindowsSettings; notes = $Notes.ToArray()
}
$json = ConvertTo-Json $snapshot -Depth 8 -Compress
# The console of an SSH session may not carry other letters than ASCII.
$json = [regex]::Replace($json, '[^\x00-\x7f]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })

if ($Out -eq '-') { $json; return }
if (-not $Out) { $Out = Join-Path (Get-Location).Path "exposewright-$($env:COMPUTERNAME).json" }
[IO.File]::WriteAllText($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out), $json)
Write-Host "Wrote ${Out}: $($servers.Count) web server(s), $($folders.Count) web folder(s). Passwords and keys were left out."
foreach ($note in $Notes) { Write-Host "  Note: $note" }
