$ErrorActionPreference = 'Stop'
$sources = [Collections.Generic.List[object]]::new()
$snapshot = @{Sources = $sources}
$limit = 5000
if ($null -eq $Remote) { $Remote = $false }
$ldap = 'LDAP://localhost/'

function Catch-Source($source, $errorRecord) {
    $kind = 'unavailable'
    $code = 0
    for ($ex = $errorRecord.Exception; $ex; $ex = $ex.InnerException) {
        $code = $ex.HResult
        if ($ex -is [UnauthorizedAccessException] -or $ex -is [Security.SecurityException] -or
            $code -in (-2147024891, -2147016552)) { $kind = 'denied'; break }
        if ($code -in (-2147016669, -2147016668, -2147016670)) { $kind = 'limited'; break }
        if ($ex -is [IO.FileNotFoundException] -or $ex -is [IO.DirectoryNotFoundException] -or
            $ex -is [Management.Automation.ItemNotFoundException] -or $code -eq -2147016656) {
            $kind = 'absent'; break
        }
    }
    if ($source.Count -gt 0 -and $kind -eq 'absent') { $kind = 'unavailable' }
    if ($source.State -in ('read', 'absent') -or $kind -eq 'denied') {
        $source.State = $kind
        $source.Detail = ('Read incomplete (0x{0:X8})' -f $code)
    }
}

function Scan-Source($key, $body) {
    $source = @{Key = $key; State = 'read'; Count = 0}
    $sources.Add($source)
    try { & $body $source } catch { Catch-Source $source $_ }
}

function Limit-Source($source, $detail) {
    if ($source.State -eq 'read') { $source.State = 'limited'; $source.Detail = $detail }
}

function Query-AD($base, $filter, $attributes, $source, $max = $limit, $scope = 'Subtree', [switch]$ACL, $prefix = $ldap) {
    $entry = [DirectoryServices.DirectoryEntry]::new(($prefix + $base.Replace('/', '\/')))
    $search = [DirectoryServices.DirectorySearcher]::new($entry)
    try {
        $search.Filter = $filter
        $search.SearchScope = $scope
        $search.ReferralChasing = 'None'
        $search.PageSize = 500
        $search.CacheResults = $false
        $search.ServerTimeLimit = [TimeSpan]::FromSeconds(45)
        if ($ACL) { $search.SecurityMasks = 'Dacl, Owner' }
        foreach ($attribute in $attributes) { [void]$search.PropertiesToLoad.Add($attribute) }
        $results = $search.FindAll()
        try {
            $count = 0
            foreach ($result in $results) {
                if ($count -ge $max) {
                    Limit-Source $source "LDAP result limit ($max)"
                    break
                }
                $count++
                $result.Properties
            }
        } finally { $results.Dispose() }
    } finally { $search.Dispose(); $entry.Dispose() }
}

function Get-SD($properties) {
    if (-not $properties['ntsecuritydescriptor'].Count) {
        throw [UnauthorizedAccessException]::new('LDAP did not return the requested DACL')
    }
    [Security.AccessControl.RawSecurityDescriptor]::new([byte[]]$properties['ntsecuritydescriptor'][0], 0)
}

function Get-ADACL($properties) { Get-SDRules (Get-SD $properties) }

# Nested members of a group, including accounts that hold it (or a nested group) as primary group,
# which the in-chain rule cannot see because primaryGroupID is not stored as a member link.
function Get-GroupMembers($base, $dn, $sid, $source, $prefix) {
    $attributes = @('sAMAccountName','objectSid','objectClass')
    $escaped = $dn.Replace('\','\5c').Replace('(','\28').Replace(')','\29').Replace('*','\2a')
    # Contacts have no SID; excluding them in the query keeps them out of the result limit.
    $filter = "(&(objectSid=*)(|(memberOf:1.2.840.113556.1.4.1941:=$escaped)(primaryGroupID=$($sid.Substring($sid.LastIndexOf('-') + 1)))))"
    $members = @(Query-AD $base $filter $attributes $source 26 -prefix $prefix)
    $nested = @(foreach ($member in $members) {
        if ($member['objectclass'] -contains 'group') {
            $value = [Security.Principal.SecurityIdentifier]::new([byte[]]$member['objectsid'][0], 0).Value
            "(primaryGroupID=$($value.Substring($value.LastIndexOf('-') + 1)))"
        }
    })
    if ($nested.Count) { $members += @(Query-AD $base "(|$($nested -join ''))" $attributes $source 26 -prefix $prefix) }
    # Base64 is case-sensitive; hashtable keys are not.
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($member in $members) {
        if (-not $member['objectsid'].Count) { continue }
        if ($seen.Add([Convert]::ToBase64String([byte[]]$member['objectsid'][0]))) { $member }
    }
}

# Children inherit InheritOnly ACEs, so folder checks keep them.
function Get-SDRules($sd, [switch]$IncludeInheritOnly) {
    if ($null -eq $sd.DiscretionaryAcl) {
        @{SID = 'S-1-1-0'; Rights = 268435456; Allow = $true; ObjectType = ''}
        return
    }
    foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.QualifiedAce] -or $ace.IsCallback -or
            (-not $IncludeInheritOnly -and (([int]$ace.AceFlags) -band [int][Security.AccessControl.AceFlags]::InheritOnly)) -or
            $ace.AceQualifier -notin ('AccessAllowed', 'AccessDenied')) { continue }
        $objectType = ''
        if ($ace -is [Security.AccessControl.ObjectAce] -and
            (([int]$ace.ObjectAceFlags) -band [int][Security.AccessControl.ObjectAceFlags]::ObjectAceTypePresent)) {
            $objectType = $ace.ObjectAceType.ToString()
        }
        @{
            SID = $ace.SecurityIdentifier.Value
            Rights = ([int64]$ace.AccessMask -band 4294967295L)
            ObjectType = $objectType
            Allow = ($ace.AceQualifier -eq 'AccessAllowed')
            Flags = [int]$ace.AceFlags
        }
    }
}

function Get-DomainSID($base, $source, $prefix = $ldap) {
    Query-AD $base '(objectClass=domainDNS)' @('objectSid') $source 1 Base -prefix $prefix | ForEach-Object {
        [Security.Principal.SecurityIdentifier]::new([byte[]]$_['objectsid'][0], 0).Value
    }
}

function First-Value($properties, $name) {
    $values = $properties[$name]
    if ($values.Count) { $values[0] }
}

function Read-IISAttribute($iis, $xpath) {
    $values = @{}
    $rootValue = $iis.SelectSingleNode("/configuration/$xpath").Value
    if (-not [string]::IsNullOrWhiteSpace($rootValue)) { $values[''] = $rootValue.Trim() }
    foreach ($location in $iis.SelectNodes("/configuration/location[$xpath]")) {
        $value = $location.SelectSingleNode($xpath).Value
        if (-not [string]::IsNullOrWhiteSpace($value)) {
            $values[$location.GetAttribute('path').TrimEnd('/')] = $value.Trim()
        }
    }
    $values
}

function Resolve-IISAttribute($values, $siteName, $appPath) {
    foreach ($key in @(($siteName + $appPath).TrimEnd('/'), $siteName, '')) {
        if ($values.ContainsKey($key)) { return $values[$key] }
    }
}

function Get-DnsDomain($dn) {
    (@([regex]::Matches($dn, '(?i)(?<=(?:^|,)DC=)[^,]+') | ForEach-Object { $_.Value }) -join '.').ToLowerInvariant()
}

# Only the owning domain's SYSVOL is opened; a redirected gPCFileSysPath is reported instead.
function Get-PolicyFolder($gpo) {
    $dns = [regex]::Escape((Get-DnsDomain $gpo.DN))
    if ($gpo.SYSVOL -match "(?i)^\\\\$dns\\sysvol\\($dns)\\Policies\\(\{[0-9a-f-]{36}\})$") {
        @{Domain = $Matches[1]; Guid = $Matches[2]}
    }
}

function Get-LocalFqdn {
    try {
        $fqdn = [Net.Dns]::GetHostEntry('').HostName
        if ($fqdn) { return $fqdn }
    } catch {}
    return $env:COMPUTERNAME
}

function Test-LocalHost($name) {
    $short = $env:COMPUTERNAME
    $name -ieq $short -or $name -ieq 'localhost' -or $name -ieq (Get-LocalFqdn)
}

function Read-XmlFile($file, $maxBytes) {
    $item = Get-Item -LiteralPath $file
    if ($item.Length -gt $maxBytes) { throw "Configuration exceeds $maxBytes bytes: $file" }
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = 'Prohibit'
    $settings.MaxCharactersInDocument = $maxBytes
    $reader = [Xml.XmlReader]::Create($item.FullName, $settings)
    try { $document = [Xml.XmlDocument]::new(); $document.Load($reader); $document }
    finally { $reader.Dispose() }
}

function Resolve-IISPath($path, $hostName) {
    if (-not $hostName) { return [Environment]::ExpandEnvironmentVariables($path) }
    $path = $path.Replace('/', '\')
    $path = $path -replace '^%(windir|SystemRoot)%(?=\\|$)', "\\$hostName\ADMIN`$" -replace '^%SystemDrive%(?=\\|$)', "\\$hostName\C`$"
    $path = $path -replace '^([A-Za-z]):(?=\\)', "\\$hostName\`$1`$"
    if ($path -match '^\\\\([^\\]+)\\[^\\]+(?:\\|$)' -and $Matches[1] -ieq $hostName) { $path }
}

# Security sections are locked by default: a web.config value only applies when unlocked.
function Test-IISOverride($iis, $section, $siteName, $appPath) {
    $allowed = $false
    $names = $section.Split('/')
    $node = $iis.SelectSingleNode('/configuration/configSections')
    for ($i = 0; $node -and $i -lt $names.Count - 1; $i++) { $node = $node.SelectSingleNode("sectionGroup[@name='$($names[$i])']") }
    if ($node) {
        $declared = $node.SelectSingleNode("section[@name='$($names[-1])']")
        if ($declared) { $allowed = $declared.GetAttribute('overrideModeDefault') -ne 'Deny' }
    }
    foreach ($key in @('', $siteName, ($siteName + $appPath).TrimEnd('/'))) {
        foreach ($location in $iis.SelectNodes('/configuration/location')) {
            if ($location.GetAttribute('path').TrimEnd('/') -ine $key -or -not $location.SelectSingleNode($section)) { continue }
            $mode = $location.GetAttribute('overrideMode')
            if (-not $mode) { $mode = @{'true' = 'Allow'; 'false' = 'Deny'}[$location.GetAttribute('allowOverride')] }
            if ($mode -eq 'Allow') { $allowed = $true }
            if ($mode -eq 'Deny') { $allowed = $false }
        }
    }
    $allowed
}

function Read-WebConfigs($source, $iis, $site, $application, $hostName, $result) {
    $appPath = $application.GetAttribute('path')
    $siteName = $site.GetAttribute('name')
    $layers = @()
    $rootDir = $site.SelectSingleNode("application[@path='/']/virtualDirectory[@path='/']")
    if ($rootDir -and $appPath -ne '/') { $layers += @{Dir = $rootDir.GetAttribute('physicalPath'); Location = $appPath.Trim('/')} }
    $appDir = $application.SelectSingleNode("virtualDirectory[@path='/']")
    if ($appDir) { $layers += @{Dir = $appDir.GetAttribute('physicalPath'); Location = ''} }
    foreach ($layer in $layers) {
        try {
            $dir = Resolve-IISPath $layer.Dir $hostName
            if ($hostName -and -not $dir) {
                $detail = '未读取 web.config：IIS 物理路径不是目标主机上的绝对路径'
                if ($source.State -in ('read', 'absent')) {
                    $source.State = 'unavailable'
                    $source.Detail = $detail
                }
                $result.Notes += $detail
                $result.Incomplete = $true
                continue
            }
            $file = $dir.TrimEnd('\') + '\web.config'
            try { $config = Read-XmlFile $file 1048576 }
            catch [Management.Automation.ItemNotFoundException] { continue }
            $scopes = @($config.SelectSingleNode('/configuration'))
            if ($layer.Location) {
                # A parent file applies to the child application through its root and matching location.
                $scopes += @($config.SelectNodes('/configuration/location') | Where-Object { $_.GetAttribute('path').Trim('/') -ieq $layer.Location })
            } else {
                $scopes += @($config.SelectNodes('/configuration/location') | Where-Object { $_.GetAttribute('path') -in @('', '.') })
            }
            foreach ($scope in $scopes) {
                foreach ($setting in @(
                    @{Key = 'SSL'; Section = 'system.webServer/security/access'; XPath = 'system.webServer/security/access/@sslFlags'},
                    @{Key = 'Auth'; Section = 'system.webServer/security/authentication/windowsAuthentication'; XPath = 'system.webServer/security/authentication/windowsAuthentication/@enabled'},
                    @{Key = 'EPA'; Section = 'system.webServer/security/authentication/windowsAuthentication'; XPath = 'system.webServer/security/authentication/windowsAuthentication/extendedProtection/@tokenChecking'})) {
                    $attribute = $scope.SelectSingleNode($setting.XPath)
                    if (-not $attribute) { continue }
                    $text = "$($setting.XPath.Split('@')[-1])=$($attribute.Value)"
                    if (Test-IISOverride $iis $setting.Section $siteName $appPath) {
                        $result[$setting.Key] = $attribute.Value
                        $result.Notes += "web.config 覆盖 $text（$file）"
                    } else {
                        $result.Notes += "web.config 覆盖已锁定节 $text（不生效，IIS 返回配置错误；$file）"
                    }
                }
                if ($appPath -match '_CE[SP]_') {
                    foreach ($transport in $scope.SelectNodes('system.serviceModel/bindings/*/binding/security/transport[@clientCredentialType="Windows"]')) {
                        $policy = $transport.SelectSingleNode('extendedProtectionPolicy/@policyEnforcement').Value
                        if (-not $policy) { $policy = 'Never' }
                        if (-not $result.CES -or $policy -ine 'Always') { $result.WCF = $policy }
                        $result.CES = $true
                    }
                }
            }
        } catch {
            $result.Incomplete = $true
            Catch-Source $source $_
        }
    }
}

function Read-IIS($source, $hostName) {
    if ($hostName) { $file = "\\$hostName\ADMIN`$\System32\inetsrv\config\applicationHost.config" }
    else { $file = Join-Path $env:SystemRoot 'System32\inetsrv\config\applicationHost.config' }
    $iis = Read-XmlFile $file 8388608
    $authPath = 'system.webServer/security/authentication/windowsAuthentication'
    $sslByLocation = Read-IISAttribute $iis 'system.webServer/security/access/@sslFlags'
    $authByLocation = Read-IISAttribute $iis "$authPath/@enabled"
    $epaByLocation = Read-IISAttribute $iis "$authPath/extendedProtection/@tokenChecking"
    foreach ($site in $iis.SelectNodes('/configuration/system.applicationHost/sites/site')) {
        $siteName = $site.GetAttribute('name')
        foreach ($application in $site.SelectNodes('application')) {
            $path = $application.GetAttribute('path')
            if ($path -notmatch '^/certsrv/?$|_CE[SP]_[^/]+/?$') { continue }
            $source.Count++
            $result = @{
                SSL = Resolve-IISAttribute $sslByLocation $siteName $path
                Auth = Resolve-IISAttribute $authByLocation $siteName $path
                EPA = Resolve-IISAttribute $epaByLocation $siteName $path
                Notes = @(); CES = $false; WCF = ''; Incomplete = $false
            }
            Read-WebConfigs $source $iis $site $application $hostName $result
            if ($result.Incomplete) {
                $result.Auth = $null
                $result.EPA = ''
                $result.CES = $false
                $result.WCF = ''
            }
            $requireSSL = $result.SSL -match '(?:^|,)\s*Ssl\s*(?:,|$)'
            $windowsAuth = $null
            if ($result.Auth -eq 'true') { $windowsAuth = $true }
            if ($result.Auth -eq 'false') { $windowsAuth = $false }
            $probe = @()
            $endpoints = @(foreach ($binding in $site.SelectNodes('bindings/binding[@protocol="http" or @protocol="https"]')) {
                $protocol = $binding.GetAttribute('protocol')
                if ($binding.GetAttribute('bindingInformation') -match '^.*:(\d+):(.*)$') {
                    $port = $Matches[1]
                    $name = $Matches[2]
                    if (-not $name) { $name = $(if ($hostName) { $hostName } else { Get-LocalFqdn }) }
                    $probe += "${protocol}://${name}:${port}$($path.TrimEnd('/'))/"
                    if (-not $result.Incomplete -and -not ($requireSSL -and $protocol -eq 'http')) { "${protocol}://${name}:${port}$path" }
                }
            })
            $snapshot.Services.Add(@{
                Name = "$siteName$($path.TrimEnd('/'))" + $(if ($hostName) { "@$hostName" }); DN = $file; Host = [string]$hostName
                Endpoints = $endpoints; ProbeURLs = $probe; LocalIIS = $true
                WindowsAuthEnabled = $windowsAuth; ExtendedProtection = [string]$result.EPA
                ConfigNotes = @($result.Notes); CES = $result.CES; ServiceModelEPA = $result.WCF
            })
        }
    }
}

function Add-GroupMember($source, $group, $groupDN, $p, $dn, $seen) {
    if (-not $seen.Add($dn)) { return }
    $sid = ''
    if ($p -and $p['objectsid'].Count) {
        $sid = [Security.Principal.SecurityIdentifier]::new([byte[]]$p['objectsid'][0], 0).Value
    }
    $enabled = $null
    if ($p -and $p['useraccountcontrol'].Count) { $enabled = (-not ([int]$p['useraccountcontrol'][0] -band 2)) }
    $snapshot.Groups.Add(@{Group = $group; GroupDN = $groupDN; Member = $dn; SID = $sid; Enabled = $enabled})
    $source.Count++
}

Scan-Source 'host' {
    param($source)
    try {
        $computer = Get-CimInstance -ClassName Win32_ComputerSystem
        $snapshot.DC = ($computer.DomainRole -ge 4)
    } catch {
        if (Get-Service -Name NTDS -ErrorAction SilentlyContinue) { $snapshot.DC = $true } else { throw }
    }
    if ($snapshot.DC) { $source.Count = 1 } else { $source.State = 'absent'; $source.Detail = 'Not a domain controller' }
}

if ($snapshot.DC) {
    $naming = @{}
    try {
        Add-Type -AssemblyName System.DirectoryServices
        $root = [DirectoryServices.DirectoryEntry]::new($ldap + 'RootDSE')
        try {
            foreach ($property in @('defaultNamingContext', 'rootDomainNamingContext', 'configurationNamingContext', 'schemaNamingContext')) {
                $naming[$property] = [string]$root.Properties[$property].Value
            }
        } finally { $root.Dispose() }
    } catch { $rootError = $_ }
    $domain = $naming.defaultNamingContext
    $config = $naming.configurationNamingContext
    $forest = $naming.rootDomainNamingContext
    $snapshot.DomainDN = $domain
    $snapshot.HolderDN = "CN=AdminSDHolder,CN=System,$domain"
    $snapshot.Accounts = [Collections.Generic.List[object]]::new()
    $snapshot.Groups = [Collections.Generic.List[object]]::new()
    $snapshot.Trusts = [Collections.Generic.List[object]]::new()
    $snapshot.Policies = [Collections.Generic.List[object]]::new()
    $snapshot.GPOs = [Collections.Generic.List[object]]::new()
    $snapshot.GPLinks = [Collections.Generic.List[object]]::new()
    $snapshot.Templates = [Collections.Generic.List[object]]::new()
    $snapshot.Services = [Collections.Generic.List[object]]::new()
    $snapshot.CAs = [Collections.Generic.List[object]]::new()
    $snapshot.Principals = [Collections.Generic.List[object]]::new()
    $snapshot.MissingGPOs = [Collections.Generic.List[string]]::new()

    if ($domain) {
        Scan-Source 'directory' {
            param($source)
            $snapshot.DomainSID = Get-DomainSID $domain $source
            if (-not $snapshot.DomainSID) { throw 'Missing domain SID' }
            if ($forest -eq $domain) {
                $snapshot.ForestSID = $snapshot.DomainSID
            } elseif ($forest) {
                try {
                    $currentForest = [DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()
                    try {
                        $rootDomain = $currentForest.RootDomain
                        try {
                            $forestEntry = $rootDomain.GetDirectoryEntry()
                            try {
                                $snapshot.ForestSID = [Security.Principal.SecurityIdentifier]::new([byte[]]$forestEntry.Properties['objectSid'].Value, 0).Value
                                $snapshot.ForestLDAP = 'LDAP://' + $rootDomain.Name + '/'
                            } finally { $forestEntry.Dispose() }
                        } finally { $rootDomain.Dispose() }
                    } finally { $currentForest.Dispose() }
                } catch { Catch-Source $source $_ }
            }
            $attributes = @('sAMAccountName','distinguishedName','objectClass','sIDHistory','servicePrincipalName',
                'msDS-KeyCredentialLink','msDS-AllowedToDelegateTo','msDS-AllowedToActOnBehalfOfOtherIdentity','userAccountControl','adminCount')
            $filter = '(|(sIDHistory=*)(msDS-KeyCredentialLink=*)(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*)(userAccountControl:1.2.840.113556.1.4.803:=524288)(&(objectCategory=person)(objectClass=user)(|(servicePrincipalName=*)(userAccountControl:1.2.840.113556.1.4.803:=4194304))))'
            Query-AD $domain $filter $attributes $source | ForEach-Object {
                $snapshot.Accounts.Add(@{
                    Name = [string](First-Value $_ 'samaccountname'); DN = [string]$_['distinguishedname'][0]
                    User = ($_['objectclass'] -contains 'user' -and $_['objectclass'] -notcontains 'computer' -and
                        $_['objectclass'] -notcontains 'msDS-ManagedServiceAccount' -and $_['objectclass'] -notcontains 'msDS-GroupManagedServiceAccount')
                    SIDHistory = ($_.PropertyNames -like 'sidhistory*').Count -gt 0
                    SPN = ($_.PropertyNames -like 'serviceprincipalname*').Count -gt 0
                    KeyCredential = ($_.PropertyNames -like 'msds-keycredentiallink*').Count -gt 0
                    DelegateTo = ($_.PropertyNames -like 'msds-allowedtodelegateto*').Count -gt 0
                    RBCD = $_['msds-allowedtoactonbehalfofotheridentity'].Count -gt 0
                    UAC = [uint32](First-Value $_ 'useraccountcontrol'); AdminCount = [int](First-Value $_ 'admincount')
                })
                $source.Count++
            }
        }
        Scan-Source 'groups' {
            param($source)
            $groupNames = @{
                'S-1-5-32-544' = 'Administrators'; 'S-1-5-32-548' = 'Account Operators'
                'S-1-5-32-549' = 'Server Operators'; 'S-1-5-32-550' = 'Print Operators'; 'S-1-5-32-551' = 'Backup Operators'
            }
            if ($snapshot.DomainSID) {
                $groupNames[$snapshot.DomainSID + '-512'] = 'Domain Admins'
            } else {
                $source.State = 'unavailable'; $source.Detail = 'Domain SID missing; SID-based domain groups not checked'
            }
            if ($snapshot.ForestSID) {
                $groupNames[$snapshot.ForestSID + '-518'] = 'Schema Admins'
                $groupNames[$snapshot.ForestSID + '-519'] = 'Enterprise Admins'
            } elseif ($source.State -eq 'read') {
                $source.State = 'unavailable'; $source.Detail = 'Forest root SID missing; forest privileged groups not checked'
            }
            $clauses = foreach ($sid in $groupNames.Keys) {
                $sidObject = [Security.Principal.SecurityIdentifier]::new($sid)
                $bytes = [byte[]]::new($sidObject.BinaryLength)
                $sidObject.GetBinaryForm($bytes, 0)
                $escaped = ($bytes | ForEach-Object { '\{0:X2}' -f $_ }) -join ''
                "(objectSid=$escaped)"
            }
            $filter = '(&(objectClass=group)(|(sAMAccountName=DnsAdmins)' + ($clauses -join '') + '))'
            $groups = @(Query-AD $domain $filter @('distinguishedName','objectSid','sAMAccountName') $source 32)
            $groups = @(foreach ($group in $groups) { @{Properties = $group; Base = $domain; Prefix = $ldap} })
            if ($snapshot.ForestLDAP) {
                try {
                    Query-AD $forest $filter @('distinguishedName','objectSid','sAMAccountName') $source 32 -prefix $snapshot.ForestLDAP |
                        ForEach-Object {
                            $sid = [Security.Principal.SecurityIdentifier]::new([byte[]]$_['objectsid'][0], 0).Value
                            if ($groupNames[$sid] -in ('Schema Admins', 'Enterprise Admins')) {
                                $groups += @{Properties = $_; Base = $forest; Prefix = $snapshot.ForestLDAP}
                            }
                        }
                } catch { Catch-Source $source $_ }
            }
            foreach ($target in $groups) {
                $group = $target.Properties
                if ($source.Count -ge $limit) { Limit-Source $source "Privileged membership limit ($limit)"; break }
                $dn = [string]$group['distinguishedname'][0]
                $sid = [Security.Principal.SecurityIdentifier]::new([byte[]]$group['objectsid'][0], 0).Value
                $name = $groupNames[$sid]
                if (-not $name) { $name = [string]$group['samaccountname'][0] }
                $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                $memberProps = @('objectSid','userAccountControl','distinguishedName')
                $rid = $sid.Substring($sid.LastIndexOf('-') + 1)
                try {
                    # The in-chain rule finds nested membership; primaryGroupID is not stored as a member link.
                    $escapedDN = $dn.Replace('\','\5c').Replace('(','\28').Replace(')','\29').Replace('*','\2a')
                    $filter = "(|(memberOf:1.2.840.113556.1.4.1941:=$escapedDN)(primaryGroupID=$rid))"
                    Query-AD $target.Base $filter $memberProps $source ($limit - $source.Count) -prefix $target.Prefix | ForEach-Object {
                        Add-GroupMember $source $name $dn $_ ([string]$_['distinguishedname'][0]) $seen
                    }
                    # A direct member in a different domain cannot be enumerated by the local subtree query.
                    $start = 0
                    do {
                        $range = "member;range=$start-$($start + 499)"
                        $p = Query-AD $dn '(objectClass=group)' @($range) $source 1 Base -prefix $target.Prefix
                        $key = $p.PropertyNames | Where-Object { $_ -eq 'member' -or $_ -like "member;range=$start-*" } | Select-Object -First 1
                        if (-not $key) { break }
                        foreach ($memberDN in $p[$key]) {
                            if ($seen.Contains($memberDN)) { continue }
                            if ($source.Count -ge $limit) { Limit-Source $source "Privileged membership limit ($limit)"; break }
                            $pMember = $null
                            # Forest root members of a child domain group live on the root DC.
                            $prefix = $target.Prefix
                            if ($snapshot.ForestLDAP -and ($memberDN -replace '^.*?,(?=DC=)') -ieq $forest) { $prefix = $snapshot.ForestLDAP }
                            try {
                                $pMember = Query-AD $memberDN '(objectClass=*)' $memberProps $source 1 Base -prefix $prefix
                            } catch { Catch-Source $source $_ }
                            if (-not $pMember -and $source.State -eq 'read') {
                                $source.State = 'unavailable'; $source.Detail = 'Some memberships could not be resolved on the local DC'
                            }
                            Add-GroupMember $source $name $dn $pMember $memberDN $seen
                        }
                        if ($key -notmatch '^member;range=\d+-(\d+)$') { break }
                        if ($source.Count -ge $limit) { Limit-Source $source "Privileged membership limit ($limit)"; break }
                        $start = 1 + [int]$Matches[1]
                    } while ($true)
                } catch { Catch-Source $source $_ }
            }
        }
        Scan-Source 'krbtgt' {
            param($source)
            $p = Query-AD $domain '(&(objectClass=user)(sAMAccountName=krbtgt))' @('distinguishedName','pwdLastSet') $source 1
            if (-not $p) { $source.State = 'absent'; return }
            if (-not $p['pwdlastset'].Count) { throw [UnauthorizedAccessException]::new('LDAP did not return pwdLastSet') }
            $snapshot.Krbtgt = @{DN = [string]$p['distinguishedname'][0]; PwdLastSet = [int64]$p['pwdlastset'][0]}
            $source.Count = 1
        }
        foreach ($aclTarget in @(@('holder', $snapshot.HolderDN, 'Holder'), @('domainACL', $domain, 'DomainACL'))) {
            Scan-Source $aclTarget[0] {
                param($source)
                $p = Query-AD $aclTarget[1] '(objectClass=*)' @('ntSecurityDescriptor') $source 1 Base -ACL
                if (-not $p) { $source.State = 'absent'; return }
                $rules = @(Get-ADACL $p)
                $snapshot[$aclTarget[2]] = $rules
                $source.Count = $rules.Count
            }
        }
        Scan-Source 'trusts' {
            param($source)
            Query-AD "CN=System,$domain" '(objectClass=trustedDomain)' @('trustPartner','distinguishedName','trustDirection','trustType','trustAttributes') $source | ForEach-Object {
                $snapshot.Trusts.Add(@{
                    Name = [string]$_['trustpartner'][0]; DN = [string]$_['distinguishedname'][0]
                    Direction = [uint32]$_['trustdirection'][0]; Type = [uint32]$_['trusttype'][0]; Attributes = [uint32]$_['trustattributes'][0]
                })
                $source.Count++
            }
        }
        Scan-Source 'gpos' {
            param($source)
            $attrs = @('name','displayName','distinguishedName','gPCFileSysPath','whenChanged','ntSecurityDescriptor')
            Query-AD "CN=Policies,CN=System,$domain" '(objectClass=groupPolicyContainer)' $attrs $source $limit OneLevel -ACL | ForEach-Object {
                $p = $_
                $gpo = @{
                    Name = [string](First-Value $p 'displayname'); DN = [string]$p['distinguishedname'][0]
                    SYSVOL = [string](First-Value $p 'gpcfilesyspath')
                }
                if (-not $gpo.Name) { $gpo.Name = [string](First-Value $p 'name') }
                $snapshot.GPOs.Add($gpo)
                $source.Count++
                try {
                    $changed = First-Value $p 'whenchanged'
                    if ($null -ne $changed) { $gpo.ChangedUnix = ([DateTimeOffset]([datetime]$changed)).ToUnixTimeSeconds() }
                    $sd = Get-SD $p
                    $gpo.ACL = @(Get-SDRules $sd)
                    $gpo.Owner = [string]$sd.Owner.Value
                } catch { Catch-Source $source $_ }
            }
        }
    } else {
        foreach ($key in @('directory', 'groups', 'krbtgt', 'holder', 'domainACL', 'trusts', 'gpos')) {
            Scan-Source $key {
                param($source)
                if ($rootError) { Catch-Source $source $rootError }
                if ($source.State -notin ('denied', 'limited')) { $source.State = 'unavailable'; $source.Detail = 'Default naming context not available' }
            }
        }
    }

    Scan-Source 'gpLinks' {
        param($source)
        $queries = @(
            @{Base = $domain; Filter = '(&(gPLink=*)(|(objectClass=domainDNS)(objectClass=organizationalUnit)))'; Scope = 'Subtree'; Partition = 'Domain'}
            @{Base = $(if ($config) { "CN=Sites,$config" }); Filter = '(&(objectClass=site)(gPLink=*))'; Scope = 'OneLevel'; Partition = 'Configuration'}
        )
        foreach ($query in $queries) {
            if (-not $query.Base) {
                if ($rootError) { Catch-Source $source $rootError }
                if ($source.State -in ('read', 'absent')) {
                    $source.State = 'unavailable'; $source.Detail = "$($query.Partition) naming context not available"
                }
                continue
            }
            try {
                Query-AD $query.Base $query.Filter @('distinguishedName','gPLink') $source $limit $query.Scope | ForEach-Object {
                    $snapshot.GPLinks.Add(@{DN = [string]$_['distinguishedname'][0]; Links = [string](First-Value $_ 'gplink')})
                    $source.Count++
                }
            } catch {
                Catch-Source $source $_
                if ($source.State -eq 'absent') {
                    $source.State = 'unavailable'; $source.Detail = "$($query.Partition) GPO link search base not found"
                }
            }
        }
    }

    Scan-Source 'gpoRemote' {
        param($source)
        $targets = @{}
        foreach ($link in $snapshot.GPLinks) {
            foreach ($match in [regex]::Matches($link.Links, '(?i)\[LDAP://(CN=\{[0-9a-f-]{36}\},CN=Policies,CN=System,[^;\]]+);')) {
                $dn = $match.Groups[1].Value
                if ((Get-DnsDomain $dn) -ine (Get-DnsDomain $domain)) { $targets[$dn.ToLowerInvariant()] = $dn }
            }
        }
        if (-not $targets.Count) { $source.State = 'absent'; return }
        if (-not $Remote) {
            $source.State = 'unavailable'
            $source.Detail = "$($targets.Count) cross-domain GPO link target(s) not read; rerun with -ad-remote"
            return
        }
        $domainSIDs = @{}
        foreach ($dn in $targets.Values) {
            $dns = Get-DnsDomain $dn
            try {
                $p = Query-AD $dn '(objectClass=groupPolicyContainer)' @('name','displayName','distinguishedName','gPCFileSysPath','whenChanged','ntSecurityDescriptor') $source 1 Base -ACL -prefix "LDAP://$dns/"
                if (-not $p) { throw [UnauthorizedAccessException]::new('Cross-domain GPO not returned') }
                $gpo = @{DN = [string]$p['distinguishedname'][0]; SYSVOL = [string](First-Value $p 'gpcfilesyspath')}
                $gpo.Name = "$(First-Value $p 'displayname') ($dns)"
                $changed = First-Value $p 'whenchanged'
                if ($null -ne $changed) { $gpo.ChangedUnix = ([DateTimeOffset]([datetime]$changed)).ToUnixTimeSeconds() }
                if (-not $domainSIDs[$dns]) {
                    $domainDN = $dn.Substring($dn.IndexOf(',DC=', [StringComparison]::OrdinalIgnoreCase) + 1)
                    $domainSIDs[$dns] = Get-DomainSID $domainDN $source "LDAP://$dns/"
                }
                $gpo.DomainSID = $domainSIDs[$dns]
                $sd = Get-SD $p
                $gpo.ACL = @(Get-SDRules $sd)
                $gpo.Owner = [string]$sd.Owner.Value
                $snapshot.GPOs.Add($gpo)
                $source.Count++
            } catch {
                if ($_.Exception.HResult -eq -2147016656 -or $_.Exception.InnerException.HResult -eq -2147016656) {
                    $snapshot.MissingGPOs.Add($dn)
                    $source.Count++
                } else { Catch-Source $source $_ }
            }
        }
    }

    Scan-Source 'gpoAccess' {
        param($source)
        if (-not $snapshot.GPOs.Count) { $source.State = 'unavailable'; $source.Detail = 'No GPO objects were read'; return }
        $share = Get-CimInstance -ClassName Win32_Share -Filter "Name='SYSVOL'"
        foreach ($gpo in $snapshot.GPOs) {
            try {
                $folder = Get-PolicyFolder $gpo
                if (-not $folder) { if ($gpo.SYSVOL) { $gpo.ForeignPath = $true }; continue }
                if ($folder.Domain -ieq (Get-DnsDomain $domain) -and $share.Path) {
                    $path = Join-Path $share.Path "$($folder.Domain)\Policies\$($folder.Guid)"
                } elseif ($Remote) { $path = $gpo.SYSVOL }
                else { throw 'SYSVOL share not available' }
                $sd = [Security.AccessControl.RawSecurityDescriptor]::new((Get-Acl -LiteralPath $path).GetSecurityDescriptorBinaryForm(), 0)
                $gpo.SYSVOLACL = @(Get-SDRules $sd -IncludeInheritOnly)
                $gpo.SYSVOLOwner = [string]$sd.Owner.Value
                $source.Count++
            } catch { Catch-Source $source $_ }
        }
        # A deny on a property set also covers its attributes, which only the schema relates.
        $propertySets = @{}
        foreach ($gpo in $snapshot.GPOs) {
            if (-not @($gpo.ACL | Where-Object { -not $_.Allow -and $_.ObjectType }).Count) { continue }
            foreach ($ace in $gpo.ACL) {
                if (-not $ace.Allow -or -not $ace.ObjectType) { continue }
                if (-not $propertySets.ContainsKey($ace.ObjectType)) {
                    $propertySets[$ace.ObjectType] = ''
                    try {
                        $escaped = ([Guid]$ace.ObjectType).ToByteArray() | ForEach-Object { '\{0:X2}' -f $_ }
                        $attribute = Query-AD $naming.schemaNamingContext "(schemaIDGUID=$($escaped -join ''))" @('attributeSecurityGUID') $source 1
                        if ($attribute -and $attribute['attributesecurityguid'].Count) {
                            $propertySets[$ace.ObjectType] = [Guid]::new([byte[]]$attribute['attributesecurityguid'][0]).ToString()
                        }
                    } catch { Catch-Source $source $_ }
                }
                $ace.PropertySet = $propertySets[$ace.ObjectType]
            }
        }
        # GENERIC_ALL/WRITE, WRITE_DAC/OWNER, DELETE and object or file write bits.
        $writeMask = 0x500D0066L
        $sids = [Collections.Generic.HashSet[string]]::new()
        foreach ($gpo in $snapshot.GPOs) {
            foreach ($ace in @($gpo.ACL) + @($gpo.SYSVOLACL)) {
                if ($ace -and $ace.Allow -and ($ace.Rights -band $writeMask)) { [void]$sids.Add($ace.SID) }
            }
            foreach ($owner in @($gpo.Owner, $gpo.SYSVOLOwner)) { if ($owner) { [void]$sids.Add($owner) } }
        }
        $unresolved = 0
        foreach ($sid in $sids) {
            if ($sid -match '^S-1-(1-0|3-|5-(7|9|11|18|32-544)$)|^S-1-5-21-.*-(512|519)$') { continue }
            if ($snapshot.Principals.Count -ge 200) { Limit-Source $source 'Principal resolution limit (200)'; break }
            $principal = @{SID = $sid; Name = ''; Token = @(); Members = @(); MoreMembers = $false; Resolved = $false}
            $snapshot.Principals.Add($principal)
            try {
                $prefix = $ldap
                try {
                    $principal.Name = [Security.Principal.SecurityIdentifier]::new($sid).Translate([Security.Principal.NTAccount]).Value
                    $isLocal = $sid.StartsWith('S-1-5-32-') -or $sid.StartsWith($snapshot.DomainSID + '-')
                    if (-not $isLocal -and $Remote) { $prefix = 'LDAP://' + $principal.Name.Split('\')[0] + '/' }
                } catch [Security.Principal.IdentityNotMappedException] {}
                $p = Query-AD "<SID=$sid>" '(objectClass=*)' @('tokenGroups','distinguishedName','objectClass') $source 1 Base -prefix $prefix
                if (-not $p) { $unresolved++; continue }
                $principal.Token = @($p['tokengroups'] | ForEach-Object { [Security.Principal.SecurityIdentifier]::new([byte[]]$_, 0).Value })
                $principal.Resolved = $true
                if ($p['objectclass'] -contains 'group') {
                    $dn = [string]$p['distinguishedname'][0]
                    $base = $dn.Substring($dn.IndexOf('DC=', [StringComparison]::OrdinalIgnoreCase))
                    $members = @(Get-GroupMembers $base $dn $sid $source $prefix)
                    # A deny can name a member or another of its groups, so each member needs its own token.
                    $principal.Members = @(foreach ($member in ($members | Select-Object -First 25)) {
                        $entry = @{Name = [string]$member['samaccountname'][0]; SID = ''; Token = @(); Resolved = $false}
                        try {
                            $entry.SID = [Security.Principal.SecurityIdentifier]::new([byte[]]$member['objectsid'][0], 0).Value
                            $m = Query-AD "<SID=$($entry.SID)>" '(objectClass=*)' @('tokenGroups') $source 1 Base -prefix $prefix
                            if ($m) {
                                $entry.Token = @($m['tokengroups'] | ForEach-Object { [Security.Principal.SecurityIdentifier]::new([byte[]]$_, 0).Value })
                                $entry.Resolved = $true
                            }
                        } catch { Catch-Source $source $_ }
                        $entry
                    })
                    $principal.MoreMembers = $members.Count -gt 25
                }
            } catch { $unresolved++ }
        }
        if ($unresolved -and $source.State -eq 'read') {
            $source.State = 'unavailable'; $source.Detail = "$unresolved principal(s) could not be resolved; nested group denies not evaluated for them"
        }
    }

    Scan-Source 'dsrm' {
        param($source)
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Lsa')
        if (-not $key) { $source.State = 'absent'; return }
        try {
            $value = $key.GetValue('DsrmAdminLogonBehavior')
            if ($null -eq $value) { $source.State = 'absent'; return }
            $snapshot.DSRM = [int]$value
            $source.Count = 1
        } finally { $key.Dispose() }
    }

    Scan-Source 'sysvol' {
        param($source)
        $share = Get-CimInstance -ClassName Win32_Share -Filter "Name='SYSVOL'"
        if (-not $share.Path) { $source.State = 'absent'; return }
        $pending = [Collections.Generic.Queue[string]]::new()
        Get-ChildItem -LiteralPath $share.Path -Directory -Force | ForEach-Object {
            $policies = Join-Path $_.FullName 'Policies'
            try {
                # The domain directory under the SYSVOL share can itself be a junction.
                $item = Get-Item -LiteralPath $policies -Force
                if ($item.PSIsContainer) { $pending.Enqueue($item.FullName) }
            } catch [Management.Automation.ItemNotFoundException] {}
            catch { Catch-Source $source $_ }
        }
        if ($Remote) {
            foreach ($gpo in $snapshot.GPOs) {
                if ($gpo.DomainSID -and (Get-PolicyFolder $gpo)) { $pending.Enqueue($gpo.SYSVOL) }
            }
        }
        if ($pending.Count -eq 0) {
            if ($source.State -eq 'read') { $source.State = 'absent' }
            return
        }
        $gpp = @('Groups.xml','Services.xml','ScheduledTasks.xml','DataSources.xml','Drives.xml','Printers.xml')
        $visited = 0
        $bytes = 0L
        while ($pending.Count -gt 0 -and $visited -lt 20000) {
            $dir = $pending.Dequeue()
            try {
                Get-ChildItem -LiteralPath $dir -Force | ForEach-Object {
                    if ($visited -ge 20000) { return }
                    $visited++
                    if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                        Limit-Source $source 'Reparse points under Policies not followed'
                        return
                    }
                    if ($_.PSIsContainer) { $pending.Enqueue($_.FullName); return }
                    $path = $_.FullName
                    $isGPP = $_.Name -in $gpp -and $path -match '\\Preferences\\'
                    $isTask = $_.Name -eq 'ScheduledTasks.xml' -and $isGPP
                    $isScript = $path -match '\\Scripts\\' -and
                        $_.Extension -in @('.ps1','.bat','.cmd','.vbs','.js','.wsf','.hta','.ini')
                    if (-not ($isGPP -or $isScript)) { return }
                    if ($_.Length -gt 1048576 -or $bytes + $_.Length -gt 67108864) {
                        Limit-Source $source 'SYSVOL file or total byte limit'
                        return
                    }
                    try {
                        $contents = [IO.File]::ReadAllText($path)
                        $bytes += $_.Length
                        $source.Count++
                        $password = $isGPP -and $contents -match '\bcpassword\s*=\s*["'']\s*[^\s"'']'
                        $tool = ($isTask -or $isScript) -and $contents -match '\b(powershell|pwsh|cmd|wscript|cscript|mshta|certutil)(?:\.exe)?\b|\s-(?:enc|encodedcommand)\b'
                        if ($password -or $isTask -or $isScript) {
                            $snapshot.Policies.Add(@{
                                Path = $path; CPassword = $password; Script = $isScript; Task = $isTask; Tool = $tool
                                ModifiedUnix = ([DateTimeOffset]$_.LastWriteTimeUtc).ToUnixTimeSeconds()
                            })
                        }
                    } catch { Catch-Source $source $_ }
                }
            } catch { Catch-Source $source $_ }
        }
        if ($visited -ge 20000) { Limit-Source $source 'SYSVOL directory/file entry limit (20000)' }
    }

    Scan-Source 'templates' {
        param($source)
        if (-not $config) {
            if ($rootError) { throw $rootError }
            throw 'Configuration naming context not available'
        }
        $base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$config"
        $attrs = @('cn','distinguishedName','msPKI-Certificate-Name-Flag','msPKI-Enrollment-Flag',
            'msPKI-RA-Signature','pKIExtendedKeyUsage','msPKI-Certificate-Application-Policy','ntSecurityDescriptor')
        Query-AD $base '(objectClass=pKICertificateTemplate)' $attrs $source -ACL | ForEach-Object {
            $p = $_
            $flags = [int64](First-Value $p 'mspki-certificate-name-flag') -band 4294967295L
            $source.Count++
            try {
                $eku = @($p['mspki-certificate-application-policy'] | Where-Object { $_ })
                if (-not $eku.Count) { $eku = @($p['pkiextendedkeyusage'] | Where-Object { $_ }) }
                $snapshot.Templates.Add(@{
                    Name = [string]$p['cn'][0]; DN = [string]$p['distinguishedname'][0]; NameFlags = $flags
                    EnrollmentFlags = ([int64](First-Value $p 'mspki-enrollment-flag') -band 4294967295L)
                    Signatures = [uint32](First-Value $p 'mspki-ra-signature'); EKU = $eku; ACL = @(Get-ADACL $p)
                })
            } catch { Catch-Source $source $_ }
        }
    }
    Scan-Source 'services' {
        param($source)
        if (-not $config) {
            if ($rootError) { throw $rootError }
            throw 'Configuration naming context not available'
        }
        $base = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$config"
        $source.Detail = 'Forest configuration directory only; remote CA and IIS are reported separately'
        $attrs = @('cn','distinguishedName','dNSHostName','certificateTemplates','msPKI-Enrollment-Servers','ntSecurityDescriptor')
        Query-AD $base '(objectClass=pKIEnrollmentService)' $attrs $source -ACL | ForEach-Object {
            $p = $_
            $urls = [Collections.Generic.List[string]]::new()
            $endpoints = @(
                foreach ($value in $p['mspki-enrollment-servers']) {
                    foreach ($line in ($value -split '\r?\n')) {
                        $uri = $null
                        if ([Uri]::TryCreate($line.Trim(), [UriKind]::Absolute, [ref]$uri) -and $uri.Scheme -in ('http', 'https')) {
                            $urls.Add($uri.AbsoluteUri)
                            $uri.Scheme + '://' + $uri.Authority
                        }
                    }
                }
            )
            $service = @{
                Name = [string]$p['cn'][0]; DN = [string]$p['distinguishedname'][0]; Endpoints = $endpoints; ProbeURLs = @($urls)
                DNSHostName = [string](First-Value $p 'dnshostname')
                CertificateTemplates = @($p['certificatetemplates'] | Where-Object { $_ })
            }
            $snapshot.Services.Add($service)
            $source.Count++
            try { $service.ACL = @(Get-ADACL $p) } catch { Catch-Source $source $_ }
        }
        if ($source.Count -eq 0) { $source.State = 'absent' }
    }
    Scan-Source 'editFlags' {
        param($source)
        $base = 'SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
        $configKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($base)
        if (-not $configKey) { $source.State = 'absent'; return }
        try {
            $ca = $configKey.GetValue('Active')
            if (-not $ca) { $source.State = 'absent'; return }
            $policyPath = "$base\$ca\PolicyModules"
            $policy = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($policyPath)
            if (-not $policy) { $source.State = 'absent'; return }
            try {
                $active = $policy.GetValue('Active')
                if (-not $active) { $source.State = 'absent'; return }
                $module = $policy.OpenSubKey($active)
                if (-not $module) { $source.State = 'absent'; return }
                try {
                    $value = $module.GetValue('EditFlags')
                    if ($null -eq $value) { $source.State = 'absent'; return }
                    $snapshot.CAs.Add(@{Name = $ca; Path = "HKLM\$policyPath\$active"; EditFlags = ([int64]$value -band 4294967295L)})
                    $source.Count++
                } finally { $module.Dispose() }
            } finally { $policy.Dispose() }
        } finally { $configKey.Dispose() }
    }
    $remoteCAs = @($snapshot.Services | Where-Object { -not $_.LocalIIS -and $_.DNSHostName -and -not (Test-LocalHost $_.DNSHostName) })
    Scan-Source 'remoteCA' {
        param($source)
        if (-not $remoteCAs.Count) { $source.State = 'absent'; return }
        if (-not $Remote) {
            $source.State = 'unavailable'; $source.Detail = "$($remoteCAs.Count) remote CA(s) not read; rerun with -ad-remote"
            return
        }
        foreach ($ca in $remoteCAs) {
            try {
                # CertificateAuthority.Admin COM needs the AD CS tools; remote registry does not.
                $root = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $ca.DNSHostName)
                try {
                    $policy = "SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$($ca.Name)\PolicyModules"
                    $modules = $root.OpenSubKey($policy)
                    if (-not $modules) { throw [IO.DirectoryNotFoundException]::new("CA configuration not found on $($ca.DNSHostName)") }
                    $module = [string]$modules.GetValue('Active')
                    $value = $modules.OpenSubKey($module).GetValue('EditFlags')
                    if ($null -eq $value) { throw [IO.FileNotFoundException]::new('EditFlags value missing') }
                } finally { $root.Dispose() }
                $snapshot.CAs.Add(@{Name = $ca.Name; Host = $ca.DNSHostName; Path = "$($ca.DNSHostName)\HKLM\$policy\$module"; EditFlags = ([int64]$value -band 4294967295L)})
                $source.Count++
            } catch { Catch-Source $source $_ }
        }
    }
    Scan-Source 'web' {
        param($source)
        $source.Detail = 'Local applicationHost.config plus site-root and application web.config'
        try { Read-IIS $source '' }
        catch [Management.Automation.ItemNotFoundException] { $source.State = 'absent'; $source.Detail = 'IIS is not installed on this host'; return }
        if ($source.Count -eq 0 -and $source.State -eq 'read') { $source.State = 'absent' }
    }
    Scan-Source 'remoteWeb' {
        param($source)
        $names = @($remoteCAs | ForEach-Object { $_.DNSHostName }) + @($snapshot.Services | Where-Object { -not $_.LocalIIS } |
            ForEach-Object { $_.ProbeURLs } | ForEach-Object { ([Uri]$_).Host } | Where-Object { -not (Test-LocalHost $_) })
        $names = @($names | Sort-Object -Unique)
        if (-not $names.Count) { $source.State = 'absent'; return }
        if (-not $Remote) {
            $source.State = 'unavailable'; $source.Detail = "$($names.Count) remote enrollment host(s) not read; rerun with -ad-remote"
            return
        }
        $source.Detail = "applicationHost.config and web.config over admin shares: $($names -join ', ')"
        foreach ($name in $names) {
            try {
                if (-not (Test-Path -LiteralPath "\\$name\ADMIN`$\System32")) { throw [UnauthorizedAccessException]::new("Admin share of $name not accessible") }
                # A CA host without IIS has no applicationHost.config.
                try { Read-IIS $source $name } catch [Management.Automation.ItemNotFoundException] { continue }
            } catch { Catch-Source $source $_ }
        }
    }
}
$json = ConvertTo-Json -InputObject $snapshot -Depth 9 -Compress
