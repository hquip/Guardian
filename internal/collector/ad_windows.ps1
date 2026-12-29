$ErrorActionPreference = 'Stop'
$sources = [Collections.Generic.List[object]]::new()
$snapshot = @{Sources = $sources}
$limit = 5000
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
        if ($ACL) { $search.SecurityMasks = 'Dacl' }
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

function Get-ADACL($properties) {
    if (-not $properties['ntsecuritydescriptor'].Count) {
        throw [UnauthorizedAccessException]::new('LDAP did not return the requested DACL')
    }
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new([byte[]]$properties['ntsecuritydescriptor'][0], 0)
    if ($null -eq $sd.DiscretionaryAcl) {
        @{SID = 'S-1-1-0'; Rights = 268435456; Allow = $true; ObjectType = ''}
        return
    }
    foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.QualifiedAce] -or $ace.IsCallback -or
            (([int]$ace.AceFlags) -band [int][Security.AccessControl.AceFlags]::InheritOnly) -or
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
        }
    }
}

function Get-DomainSID($base, $source) {
    Query-AD $base '(objectClass=domainDNS)' @('objectSid') $source 1 Base | ForEach-Object {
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
            foreach ($property in @('defaultNamingContext', 'rootDomainNamingContext', 'configurationNamingContext')) {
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
                            try {
                                $pMember = Query-AD $memberDN '(objectClass=*)' $memberProps $source 1 Base -prefix $target.Prefix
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
                    $gpo.ACL = @(Get-ADACL $p)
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
        $source.Detail = 'Forest configuration directory only; does not read remote CA service registry or IIS'
        $attrs = @('cn','distinguishedName','dNSHostName','certificateTemplates','msPKI-Enrollment-Servers','ntSecurityDescriptor')
        Query-AD $base '(objectClass=pKIEnrollmentService)' $attrs $source -ACL | ForEach-Object {
            $p = $_
            $endpoints = @(
                foreach ($value in $p['mspki-enrollment-servers']) {
                    foreach ($line in ($value -split '\r?\n')) {
                        $uri = $null
                        if ([Uri]::TryCreate($line.Trim(), [UriKind]::Absolute, [ref]$uri) -and $uri.Scheme -in ('http', 'https')) {
                            $uri.Scheme + '://' + $uri.Authority
                        }
                    }
                }
            )
            $service = @{
                Name = [string]$p['cn'][0]; DN = [string]$p['distinguishedname'][0]; Endpoints = $endpoints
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
    Scan-Source 'web' {
        param($source)
        $file = Join-Path $env:SystemRoot 'System32\inetsrv\config\applicationHost.config'
        $info = Get-Item -LiteralPath $file
        if ($info.Length -gt 8388608) { Limit-Source $source 'IIS configuration byte limit (8 MiB)'; return }
        $settings = [Xml.XmlReaderSettings]::new()
        $settings.DtdProcessing = 'Prohibit'
        $settings.MaxCharactersInDocument = 8388608
        $reader = [Xml.XmlReader]::Create($file, $settings)
        try { $iis = [Xml.XmlDocument]::new(); $iis.Load($reader) }
        finally { $reader.Dispose() }
        $authPath = 'system.webServer/security/authentication/windowsAuthentication'
        $sslByLocation = Read-IISAttribute $iis 'system.webServer/security/access/@sslFlags'
        $authByLocation = Read-IISAttribute $iis "$authPath/@enabled"
        $epaByLocation = Read-IISAttribute $iis "$authPath/extendedProtection/@tokenChecking"
        $source.Detail = 'Local applicationHost.config only; does not evaluate per-directory web.config'
        foreach ($site in $iis.SelectNodes('/configuration/system.applicationHost/sites/site')) {
            $siteName = $site.GetAttribute('name')
            foreach ($application in $site.SelectNodes('application')) {
                $path = $application.GetAttribute('path')
                if ($path -notmatch '^/certsrv/?$|_CES_[^/]+/?$') { continue }
                $source.Count++
                $sslFlags = Resolve-IISAttribute $sslByLocation $siteName $path
                $requireSSL = $sslFlags -match '(?:^|,)\s*Ssl\s*(?:,|$)'
                $authValue = Resolve-IISAttribute $authByLocation $siteName $path
                $windowsAuth = $null
                if ($authValue -eq 'true') { $windowsAuth = $true }
                if ($authValue -eq 'false') { $windowsAuth = $false }
                $epa = Resolve-IISAttribute $epaByLocation $siteName $path
                $endpoints = @(foreach ($binding in $site.SelectNodes('bindings/binding[@protocol="http" or @protocol="https"]')) {
                    $protocol = $binding.GetAttribute('protocol')
                    if ($requireSSL -and $protocol -eq 'http') { continue }
                    if ($binding.GetAttribute('bindingInformation') -match '^.*:(\d+):(.*)$') {
                        $port = $Matches[1]
                        $hostname = $Matches[2]
                        if (-not $hostname) { $hostname = [Net.Dns]::GetHostName() }
                        "${protocol}://${hostname}:${port}$path"
                    }
                })
                $snapshot.Services.Add(@{
                    Name = $siteName; DN = $file; Endpoints = $endpoints; LocalIIS = $true
                    WindowsAuthEnabled = $windowsAuth; ExtendedProtection = [string]$epa
                })
            }
        }
        if ($source.Count -eq 0) { $source.State = 'absent' }
    }
}
$json = ConvertTo-Json -InputObject $snapshot -Depth 9 -Compress
