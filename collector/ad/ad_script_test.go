package ad

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"guardian/model"
)

// 只提取 ad_windows.ps1 中的函数，用本地夹具执行 IIS/web.config 解析。
func TestADScriptIISWebConfig(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	root := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	certsrv, ces := filepath.Join(root, "certsrv"), filepath.Join(root, "ces")
	write(filepath.Join(root, "System32", "inetsrv", "config", "applicationHost.config"), `<configuration>
  <configSections><sectionGroup name="system.webServer"><sectionGroup name="security">
    <section name="access" overrideModeDefault="Deny"/>
    <sectionGroup name="authentication"><section name="windowsAuthentication" overrideModeDefault="Deny"/></sectionGroup>
  </sectionGroup></sectionGroup></configSections>
  <system.applicationHost><sites><site name="Default Web Site">
    <application path="/certsrv"><virtualDirectory path="/" physicalPath="`+certsrv+`"/></application>
    <application path="/Corp_CES_Kerberos"><virtualDirectory path="/" physicalPath="`+ces+`"/></application>
    <application path="/other"/>
    <bindings><binding protocol="http" bindingInformation="*:80:"/><binding protocol="https" bindingInformation="*:443:ca.corp.test"/></bindings>
  </site></sites></system.applicationHost>
  <location path="Default Web Site/certsrv" overrideMode="Allow"><system.webServer><security>
    <authentication><windowsAuthentication enabled="true"><extendedProtection tokenChecking="Require"/></windowsAuthentication></authentication>
  </security></system.webServer></location>
</configuration>`)
	write(filepath.Join(certsrv, "web.config"), `<configuration><system.webServer><security>
  <access sslFlags="Ssl"/>
  <authentication><windowsAuthentication><extendedProtection tokenChecking="None"/></windowsAuthentication></authentication>
</security></system.webServer></configuration>`)
	write(filepath.Join(ces, "web.config"), `<configuration><system.serviceModel><bindings><wsHttpBinding><binding name="b"><security mode="Transport">
  <transport clientCredentialType="Windows"/></security></binding></wsHttpBinding></bindings></system.serviceModel></configuration>`)
	script, err := filepath.Abs("ad_windows.ps1")
	if err != nil {
		t.Fatal(err)
	}
	harness := filepath.Join(root, "harness.ps1")
	write(harness, `$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile('`+script+`', [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0].Message }
$ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $false) | ForEach-Object { . ([ScriptBlock]::Create($_.Extent.Text)) }
$snapshot = @{Services = [Collections.Generic.List[object]]::new()}
$source = @{State = 'read'; Count = 0}
$env:SystemRoot = '`+root+`'
Read-IIS $source ''
ConvertTo-Json -InputObject @{State = $source.State; Services = $snapshot.Services} -Depth 5 -Compress
`)
	out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", harness).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var result struct {
		State    string
		Services []adEnrollmentService
	}
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if result.State != "read" || len(result.Services) != 2 {
		t.Fatalf("%s", out)
	}
	web, enrollment := result.Services[0], result.Services[1]
	// certsrv 的认证节已解锁，web.config 生效；access 节仍锁定，sslFlags 不生效。
	if web.ExtendedProtection != "None" || len(web.ConfigNotes) != 2 || len(web.Endpoints) != 2 || web.CES {
		t.Errorf("certsrv: %+v", web)
	}
	if !enrollment.CES || enrollment.ServiceModelEPA != "Never" || len(enrollment.ProbeURLs) != 2 {
		t.Errorf("ces: %+v", enrollment)
	}
}

func TestADScriptRemoteIISWebConfigPaths(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	script, err := filepath.Abs("ad_windows.ps1")
	if err != nil {
		t.Fatal(err)
	}
	harness := filepath.Join(t.TempDir(), "harness.ps1")
	if err := os.WriteFile(harness, []byte(`$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile('`+script+`', [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0].Message }
$ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $false) | ForEach-Object { . ([ScriptBlock]::Create($_.Extent.Text)) }
function Read-XmlFile($path, $maxBytes) {
    $script:opened += $path
    [xml]'<configuration/>'
}
$results = foreach ($path in @('D:\web', '%SystemRoot%\web', '\\CA.CORP.TEST\web\app', '\\other.corp.test\web',
                    '//other.corp.test/web', '\\?\UNC\other.corp.test\web', 'relative', 'D:relative', '')) {
    $script:opened = @()
    [xml]$iis = '<configuration><site name="enroll"><application path="/certsrv"><virtualDirectory path="/"/></application></site></configuration>'
    $site = $iis.SelectSingleNode('/configuration/site')
    $app = $site.SelectSingleNode('application')
    $app.SelectSingleNode('virtualDirectory').SetAttribute('physicalPath', $path)
    $source = @{State = 'read'; Count = 1}
    $result = @{Notes = @()}
    Read-WebConfigs $source $iis $site $app 'ca.corp.test' $result
    @{Path = $path; State = $source.State; Detail = $source.Detail; Opened = $script:opened}
}
ConvertTo-Json -InputObject @($results) -Compress
`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", harness).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var results []struct {
		Path, State, Detail string
		Opened              []string
	}
	if err := json.Unmarshal(out, &results); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	allowed := map[string]string{
		`D:\web`:                 `\\ca.corp.test\D$\web\web.config`,
		`%SystemRoot%\web`:       `\\ca.corp.test\ADMIN$\web\web.config`,
		`\\CA.CORP.TEST\web\app`: `\\CA.CORP.TEST\web\app\web.config`,
	}
	if len(results) != 9 {
		t.Fatalf("missing path results: %s", out)
	}
	for _, result := range results {
		if want, ok := allowed[result.Path]; ok {
			if result.State != "read" || len(result.Opened) != 1 || result.Opened[0] != want {
				t.Errorf("%+v; want one open of %q", result, want)
			}
		} else if result.State != "unavailable" || result.Detail == "" || len(result.Opened) != 0 {
			t.Errorf("%+v; want a reported gap and no file open", result)
		}
	}
}

func TestADScriptIISIncompleteConfigMakesSettingsUnknown(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	script, err := filepath.Abs("ad_windows.ps1")
	if err != nil {
		t.Fatal(err)
	}
	harness := filepath.Join(t.TempDir(), "harness.ps1")
	if err := os.WriteFile(harness, []byte(`$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile('`+script+`', [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0].Message }
$ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $false) | ForEach-Object { . ([ScriptBlock]::Create($_.Extent.Text)) }
function Read-XmlFile($path, $maxBytes) {
    if ($path -like '*applicationHost.config') { return $script:iis }
    if ($path -notlike '\\ca.corp.test\D$\web\web.config') { throw "Unexpected open: $path" }
    if ($script:mode -eq 'denied') { throw [UnauthorizedAccessException]::new('fixture denied') }
    throw [Management.Automation.ItemNotFoundException]::new('fixture file absent')
}
$results = foreach ($mode in @('skipped', 'denied', 'absent')) {
    [xml]$iis = '<configuration>
      <system.webServer><security><authentication><windowsAuthentication enabled="true">
        <extendedProtection tokenChecking="None"/>
      </windowsAuthentication></authentication></security></system.webServer>
      <system.applicationHost><sites><site name="enroll">
        <application path="/certsrv"><virtualDirectory path="/"/></application>
        <bindings><binding protocol="http" bindingInformation="*:80:"/><binding protocol="https" bindingInformation="*:443:"/></bindings>
      </site></sites></system.applicationHost>
    </configuration>'
    $path = if ($mode -eq 'skipped') { '\\other.corp.test\web' } else { 'D:\web' }
    $iis.SelectSingleNode('//virtualDirectory').SetAttribute('physicalPath', $path)
    $source = @{Key = 'remoteWeb'; State = 'read'; Count = 0}
    $snapshot = @{DC = $true; Services = [Collections.Generic.List[object]]::new(); Sources = @($source)}
    Read-IIS $source 'ca.corp.test'
    @{Mode = $mode; Snapshot = $snapshot}
}
ConvertTo-Json -InputObject @($results) -Depth 6 -Compress
`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", harness).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var results []struct {
		Mode     string
		Snapshot json.RawMessage
	}
	if err := json.Unmarshal(out, &results); err != nil || len(results) != 3 {
		t.Fatalf("invalid fixture results: %v: %s", err, out)
	}
	for _, result := range results {
		t.Run(result.Mode, func(t *testing.T) {
			var snap adSnapshot
			if err := json.Unmarshal(result.Snapshot, &snap); err != nil || len(snap.Services) != 1 {
				t.Fatalf("invalid snapshot: %v: %s", err, result.Snapshot)
			}
			service := snap.Services[0]
			if len(service.ProbeURLs) != 2 {
				t.Fatalf("explicit probes lost their targets: %+v", service)
			}
			items, statuses := parseADTriage(result.Snapshot, time.Time{})
			want := model.SourceRead
			switch result.Mode {
			case "skipped":
				want = model.SourceMissingDep
			case "denied":
				want = model.SourceNoPermission
			}
			var got model.SourceState
			for _, status := range statuses {
				if status.Source == adRemoteWeb {
					got = status.Status
				}
			}
			if got != want {
				t.Errorf("source = %s, want %s", got, want)
			}
			if result.Mode == "absent" {
				if len(items) != 1 || service.WindowsAuthEnabled == nil || !*service.WindowsAuthEnabled || service.ExtendedProtection != "None" {
					t.Fatalf("missing web.config should preserve inherited settings: %+v, findings: %+v", service, items)
				}
			} else if len(items) != 0 || service.WindowsAuthEnabled != nil || service.ExtendedProtection != "" || len(service.Endpoints) != 0 {
				t.Fatalf("reported effective settings from incomplete config: %+v, findings: %+v", service, items)
			}
		})
	}
}

func TestADScriptGroupMembersIncludePrimaryGroup(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	script, err := filepath.Abs("ad_windows.ps1")
	if err != nil {
		t.Fatal(err)
	}
	harness := filepath.Join(t.TempDir(), "harness.ps1")
	// SecurityIdentifier 仅 Windows 可用，夹具用不含嵌套组的成员。
	if err := os.WriteFile(harness, []byte(`$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile('`+script+`', [ref]$tokens, [ref]$errors)
$ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $false) | ForEach-Object { . ([ScriptBlock]::Create($_.Extent.Text)) }
function Query-AD($base, $filter, $attributes, $source, $max, $prefix) {
    $script:filters += $filter
    # 字节 0 与 104 的 Base64 只差大小写。
    foreach ($i in 0, 104, 0) { @{samaccountname = @("u$i"); objectsid = @(,[byte[]]@($i)); objectclass = @('user')} }
    @{samaccountname = @('contact'); objectclass = @('contact')}
}
$script:filters = @()
$members = @(Get-GroupMembers 'DC=corp' 'CN=g(1),DC=corp' 'S-1-5-21-1-2-3-1105' @{} 'LDAP://')
ConvertTo-Json -InputObject @{Filters = $script:filters; Count = $members.Count} -Compress
`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", harness).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var result struct {
		Filters []string
		Count   int
	}
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want := `(&(objectSid=*)(|(memberOf:1.2.840.113556.1.4.1941:=CN=g\281\29,DC=corp)(primaryGroupID=1105)))`
	if len(result.Filters) != 1 || result.Filters[0] != want || result.Count != 2 {
		t.Fatalf("%s", out)
	}
}
