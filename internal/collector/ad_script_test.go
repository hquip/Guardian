package collector

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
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
