//go:build linux

package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

func TestDKMSPackageOwnership(t *testing.T) {
	root := t.TempDir()
	tree := "lib/modules/test-release"
	var proc, dep string
	high := map[string]bool{}
	for _, tc := range []struct {
		name, dir, conf, installed, cached string
		owned, high                        bool
	}{
		{"vendor", "updates/dkms", "BUILT_MODULE_NAME[0]='build-name'\nDEST_MODULE_NAME[0]=vendor", "stock", "stock", true, false},
		{"vendor_extra", "updates", "BUILT_MODULE_NAME[0]=vendor-extra", "stock", "stock", true, false},
		{"unowned", "updates/dkms", "BUILT_MODULE_NAME[0]=unowned", "plant", "plant", false, true},
		{"replaced", "updates/dkms", "BUILT_MODULE_NAME[0]=replaced", "plant", "stock", true, true},
		{"wrong_name", "updates/dkms", "BUILT_MODULE_NAME[0]=different", "plant", "plant", true, true},
		{"temp", "tmp", "", "plant", "", false, true},
	} {
		name := tc.name
		high[name] = tc.high
		proc += name + " 1 0 - Live 0x0\n"
		writeLinuxGapFixture(t, root, "sys/"+name+"/initstate", "live\n")
		writeLinuxGapFixture(t, root, "sys/"+name+"/taint", "O\n")
		if tc.dir == "tmp" {
			outside := filepath.Join(root, "tmp", name+".ko")
			writeLinuxGapFixture(t, root, "tmp/"+name+".ko", tc.installed)
			dep += outside + ":\n"
			continue
		}
		file := tc.dir + "/" + name + ".ko"
		dep += file + ":\n"
		writeLinuxGapFixture(t, root, tree+"/"+file, tc.installed)
		writeLinuxGapFixture(t, root, "dkms/"+name+"/1/test-release/x86_64/module/"+name+".ko", tc.cached)
		writeLinuxGapFixture(t, root, "src/"+name+"-1/dkms.conf", tc.conf)
		if err := os.Symlink(filepath.Join(root, "src", name+"-1"), filepath.Join(root, "dkms", name, "1", "source")); err != nil {
			t.Fatal(err)
		}
	}
	writeLinuxGapFixture(t, root, "proc/modules", proc)
	writeLinuxGapFixture(t, root, tree+"/modules.dep", dep)
	tree = filepath.Join(root, tree)
	probe := dkmsPackageOwner(tree, filepath.Join(root, "dkms"), filepath.Join(root, "src"),
		func(command string, args ...string) (string, model.SourceState, string) {
			if command != "dpkg-query" || len(args) != 3 || args[0] != "-S" || args[1] != "--" {
				t.Fatalf("unexpected ownership query: %s %v", command, args)
			}
			if strings.Contains(args[2], "/unowned-1/") {
				return "", model.SourceNoPermission, ""
			}
			return "vendor-dkms: " + args[2], model.SourceRead, ""
		})
	findings := auditKernelModules(filepath.Join(root, "proc"), filepath.Join(root, "sys"), tree, model.SourceScope{}, nil,
		func(string, model.SourceScope) shared.PkgFileStatus { return shared.PkgUnowned }, probe)
	if len(findings) != 6 {
		t.Fatalf("findings: %+v", findings)
	}
	for _, item := range findings {
		wantHigh, known := high[item.Name]
		if !known || wantHigh != (item.RiskLevel == model.RiskHigh) || wantHigh == strings.Contains(item.Command, "DKMS 源软件包=vendor-dkms") {
			t.Errorf("unexpected DKMS finding: %+v", item)
		}
	}
}
