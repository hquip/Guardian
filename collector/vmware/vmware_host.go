package vmware

import (
	"os"
	"path/filepath"

	"guardian/collector/shared"
	"guardian/model"
)

const PartHost = "ESXi/vCenter 本机取证"

var esxiMarkers = []string{"etc/vmware/esx.conf", "altbootbank/boot.cfg", "etc/rc.local.d/local.sh"}
var vcsaMarkers = []string{"etc/vmware/appliance", "var/log/vmware/vpxd"}

var esxiFiles = []string{
	"etc/vmware/esx.conf", "bootbank/boot.cfg", "altbootbank/boot.cfg", "etc/rc.local.d/local.sh",
	"etc/ssh/keys-root/authorized_keys", "var/spool/cron/crontabs/root", "etc/vmware/rhttpproxy/endpoints.conf",
}
var vcsaFiles = []string{
	"root/.ssh/authorized_keys", "var/spool/cron/root", "etc/vmware-rhttpproxy/endpoints.conf",
}

func CollectLocalHost() []model.PersistenceItem {
	return collectLocalHost(string(filepath.Separator))
}

func collectLocalHost(root string) []model.PersistenceItem {
	if shared.ScanAborted() {
		return nil
	}
	var files []string
	if hasMarker(root, esxiMarkers, false) {
		files = append(files, esxiFiles...)
	}
	if hasMarker(root, vcsaMarkers, true) {
		files = append(files, vcsaFiles...)
	}
	if len(files) == 0 {
		return nil
	}

	a := newAudit(shared.SourceFor(model.DimPersistence, PartHost))
	for _, name := range files {
		if shared.ScanAborted() {
			break
		}
		path := filepath.Join(root, name)
		fi, err := os.Stat(path)
		if err != nil {
			recordFileError(a.scope, path, err, "无法访问 VMware 本机取证文件")
			continue
		}
		if !fi.Mode().IsRegular() {
			a.scope.Unavailable(path, "VMware 本机取证源不是普通文件")
			continue
		}
		a.read(path)
	}
	var out []model.PersistenceItem
	for _, f := range a.items {
		out = append(out, model.PersistenceItem{
			Category: PartHost, Name: f.rule, Location: f.location(),
			RiskScore: f.score, RiskLevel: shared.LevelFromScore(f.score), RiskReasons: []string{f.rule},
		})
	}
	return out
}

func hasMarker(root string, markers []string, directory bool) bool {
	for _, name := range markers {
		info, err := os.Stat(filepath.Join(root, name))
		if err == nil && (directory && info.IsDir() || !directory && info.Mode().IsRegular()) {
			return true
		}
	}
	return false
}
