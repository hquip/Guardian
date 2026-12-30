//go:build windows

package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"guardian/collector/cloud"
	"guardian/collector/shared"
	"guardian/model"
	"guardian/oscodec"
)

// CollectCredentialExposure Windows 明文/可窃取凭据残留：GPP cpassword、unattend/sysprep 应答文件、
// 凭据管理器(cmdkey)、浏览器密码库存在性。并入「自启/持久化」维度（类别标注「凭据/明文口令」）。
func CollectCredentialExposure() []model.PersistenceItem {
	var out []model.PersistenceItem
	if home, err := os.UserHomeDir(); err == nil {
		out = append(out, cloud.CollectCredentialFiles([]string{home}, false)...)
	} else {
		shared.SourceFor(model.DimPersistence, cloud.PartCredentialFiles).NotFound("用户主目录", "无法确定当前用户主目录")
	}

	// 1. 组策略首选项 cpassword（AES 固定密钥可离线解密，T1552.006）
	_ = filepath.Walk(`C:\ProgramData\Microsoft\Group Policy\History`, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || !strings.HasSuffix(strings.ToLower(p), ".xml") {
			return nil
		}
		if d, e := os.ReadFile(p); e == nil && strings.Contains(string(d), "cpassword") {
			it := shared.NewPersistItem("凭据/明文口令", filepath.Base(p), "GPP 缓存含 cpassword（可用公开 AES 密钥解密）", p, "")
			out = append(out, shared.BumpPersistence(it, 75, "组策略首选项 cpassword 明文凭据 T1552.006"))
		}
		return nil
	})

	// 2. unattend / sysprep 应答文件残留口令（T1552.001）
	for _, p := range []string{
		`C:\Windows\Panther\Unattend.xml`, `C:\Windows\Panther\Unattended.xml`,
		`C:\Windows\System32\Sysprep\unattend.xml`, `C:\Windows\System32\Sysprep\Panther\unattend.xml`,
		`C:\unattend.xml`, `C:\Windows\Panther\Unattend\Unattended.xml`,
	} {
		if d, e := os.ReadFile(p); e == nil {
			s := string(d)
			if strings.Contains(strings.ToLower(s), "<password>") && !strings.Contains(s, "*SENSITIVE*DATA*DELETED*") {
				it := shared.NewPersistItem("凭据/明文口令", filepath.Base(p), "应答文件含 <Password>（可能为明文/Base64 口令）", p, "")
				out = append(out, shared.BumpPersistence(it, 70, "unattend/sysprep 应答文件残留口令 T1552.001"))
			}
		}
	}

	// 3. 凭据管理器保存的凭据（可被 runas /savecred 等用于横向）
	if o, e := exec.Command("cmdkey", "/list").CombinedOutput(); e == nil {
		// 必须先解码再匹配。cmdkey 是老组件，在中文 Windows 上输出 GBK，而源码里的
		// 「目标」是 UTF-8——直接拿 string(o) 去 Count，两边编码不同，永远是 0。
		// 这种错不报错也不崩溃，只是让整个凭据管理器检查安静地跳过：机器上明明存着
		// 可被 runas /savecred 复用的凭据，报告里一条都没有，读的人还以为查干净了。
		s := oscodec.Console(o)
		cnt := strings.Count(s, "Target:") + strings.Count(s, "目标")
		if cnt > 0 {
			it := shared.NewPersistItem("凭据/明文口令", "cmdkey 保存凭据", "凭据管理器已保存凭据条目，可被 runas /savecred 等复用于横向移动", "Credential Manager", "")
			out = append(out, shared.BumpPersistence(it, 30, "凭据管理器存在已保存凭据 T1078/T1550"))
		}
	}

	// 4. 浏览器密码库存在性（DPAPI 加密，是凭据窃取目标 T1555.003）
	for _, g := range []string{
		`C:\Users\*\AppData\Local\Google\Chrome\User Data\*\Login Data`,
		`C:\Users\*\AppData\Local\Microsoft\Edge\User Data\*\Login Data`,
	} {
		ms, _ := filepath.Glob(g)
		for _, m := range ms {
			it := shared.NewPersistItem("凭据/明文口令", "浏览器密码库", "存在浏览器密码库(DPAPI 加密，可被本机解密窃取): "+m, m, "")
			out = append(out, shared.BumpPersistence(it, 20, "浏览器保存的密码库存在，凭据窃取目标 T1555.003"))
		}
	}

	return out
}
