//go:build !windows

package collector

func init() {
	declareUnsupported(dimPersist, partADTriage, "域控专项排查需要在 Windows Active Directory 域控制器上运行")
}

func CollectADTriage() []PersistenceItem { return nil }
