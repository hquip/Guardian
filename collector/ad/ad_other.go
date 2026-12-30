//go:build !windows

package ad

import (
	"guardian/collector/shared"
	"guardian/model"
)

func init() {
	shared.DeclareUnsupported(model.DimPersistence, Part, "域控专项排查需要在 Windows Active Directory 域控制器上运行")
}

func CollectADTriage() []model.PersistenceItem { return nil }
