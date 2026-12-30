package shared

import (
	"strings"
)

var BaselineField = strings.NewReplacer("%", "%25", "|", "%7C", "\r", "%0D", "\n", "%0A")
