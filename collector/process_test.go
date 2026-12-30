package collector

import "testing"

func TestIsDevToolPath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"JDK Java runtime", `C:\Program Files\Java\jdk-21\bin\java.exe`, false},
		{"JDK Java GUI runtime", `C:\jdk\bin\javaw.exe`, false},
		{"IDE-bundled JDK", `C:\Program Files\JetBrains\IntelliJ IDEA\jdk\bin\java.exe`, true},
		{"editor runtime", `C:\Program Files\Microsoft VS Code\Code.exe`, true},
		{"language server", `C:\Tools\Language-Server\server.exe`, true},
		{"package dependency", `C:\Projects\App\node_modules\node.exe`, true},
		{"unavailable path", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isDevToolPath(tt.path); got != tt.want {
				t.Fatalf("isDevToolPath(%q) = %t, want %t", tt.path, got, tt.want)
			}
		})
	}
}
