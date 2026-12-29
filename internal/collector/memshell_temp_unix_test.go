//go:build unix

package collector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMemShellScanUsesPrivateTemporaryFiles(t *testing.T) {
	for _, tc := range []struct {
		prefix              string
		prepare             func() (string, string, error)
		dirMode, helperMode os.FileMode
	}{
		{"guardian-jvm-", prepareJVMScanFiles, 0o711, 0o644},
		{"guardian-clr-", prepareCLRScanFiles, 0o700, 0o600},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("TMPDIR", root)
			var previous string
			for i := 0; i < 2; i++ {
				helper, output, err := tc.prepare()
				if err != nil {
					t.Fatal(err)
				}
				dir := filepath.Dir(helper)
				if filepath.Dir(dir) != root || filepath.Dir(output) != dir ||
					!strings.HasPrefix(filepath.Base(dir), tc.prefix) || filepath.Base(dir) == tc.prefix || dir == previous {
					t.Fatalf("helper %q and output %q must use a new private %s directory", helper, output, tc.prefix)
				}
				previous = dir
				if st, err := os.Stat(dir); err != nil || !st.IsDir() || st.Mode().Perm() != tc.dirMode {
					t.Fatalf("temporary directory = %v, error = %v; want directory mode %04o", st, err, tc.dirMode)
				}
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				for _, entry := range entries {
					st, err := entry.Info()
					wantMode := os.FileMode(0o600)
					if entry.Name() == filepath.Base(helper) {
						wantMode = tc.helperMode
					}
					if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != wantMode {
						t.Errorf("temporary file %q = %v, error = %v; want regular file mode %04o", entry.Name(), st, err, wantMode)
					}
				}
				if st, err := os.Stat(helper); err != nil || st.Size() == 0 {
					t.Errorf("helper %q not extracted: %v, %v", helper, st, err)
				}
				if st, err := os.Stat(output); err != nil || st.Size() != 0 {
					t.Errorf("result file %q not initialized empty: %v, %v", output, st, err)
				}
			}
			t.Setenv("TMPDIR", filepath.Join(root, "missing"))
			if helper, output, err := tc.prepare(); helper != "" || output != "" || err == nil {
				t.Errorf("missing TMPDIR: helper = %q, output = %q, err = %v; want empty paths and error", helper, output, err)
			}
		})
	}
}
