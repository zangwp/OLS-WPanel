package executor

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOLSUploadCleanupRecognizesInstallerConfiguration(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(script), "\r\n", "\n")
	_, template, found := strings.Cut(text, "cat > \"$OLS_MAIN_CONF\" << 'OLSHTTPEOF'\n")
	if !found {
		t.Fatal("OpenLiteSpeed installer config not found")
	}
	config, _, found := strings.Cut(template, "\nOLSHTTPEOF\n")
	const registry = "/usr/local/lsws/conf/ols-wpanel/sites.conf"
	if usesDefault, hasInclude := usesDefaultOLSUploadSwap([]byte(config), registry); !found || !usesDefault || !hasInclude {
		t.Fatal("default OpenLiteSpeed installer config must be eligible for the cleanup rule")
	}
}

func TestEnsureOLSUploadCleanupProtection(t *testing.T) {
	const mainDefault = "swappingDir /tmp/lshttpd/swap\ninclude $MANAGED\n"
	const systemDefault = "q /tmp 1777 root root 10d\n"
	const adminRule = "X /tmp/lshttpd/swap - - - - -\n"
	for _, tc := range []struct {
		name, config, registry, effective, existing string
		calls                                       int
		installed, exitError, concurrent            bool
	}{
		{name: "panel defaults", config: mainDefault, effective: systemDefault, calls: 1, installed: true},
		{name: "custom path", config: "swappingDir /var/lib/ols/swap\n"},
		{name: "unrecognized include", config: mainDefault + "include /etc/ols/custom.conf\n"},
		{name: "ambiguous directive", config: mainDefault + "swappingDir /var/lib/ols/swap\n"},
		{name: "registry has override", config: mainDefault, registry: "swappingDir /var/lib/ols/swap\n"},
		{name: "administrator rule already protects the path", config: mainDefault, effective: systemDefault + olsUploadCleanupRule, calls: 1},
		{name: "administrator manages the same path", config: mainDefault, effective: systemDefault + adminRule, calls: 1, exitError: true},
		{name: "administrator manages swap subdirectories", config: mainDefault, effective: systemDefault + "e /tmp/lshttpd/swap/s* - - - 30d -\n", calls: 1, exitError: true},
		{name: "same filename already managed by vendor", config: mainDefault, effective: "# /usr/lib/tmpfiles.d/" + olsUploadCleanupFile + "\n", calls: 1, exitError: true},
		{name: "preserve existing local rule", config: mainDefault, existing: adminRule},
		{name: "preserve concurrent local rule", config: mainDefault, effective: systemDefault, calls: 1, concurrent: true},
		{name: "failed policy inspection is non-mutating", config: mainDefault, calls: 1, exitError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mainConfig := filepath.Join(root, "httpd_config.conf")
			managedConfig := filepath.Join(root, "sites.conf")
			rulesDir := filepath.Join(root, "tmpfiles.d")
			destination := filepath.Join(rulesDir, olsUploadCleanupFile)
			writeTestFile := func(path, contents string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			writeTestFile(mainConfig, strings.ReplaceAll(tc.config, "$MANAGED", filepath.ToSlash(managedConfig)))
			writeTestFile(managedConfig, tc.registry)
			if tc.existing != "" || tc.concurrent {
				if err := os.Mkdir(rulesDir, 0755); err != nil {
					t.Fatal(err)
				}
			}
			if tc.existing != "" {
				writeTestFile(destination, tc.existing)
			}
			calls := 0
			readRules := func() ([]byte, error) {
				calls++
				if tc.concurrent {
					writeTestFile(destination, adminRule)
				}
				if tc.exitError {
					return nil, errors.New("tmpfiles unavailable")
				}
				return []byte(tc.effective), nil
			}
			installed, err := ensureOLSUploadCleanupProtection(mainConfig, managedConfig, rulesDir, readRules)
			if installed != tc.installed || (err != nil) != tc.exitError || calls != tc.calls {
				t.Fatalf("installed = %v, error = %v, inspection calls = %d", installed, err, calls)
			}
			want := tc.existing
			if tc.concurrent {
				want = adminRule
			}
			if tc.installed {
				want = olsUploadCleanupRule
				again, err := ensureOLSUploadCleanupProtection(mainConfig, managedConfig, rulesDir, readRules)
				if err != nil || again || calls != tc.calls {
					t.Fatalf("retry installed = %v, error = %v, inspection calls = %d", again, err, calls)
				}
			}
			data, err := os.ReadFile(destination)
			if want == "" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("rule should be absent, got %q, %v", data, err)
				}
			} else if err != nil || string(data) != want {
				t.Fatalf("rule = %q, error = %v, want %q", data, err, want)
			}
		})
	}
}
