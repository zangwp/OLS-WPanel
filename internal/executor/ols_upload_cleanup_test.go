package executor

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdCleanPreservesOLSUploadWorkers(t *testing.T) {
	tmpfiles, err := exec.LookPath("systemd-tmpfiles")
	if err != nil {
		t.Skip("systemd-tmpfiles unavailable")
	}
	root := t.TempDir()
	cleaned := filepath.Join(root, "cleanup")
	swap := filepath.Join(cleaned, "swap")
	for _, worker := range []string{"s1", "s2", "s3", "s4"} {
		if err := os.MkdirAll(filepath.Join(swap, worker), 0700); err != nil {
			t.Fatal(err)
		}
	}
	control := filepath.Join(cleaned, "expired")
	if err := os.WriteFile(control, []byte("expired"), 0600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(root, "test.conf")
	rules := fmt.Sprintf("e %q - - - 0 -\n", cleaned) + strings.Replace(olsUploadCleanupRule, defaultOLSUploadSwapDir, fmt.Sprintf("%q", swap), 1)
	if err := os.WriteFile(config, []byte(rules), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(tmpfiles, "--clean", "--prefix="+cleaned, config).CombinedOutput(); err != nil {
		t.Fatalf("systemd-tmpfiles: %v: %s", err, out)
	}
	if _, err := os.Stat(control); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control file survived cleanup: %v", err)
	}
	for _, worker := range []string{"s1", "s2", "s3", "s4"} {
		if info, err := os.Stat(filepath.Join(swap, worker)); err != nil || !info.IsDir() {
			t.Fatalf("worker %s lost after cleanup: %v", worker, err)
		}
	}
}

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
		installed, exitError, readError, concurrent bool
	}{
		{name: "panel defaults", config: mainDefault, effective: systemDefault, calls: 1, installed: true},
		{name: "custom path", config: "swappingDir /var/lib/ols/swap\n"},
		{name: "unrecognized include", config: mainDefault + "include /etc/ols/custom.conf\n"},
		{name: "ambiguous directive", config: mainDefault + "swappingDir /var/lib/ols/swap\n"},
		{name: "registry has override", config: mainDefault, registry: "swappingDir /var/lib/ols/swap\n"},
		{name: "administrator rule already protects the path", config: mainDefault, effective: systemDefault + olsUploadCleanupRule, calls: 1},
		{name: "quoted sibling with spaces is not the swap directory", config: mainDefault, effective: systemDefault + "x \"/tmp/lshttpd/swap archive\" - - - - -\n", calls: 1, installed: true},
		{name: "quoted target with age conflicts", config: mainDefault, effective: "e '/tmp/lshttpd/swap' - - - '1d' -\n", calls: 1, exitError: true},
		{name: "escaped path must respect administrator cleanup", config: mainDefault, effective: "e /tmp/lshttpd/\\x73wap - - - 1d -\n", calls: 1, exitError: true},
		{name: "negated shell glob excludes lshttpd", config: mainDefault, effective: "x /tmp/[!l]shttpd/swap\n", calls: 1, installed: true},
		{name: "permanent ancestor glob protects the path", config: mainDefault, effective: systemDefault + "x %T/lsht*\n", calls: 1},
		{name: "intermediate cleanup needs a more specific exclusion", config: mainDefault, effective: "x /tmp\ne /tmp/lshttpd - - - 1d -\n", calls: 1, installed: true},
		{name: "aged exclusion is not permanent", config: mainDefault, effective: "x %T/lshttpd/swap - - - 1d -\n", calls: 1, exitError: true},
		{name: "child cleanup overrides broad exclusion", config: mainDefault, effective: "x /tmp/lshttpd\ne /tmp/ls*/swap/s* - - - 1d -\n", calls: 1, exitError: true},
		{name: "explicit cleanup before panel exclusion", config: mainDefault, existing: olsUploadCleanupRule, effective: "e /tmp/lshttpd/swap - - - 1d -\n", calls: 1, exitError: true},
		{name: "permanent child exclusion alone", config: mainDefault, effective: "x /tmp/lshttpd/swap/s1\n", calls: 1, installed: true},
		{name: "boot-only exclusion needs daily protection", config: mainDefault, effective: systemDefault + "x! /tmp/lshttpd/swap - - - - -\n", calls: 1, installed: true},
		{name: "existing daily exclusion covers boot-only rule", config: mainDefault, effective: "x!- %T/lshttpd/swap\nx /tmp/lshttpd\n", calls: 1},
		{name: "administrator manages the same path", config: mainDefault, effective: systemDefault + adminRule, calls: 1, exitError: true},
		{name: "administrator manages swap subdirectories", config: mainDefault, effective: systemDefault + "e /tmp/lshttpd/swap/s* - - - 30d -\n", calls: 1, exitError: true},
		{name: "same filename already managed by vendor", config: mainDefault, effective: "# /usr/lib/tmpfiles.d/" + olsUploadCleanupFile + "\n", calls: 1, exitError: true},
		{name: "preserve existing local rule", config: mainDefault, existing: adminRule, calls: 1, exitError: true},
		{name: "boot-only rule in reserved filename needs administrator", config: mainDefault, existing: "x! /tmp/lshttpd/swap - - - - -\n", calls: 1, exitError: true},
		{name: "preserve concurrent local rule", config: mainDefault, effective: systemDefault, calls: 2, concurrent: true, exitError: true},
		{name: "failed policy inspection is non-mutating", config: mainDefault, calls: 1, exitError: true, readError: true},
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
				if tc.readError {
					return nil, errors.New("tmpfiles unavailable")
				}
				rules := tc.effective
				if data, err := os.ReadFile(destination); err == nil {
					rules += "# " + filepath.ToSlash(destination) + "\n" + string(data)
				} else if !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
				if tc.concurrent && calls == 1 {
					writeTestFile(destination, adminRule)
				}
				return []byte(rules), nil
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
				if err != nil || again || calls != tc.calls+1 {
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
