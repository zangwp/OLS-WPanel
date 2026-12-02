package tests

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/zangwp/OLS-WPanel/internal/config"
)

func TestInstallerReleasePublicKeyMatchesApplication(t *testing.T) {
	const prefix = "RELEASE_PUBLIC_KEY_PEM='"
	const pemEnd = "-----END PUBLIC KEY-----"
	for _, path := range []string{installScriptPath, installCNScriptPath} {
		script := readInstallScript(t, path)
		start := strings.Index(script, prefix)
		if start < 0 {
			t.Fatalf("%s is missing the embedded release public key PEM", path)
		}
		start += len(prefix)
		end := strings.Index(script[start:], pemEnd)
		if end < 0 {
			t.Fatalf("%s release public key PEM terminator was not found", path)
		}
		end += len(pemEnd)
		block, rest := pem.Decode([]byte(script[start : start+end]))
		if block == nil || len(rest) != 0 {
			t.Fatalf("%s release public key is not one valid PEM block", path)
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			t.Fatalf("parse %s public key: %v", path, err)
		}
		publicKey, ok := parsed.(ed25519.PublicKey)
		if !ok {
			t.Fatalf("%s public key type = %T, want Ed25519", path, parsed)
		}
		if got := hex.EncodeToString(publicKey); got != config.ReleasePublicKeyHex {
			t.Fatalf("%s public key = %s, application public key = %s", path, got, config.ReleasePublicKeyHex)
		}
		if !strings.Contains(script, `RELEASE_PUBLIC_KEY_HEX="`+config.ReleasePublicKeyHex+`"`) {
			t.Fatalf("%s raw release public key does not match the application", path)
		}
	}
}

func TestInstallerPreflightConfigPassesCurrentValidation(t *testing.T) {
	script := readInstallScript(t, installScriptPath)
	const startMarker = `cat > "$preflight_config" << PREFLIGHTEOF` + "\n"
	const endMarker = "\nPREFLIGHTEOF"
	start := strings.Index(script, startMarker)
	if start < 0 {
		t.Fatal("install.sh preflight config heredoc was not found")
	}
	start += len(startMarker)
	end := strings.Index(script[start:], endMarker)
	if end < 0 {
		t.Fatal("install.sh preflight config heredoc terminator was not found")
	}
	data := strings.ReplaceAll(script[start:start+end], "$INSTALL_WORKDIR", "/tmp/ols-wpanel-preflight-test")
	var cfg config.Config
	if err := json.Unmarshal([]byte(data), &cfg); err != nil {
		t.Fatalf("parse installer preflight config: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("installer preflight config is incompatible with current config validation: %v", err)
	}
}

func TestCNBootstrapOnlyExecutesSignedReleaseInstaller(t *testing.T) {
	script := readInstallScript(t, installCNScriptPath)
	for _, required := range []string{
		`BOOTSTRAP_RELEASE_VERSION="__OLS_WPANEL_RELEASE_VERSION__"`,
		`BOOTSTRAP_DEFAULT_PREFER_CN=1`,
		`BOOTSTRAP_CHECK_PLATFORM_ONLY=false`,
		`--check-platform) BOOTSTRAP_CHECK_PLATFORM_ONLY=true ;;`,
		`OLS WPanel 引导程序平台检查通过`,
		`https://github.com/zangwp/OLS-WPanel/releases/download/${BOOTSTRAP_RELEASE_VERSION}/install.sh`,
		`ensure_bootstrap_dependencies()`,
		`command -v wget >/dev/null 2>&1 || packages+=(wget)`,
		`command -v curl >/dev/null 2>&1 || packages+=(curl)`,
		`apt-get install -y --no-install-recommends "${packages[@]}"`,
		`export OLS_WPANEL_PREFER_CN_MIRROR=1`,
		`export OLS_WPANEL_PREFER_CN_MIRROR=0`,
		`download_install_script "${script_url}.sha256"`,
		`download_install_script "${script_url}.sha256.sig"`,
		`openssl pkeyutl -verify -pubin`,
		`install.sh|'*install.sh') ;;`,
		`actual_sha=$(sha256sum "$script_file"`,
		`copy_local_install_script_bundle "$SCRIPT_DIR"`,
		`verify_install_script_bundle "$INSTALL_SCRIPT" "$INSTALL_SHA256_FILE" "$INSTALL_SIGNATURE_FILE"`,
		`grep -qFx "INSTALLER_RELEASE_VERSION=\"${BOOTSTRAP_RELEASE_VERSION}\""`,
		`INSTALLER_ASSET_MAX_BYTES=$((4 * 1024 * 1024))`,
		`CHECKSUM_ASSET_MAX_BYTES=$((4 * 1024))`,
		`SIGNATURE_ASSET_MAX_BYTES=64`,
		`--max-filesize "$max_bytes"`,
		`head -c "$((max_bytes + 1))"`,
		`file_size_within_limit "$script_dir/install.sh" "$INSTALLER_ASSET_MAX_BYTES"`,
		`file_size_within_limit "$script_dir/install.sh.sha256" "$CHECKSUM_ASSET_MAX_BYTES"`,
		`file_size_within_limit "$script_dir/install.sh.sha256.sig" "$SIGNATURE_ASSET_MAX_BYTES"`,
		`download_install_script "$script_url" "$INSTALL_SCRIPT" "$INSTALLER_ASSET_MAX_BYTES"`,
		`download_install_script "${script_url}.sha256" "$INSTALL_SHA256_FILE" "$CHECKSUM_ASSET_MAX_BYTES"`,
		`download_install_script "${script_url}.sha256.sig" "$INSTALL_SIGNATURE_FILE" "$SIGNATURE_ASSET_MAX_BYTES"`,
		`bash "$INSTALL_SCRIPT" "$@"`,
	} {
		if !strings.Contains(script, required) {
			t.Errorf("install-cn.sh missing signed bootstrap guard %q", required)
		}
	}
	for _, forbidden := range []string{
		"raw.githubusercontent.com/zangwp/OLS-WPanel/main/install.sh",
		"cdn.jsdelivr.net/gh/zangwp/OLS-WPanel@main/install.sh",
		`exec bash "$SCRIPT_DIR/install.sh"`,
	} {
		if strings.Contains(script, forbidden) {
			t.Errorf("install-cn.sh still contains unsigned bootstrap path %q", forbidden)
		}
	}
	execute := requiredIndex(t, script, `bash "$INSTALL_SCRIPT" --prefer-cn "$@"`)
	lastVerify := strings.LastIndex(script[:execute], `verify_install_script_bundle "$INSTALL_SCRIPT"`)
	if lastVerify < 0 {
		t.Fatal("install-cn.sh executes install.sh without a preceding signature verification path")
	}
	localCopy := extractShellFunction(t, script, "copy_local_install_script_bundle", "download_install_script_bundle")
	lastLocalLimit := strings.LastIndex(localCopy, `file_size_within_limit `)
	firstLocalCopy := strings.Index(localCopy, `install -m 0600 `)
	if lastLocalLimit < 0 || firstLocalCopy < 0 || lastLocalLimit >= firstLocalCopy {
		t.Fatalf("install-cn local assets must all be size-checked before copying: last_limit=%d first_copy=%d", lastLocalLimit, firstLocalCopy)
	}
}

func TestInstallerVerifiesReleaseBeforeExecutionAndDeployment(t *testing.T) {
	script := readInstallScript(t, installScriptPath)
	for _, required := range []string{
		`openssl pkeyutl -verify -pubin`,
		`[[ "$(wc -c < "$sig_file" | tr -d '[:space:]')" == "64" ]]`,
		`[[ "$expected_sha" =~ ^[0-9a-fA-F]{64}$ ]]`,
		`actual_sha=$(sha256sum "$asset_file"`,
		`download_file "${binary_url}.sha256"`,
		`download_file "${binary_url}.sha256.sig"`,
		`download_file "${license_url}.sha256"`,
		`download_file "${license_url}.sha256.sig"`,
		`timeout 20s "$PANEL_CANDIDATE" --info --config "$preflight_config"`,
		`INSTALLER_RELEASE_VERSION="__OLS_WPANEL_RELEASE_VERSION__"`,
		`MIN_PANEL_VERSION="v1.0.0"`,
		`panel_version_at_least "$candidate_version" "$MIN_PANEL_VERSION"`,
		`[[ "$candidate_version" == "$INSTALLER_RELEASE_VERSION" ]]`,
		`verify_license_release_bundle`,
		`install_release_license_documentation`,
		`LICENSE_DOC_DIR="/usr/share/doc/ols-wpanel"`,
		`PANEL_ASSET_MAX_BYTES=$((256 * 1024 * 1024))`,
		`CHECKSUM_ASSET_MAX_BYTES=$((4 * 1024))`,
		`SIGNATURE_ASSET_MAX_BYTES=64`,
		`LICENSE_ARCHIVE_MAX_BYTES=$((64 * 1024 * 1024))`,
		`WORDPRESS_ZIP_MAX_BYTES=$((256 * 1024 * 1024))`,
		`PUBLIC_IP_MAX_BYTES=$((4 * 1024))`,
		`--max-filesize "$max_bytes"`,
		`head -c "$((max_bytes + 1))"`,
		`download_file "$binary_url" "$PANEL_CANDIDATE" 180 "$PANEL_ASSET_MAX_BYTES"`,
		`download_file "${binary_url}.sha256" "$PANEL_SHA256_FILE" 60 "$CHECKSUM_ASSET_MAX_BYTES"`,
		`download_file "${binary_url}.sha256.sig" "$PANEL_SIGNATURE_FILE" 60 "$SIGNATURE_ASSET_MAX_BYTES"`,
		`download_file "$license_url" "$LICENSE_ARCHIVE" 120 "$LICENSE_ARCHIVE_MAX_BYTES"`,
		`download_file "${license_url}.sha256" "$LICENSE_SHA256_FILE" 60 "$CHECKSUM_ASSET_MAX_BYTES"`,
		`download_file "${license_url}.sha256.sig" "$LICENSE_SIGNATURE_FILE" 60 "$SIGNATURE_ASSET_MAX_BYTES"`,
		`download_official_wordpress_archive "$WP_ZIP_TMP" && validate_installer_wordpress_archive "$WP_ZIP_TMP"`,
		`$url = "https://wordpress.org/latest.zip";`,
		`CURLOPT_FOLLOWLOCATION => false, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS`,
		`write_wordpress_origin_receipt "$WP_ZIP"`,
		`for url in https://ip.sb https://ifconfig.me/ip; do`,
		`download_file "$url" "$file" 5 "$PUBLIC_IP_MAX_BYTES" "$family"`,
		`probe_install_egress_ip 4 > "$INSTALL_WORKDIR/login-ipv4.txt"`,
		`probe_install_egress_ip 6 > "$INSTALL_WORKDIR/login-ipv6.txt"`,
		`file_size_within_limit "$panel_asset_path" "$PANEL_ASSET_MAX_BYTES"`,
		`file_size_within_limit "${panel_asset_path}.sha256" "$CHECKSUM_ASSET_MAX_BYTES"`,
		`file_size_within_limit "${panel_asset_path}.sha256.sig" "$SIGNATURE_ASSET_MAX_BYTES"`,
		`file_size_within_limit "$script_dir/ols-wpanel-third-party-licenses.tar.gz" "$LICENSE_ARCHIVE_MAX_BYTES"`,
		`file_size_within_limit "$script_dir/ols-wpanel-third-party-licenses.tar.gz.sha256" "$CHECKSUM_ASSET_MAX_BYTES"`,
		`file_size_within_limit "$script_dir/ols-wpanel-third-party-licenses.tar.gz.sha256.sig" "$SIGNATURE_ASSET_MAX_BYTES"`,
		`./RELEASE_VERSION`,
		`[[ "$archive_release_version" == "$INSTALLER_RELEASE_VERSION" ]]`,
		`"cron_file": "/etc/cron.d/ols_wpanel_cron"`,
		`"service_name": "ols-wpanel"`,
		`"service_path": "/etc/systemd/system/ols-wpanel.service"`,
		`"binary_path": "/usr/local/bin/ols-wpanel"`,
	} {
		if !strings.Contains(script, required) {
			t.Errorf("install.sh missing release verification guard %q", required)
		}
	}

	prepare := extractShellFunction(t, script, "prepare_panel_candidate", "create_repair_backup")
	if verify := strings.Index(prepare, `verify_complete_release_bundle`); verify < 0 {
		t.Fatal("candidate preparation does not verify the release bundle")
	} else if execute := strings.LastIndex(prepare, "preflight_panel_candidate"); execute < verify {
		t.Fatalf("candidate --info preflight offset=%d must follow verification offset=%d", execute, verify)
	}

	deploy := script[requiredIndex(t, script, `log_info "部署面板二进制..."`):]
	verify := requiredIndex(t, deploy, `verify_complete_release_bundle`)
	atomicInstall := requiredIndex(t, deploy, `atomic_install_managed_file "$PANEL_CANDIDATE" "$BIN_PATH" 0755`)
	if verify >= atomicInstall {
		t.Fatalf("deployment verification order invalid: verify=%d atomic_install=%d", verify, atomicInstall)
	}
	atomicHelper := extractShellFunction(t, script, "atomic_install_managed_file", "repair_rollback")
	for _, required := range []string{
		`mktemp "${target_dir}/.${target_base}.ols-install.XXXXXXXX"`,
		`sync -f "$ATOMIC_STAGE_PATH"`,
		`mv -f -- "$ATOMIC_STAGE_PATH" "$target_path"`,
		`sync -f "$target_dir"`,
	} {
		requiredIndex(t, atomicHelper, required)
	}

	repair := script[requiredIndex(t, script, "if $REPAIR_MODE; then\n    prepare_panel_candidate"):]
	repairVerify := requiredIndex(t, repair, `verify_complete_release_bundle`)
	repairExecute := requiredIndex(t, repair, `repair_check=$($PANEL_CANDIDATE --repair-config-check`)
	if repairVerify >= repairExecute {
		t.Fatalf("repair execution offset=%d must follow verification offset=%d", repairExecute, repairVerify)
	}
	localCopy := extractShellFunction(t, script, "copy_local_release_bundle", "download_release_bundle")
	lastLocalLimit := strings.LastIndex(localCopy, `file_size_within_limit `)
	firstLocalCopy := strings.Index(localCopy, `install -m 0600 `)
	if lastLocalLimit < 0 || firstLocalCopy < 0 || lastLocalLimit >= firstLocalCopy {
		t.Fatalf("local release assets must all be size-checked before copying: last_limit=%d first_copy=%d", lastLocalLimit, firstLocalCopy)
	}
}

func TestInstallerDownloadHelpersEnforceActualStreamLimitAndCleanPartialFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires bash, timeout, head, and GNU stat")
	}

	mainScript := readInstallScript(t, installScriptPath)
	cnScript := readInstallScript(t, installCNScriptPath)
	mainFunctions := extractShellFunction(t, mainScript, "file_size_within_limit", "download_file") + "\n" +
		extractShellFunction(t, mainScript, "download_file", "verify_signed_release_asset")
	cnFunctions := extractShellFunction(t, cnScript, "file_size_within_limit", "download_install_script") + "\n" +
		extractShellFunction(t, cnScript, "download_install_script", "verify_install_script_bundle")

	for _, test := range []struct {
		name      string
		functions string
		call      string
	}{
		{name: "main", functions: mainFunctions, call: `download_file "https://example.invalid/asset" "$DEST" 5 8`},
		{name: "cn", functions: cnFunctions, call: `download_install_script "https://example.invalid/install.sh" "$DEST" 8`},
	} {
		t.Run(test.name, func(t *testing.T) {
			fakeBin := t.TempDir()
			fakeDownloader := "#!/bin/sh\n" +
				`dd if=/dev/zero bs=1 count="${FAKE_BYTES:?}" 2>/dev/null` + "\n"
			for _, name := range []string{"curl", "wget"} {
				path := filepath.Join(fakeBin, name)
				if err := os.WriteFile(path, []byte(fakeDownloader), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			dest := filepath.Join(t.TempDir(), "download")
			shell := `set -euo pipefail
` + test.functions + `
DEST=` + strconv.Quote(dest) + `
export FAKE_BYTES=9
if ` + test.call + `; then
    exit 91
fi
test ! -e "$DEST"
export FAKE_BYTES=8
` + test.call + `
test "$(stat -c '%s' -- "$DEST")" = 8
`
			cmd := exec.Command("bash", "-c", shell)
			cmd.Env = append(os.Environ(), "PATH="+fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("download limit fixture failed: %v\n%s", err, output)
			}
		})
	}
}

func TestLicenseArchiveReleaseVersionMustBeUniqueAndExact(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires bash and tar")
	}

	script := readInstallScript(t, installScriptPath)
	verifyFunction := extractShellFunction(t, script, "verify_license_release_bundle", "verify_complete_release_bundle")
	for _, test := range []struct {
		name     string
		versions []string
		wantOK   bool
	}{
		{name: "matching", versions: []string{"v2.0.1"}, wantOK: true},
		{name: "stale-signed-archive", versions: []string{"v2.0.0"}, wantOK: false},
		{name: "duplicate-marker", versions: []string{"v2.0.1", "v2.0.1"}, wantOK: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			archive := filepath.Join(dir, "licenses.tar.gz")
			writeLicenseArchiveFixture(t, archive, test.versions)
			shell := `set -euo pipefail
INSTALL_WORKDIR=` + strconv.Quote(dir) + `
INSTALLER_RELEASE_VERSION=v2.0.1
LICENSE_ARCHIVE_MAX_BYTES=67108864
LICENSE_RELEASE_VERSION_FILE="$INSTALL_WORKDIR/RELEASE_VERSION"
PROJECT_LICENSE_FILE="$INSTALL_WORKDIR/LICENSE.out"
PROJECT_NOTICE_FILE="$INSTALL_WORKDIR/NOTICE.out"
THIRD_PARTY_NOTICE_FILE="$INSTALL_WORKDIR/THIRD_PARTY.out"
verify_signed_release_asset() { return 0; }
` + verifyFunction + "\n"
			if test.wantOK {
				shell += `verify_license_release_bundle ` + strconv.Quote(archive) + ` ignored ignored
test "$(cat "$LICENSE_RELEASE_VERSION_FILE")" = v2.0.1
`
			} else {
				shell += `if verify_license_release_bundle ` + strconv.Quote(archive) + ` ignored ignored; then exit 92; fi
`
			}
			cmd := exec.Command("bash", "-c", shell)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("license archive fixture failed: %v\n%s", err, output)
			}
		})
	}
}

func writeLicenseArchiveFixture(t *testing.T, path string, versions []string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	members := []struct {
		name string
		body string
	}{
		{name: "./LICENSE", body: "project license\n"},
		{name: "./NOTICE.md", body: "project notice\n"},
		{name: "./THIRD_PARTY_NOTICES.md", body: "third party notice\n"},
		{name: "./go-toolchain/LICENSE", body: "go license\n"},
		{name: "./go-toolchain/VERSION", body: "go1.26.11\n"},
		{name: "./adminer-6.0.1/LICENSE-APACHE-2.0.txt", body: "apache license\n"},
		{name: "./adminer-6.0.1/NOTICE.txt", body: "adminer notice\n"},
	}
	for _, version := range versions {
		members = append(members, struct {
			name string
			body string
		}{name: "./RELEASE_VERSION", body: version + "\n"})
	}
	for _, member := range members {
		header := &tar.Header{Name: member.name, Mode: 0o644, Size: int64(len(member.body))}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(member.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestInstallerRejectsOldOrMalformedSignedPanelVersions(t *testing.T) {
	script := readInstallScript(t, installScriptPath)
	versionCheck := extractShellFunction(t, script, "panel_version_at_least", "write_panel_service_unit")
	for _, required := range []string{
		`^([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})$`,
		`10#$actual_major`,
		`10#$actual_minor`,
		`10#$actual_patch`,
	} {
		if !strings.Contains(versionCheck, required) {
			t.Errorf("panel version guard is missing %q", required)
		}
	}
}

func TestInstallerPlatformAndArtifactPreflightPrecedeSystemWrites(t *testing.T) {
	script := readInstallScript(t, installScriptPath)
	cnScript := readInstallScript(t, installCNScriptPath)
	mainStart := requiredIndex(t, script, "if [[ $EUID -ne 0 ]]")
	main := script[mainStart:]
	platform := requiredIndex(t, main, "assert_supported_platform\n")
	workdir := requiredIndex(t, main, "init_install_workdir\n")
	artifact := requiredIndex(t, main, "prepare_panel_candidate\n")
	lock := requiredIndex(t, main, "exec 9>/run/lock/ols-wpanel-install.lock")
	if !(platform < workdir && workdir < artifact && artifact < lock) {
		t.Fatalf("early safety order invalid: platform=%d workdir=%d artifact=%d first_system_write=%d", platform, workdir, artifact, lock)
	}
	for _, required := range []string{
		`debian:13:trixie|ubuntu:24.04:noble|ubuntu:26.04:resolute) ;;`,
		`x86_64|amd64) machine="amd64" ;;`,
		`aarch64|arm64) machine="arm64" ;;`,
		`amd64|arm64) ;;`,
		`[[ "$machine" == "$dpkg_arch" ]]`,
		`PANEL_ASSET_NAME="ols-wpanel-linux-${PLATFORM_ARCH}"`,
		`select_platform_source`,
		`configure_litespeed_repository() {`,
	} {
		if !strings.Contains(script, required) {
			t.Errorf("install.sh missing platform restriction %q", required)
		}
		if !strings.Contains(cnScript, required) && strings.Contains(required, "machine=") {
			t.Errorf("install-cn.sh missing architecture restriction %q", required)
		}
	}
	cnPlatform := requiredIndex(t, cnScript, "assert_bootstrap_platform\n")
	cnWorkdir := requiredIndex(t, cnScript, "CN_WORKDIR=$(mktemp -d")
	if cnPlatform >= cnWorkdir {
		t.Fatalf("install-cn platform check offset=%d must precede temporary write offset=%d", cnPlatform, cnWorkdir)
	}
}

func TestInstallerUsesSeparateRestorableDistributionSources(t *testing.T) {
	script := readInstallScript(t, installScriptPath)
	for _, required := range []string{
		`select_debian_source "$PLATFORM_CODENAME"`,
		`select_ubuntu_source "$PLATFORM_CODENAME"`,
		`https://ports.ubuntu.com/ubuntu-ports`,
		`https://archive.ubuntu.com/ubuntu`,
		`Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg`,
		`DEBIAN_REPO_URL="https://mirror.nju.edu.cn/debian"`,
		`DEBIAN_REPO_URL="https://mirrors.ustc.edu.cn/debian"`,
		`DEBIAN_REPO_URL="https://mirrors.tuna.tsinghua.edu.cn/debian"`,
		`DEBIAN_REPO_URL="https://deb.debian.org/debian"`,
		`DEBIAN_SECURITY_URL="https://security.debian.org/debian-security"`,
		`OpenLiteSpeed and all panel-supported LSPHP branches come from LiteSpeed's`,
		`# Managed by OLS WPanel`,
		`assert_managed_source_target /etc/apt/sources.list.d/ols-wpanel-litespeed.sources`,
		`remove_managed_source_file /etc/apt/sources.list.d/ols-wpanel-debian.sources`,
		`remove_managed_source_file /etc/apt/sources.list.d/ols-wpanel-ubuntu.sources`,
		`remove_managed_source_file /etc/apt/sources.list.d/ols-wpanel-litespeed.sources`,
		`restore_managed_apt_sources`,
	} {
		if !strings.Contains(script, required) {
			t.Errorf("install.sh missing distribution source control %q", required)
		}
	}
	for _, forbidden := range []string{
		`DEBIAN_REPO_URL="http://`,
		`DEBIAN_SECURITY_URL="http://`,
	} {
		if strings.Contains(script, forbidden) {
			t.Errorf("install.sh contains plaintext Debian APT source %q", forbidden)
		}
	}
	if strings.Contains(script, `> /etc/apt/sources.list.d/php.sources`) {
		t.Fatal("installer may overwrite a generic third-party php.sources file")
	}
}

func TestInstallerPinsSupportedRuntimeRepositories(t *testing.T) {
	script := readInstallScript(t, installScriptPath)
	for _, required := range []string{
		`MARIADB_SERIES="11.8"`,
		`配置全新安装默认 MariaDB ${MARIADB_SERIES} 官方 APT 仓库`,
		`openlitespeed lsphp85 lsphp85-common lsphp85-mysql lsphp85-curl`,
		`/usr/local/lsws/lsphp85/bin/php -m`,
		`lsphp84 lsphp84-common lsphp84-mysql`,
		`lsphp85 lsphp85-common lsphp85-mysql`,
		`lsphp85-intl lsphp85-redis lsphp85-imagick`,
		`--check-mariadb-packages)`,
		`MARIADB_APT_KEY_FINGERPRINT="177F4010FE56CA3336300305F1656F24C74CD1D8"`,
		`https://supplychain.mariadb.com/mariadb-keyring-2019.gpg`,
		`https://mirror.mariadb.org/repo/${MARIADB_SERIES}/${PLATFORM_ID}`,
		`Signed-By: ${keyring}`,
		`remove_managed_source_file /etc/apt/sources.list.d/ols-wpanel-mariadb.sources`,
		`REDIS_APT_KEY_SHA256="817b5a78358d00ed6b71884d70ad5d2eab9934badca1a34299fdc6a2e4a8ad20"`,
		`https://packages.redis.io/deb`,
		`remove_managed_source_file /etc/apt/sources.list.d/ols-wpanel-redis.sources`,
	} {
		if !strings.Contains(script, required) {
			t.Errorf("install.sh missing runtime repository control %q", required)
		}
	}
	if strings.Contains(script, `lsphp85-opcache`) {
		t.Fatal("LiteSpeed does not publish a separate lsphp85-opcache package")
	}
	if strings.Contains(script, `curl -LsS https://r.mariadb.com/downloads/mariadb_repo_setup |`) {
		t.Fatal("installer must not pipe an unverified MariaDB setup script to a shell")
	}
}

func TestInstallerCandidateLookupIsPipefailSafeAndFailuresAreActionable(t *testing.T) {
	script := readInstallScript(t, installScriptPath)
	for _, required := range []string{
		`set -eE`,
		`trap 'INSTALL_FAILURE_STATUS=$?; INSTALL_FAILURE_LINE=$LINENO' ERR`,
		`失败状态:${NC} exit ${INSTALL_FAILURE_STATUS}，安装脚本第 ${INSTALL_FAILURE_LINE} 行`,
		`apt_candidate_version()`,
		`awk '$1 == "Candidate:" && !found { print $2; found = 1 }'`,
		`candidate=$(apt_candidate_version "$pkg" || true)`,
		`candidate=$(apt_candidate_version redis-server)`,
		`candidate=$(apt_candidate_version mariadb-server)`,
		`无法读取 Redis APT 候选版本`,
		`无法读取 MariaDB APT 候选版本`,
	} {
		if !strings.Contains(script, required) {
			t.Errorf("install.sh missing pipefail-safe candidate/error diagnostic control %q", required)
		}
	}
	if strings.Contains(script, `awk '/Candidate:/ {print $2; exit}'`) {
		t.Fatal("installer candidate lookup must drain apt-cache output instead of causing SIGPIPE under pipefail")
	}
}

func TestInstallerUsesPrivateWorkdirsAndBoundedDownloads(t *testing.T) {
	script := readInstallScript(t, installScriptPath)
	cnScript := readInstallScript(t, installCNScriptPath)
	for name, content := range map[string]string{"install.sh": script, "install-cn.sh": cnScript} {
		for _, required := range []string{
			"mktemp -d /tmp/ols-wpanel-",
			"chmod 0700",
			"--connect-timeout",
			"--no-hsts",
			"--read-timeout=30",
			"--retry",
			"--speed-limit 1024",
		} {
			if !strings.Contains(content, required) {
				t.Errorf("%s missing temporary/download hardening %q", name, required)
			}
		}
	}
	for _, forbidden := range []string{
		`/tmp/ols-wpanel.$$.candidate`,
		`/tmp/ols-wpanel-debian-apt-update.log`,
		`/tmp/debsuryorg-archive-keyring.deb`,
		`/tmp/ols-wpanel-apt-update.log`,
		`"${WP_ZIP}.download"`,
		`"${BIN_PATH}.repair.$$"`,
		`"${DB_PATH}.repair-rollback.$$"`,
		`$INSTALL_WORKDIR/ols-wpanel.deploy`,
	} {
		if strings.Contains(script, forbidden) {
			t.Errorf("install.sh still uses predictable temporary path %q", forbidden)
		}
	}
	for _, forbidden := range []string{
		`--mariadb-version`,
		`--mariadbver`,
		`MARIADB_SERIES_EXPLICIT`,
		`10.11|11.4|11.8`,
	} {
		if strings.Contains(script, forbidden) {
			t.Errorf("install.sh still exposes selectable MariaDB series %q", forbidden)
		}
	}
}
