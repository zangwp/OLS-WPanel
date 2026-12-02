#!/usr/bin/env bash
set -euo pipefail
test_binary="$RUNNER_TEMP/ols-firewall-systemd.test"
test_log="$RUNNER_TEMP/ols-firewall-systemd.log"
go test -trimpath -c -o "$test_binary" ./internal/executor
sudo env OLS_WPANEL_SYSTEMD_TEST=1 "$test_binary" -test.run '^TestFirewallRollbackSystemd$' -test.count=1 -test.v | tee "$test_log"
grep -Fq -- '--- PASS: TestFirewallRollbackSystemd ' "$test_log"
grep -Fq SYSTEMD_FIREWALL_ROLLBACK_OK "$test_log"
mount_log="$RUNNER_TEMP/site-backup-mount-recovery.log"
sudo unshare --mount --propagation private env OLS_WPANEL_TEST_MOUNT=1 \
  "$test_binary" -test.run '^TestSiteBackupDetachedMountRecoveryLinux$' -test.count=1 -test.v | tee "$mount_log"
grep -Fq -- '--- PASS: TestSiteBackupDetachedMountRecoveryLinux ' "$mount_log"
sudo "$test_binary" -test.run '^TestOLSWebAdminReadAccessLinux$' -test.count=1 -test.v | tee "$RUNNER_TEMP/ols-webadmin-read.log"
grep -Fq -- '--- PASS: TestOLSWebAdminReadAccessLinux ' "$RUNNER_TEMP/ols-webadmin-read.log"
sudo "$test_binary" -test.run '^TestLiteSpeedCachePluginParentOwnership$' -test.count=1 -test.v | tee "$RUNNER_TEMP/plugin-parent-ownership.log"
grep -Fq -- '--- PASS: TestLiteSpeedCachePluginParentOwnership ' "$RUNNER_TEMP/plugin-parent-ownership.log"
