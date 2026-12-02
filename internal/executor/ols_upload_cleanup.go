package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultOLSUploadSwapDir = "/tmp/lshttpd/swap"
	olsUploadCleanupFile    = "ols-wpanel-openlitespeed-swap.conf"
	olsUploadCleanupRule    = "x " + defaultOLSUploadSwapDir + " - - - - -\n"
)

// EnsureOLSUploadCleanupProtection keeps systemd age-based cleanup from removing
// the worker directories that OpenLiteSpeed creates at startup.
func EnsureOLSUploadCleanupProtection(mainConfig, managedConfig string) (bool, error) {
	return ensureOLSUploadCleanupProtection(mainConfig, managedConfig, "/etc/tmpfiles.d", func() ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "systemd-tmpfiles", "--cat-config").Output()
	})
}

func ensureOLSUploadCleanupProtection(mainConfig, managedConfig, rulesDir string, effectiveRules func() ([]byte, error)) (bool, error) {
	destination := filepath.Join(rulesDir, olsUploadCleanupFile)
	config, err := os.ReadFile(mainConfig)
	if err != nil {
		return false, fmt.Errorf("read OpenLiteSpeed main config: %w", err)
	}
	usesDefault, hasManagedInclude := usesDefaultOLSUploadSwap(config, managedConfig)
	if !usesDefault {
		return false, nil
	}
	if hasManagedInclude {
		registry, err := os.ReadFile(managedConfig)
		if err != nil {
			return false, fmt.Errorf("read OpenLiteSpeed managed config: %w", err)
		}
		for line := range strings.SplitSeq(string(registry), "\n") {
			code, _, _ := strings.Cut(line, "#")
			fields := strings.Fields(code)
			if len(fields) > 0 && (strings.EqualFold(fields[0], "include") || strings.EqualFold(fields[0], "swappingDir")) {
				return false, nil
			}
		}
	}
	rules, err := effectiveRules()
	if err != nil {
		return false, fmt.Errorf("read effective systemd tmpfiles configuration: %w", err)
	}
	protected, conflict := existingOLSUploadCleanupPolicy(rules)
	if conflict {
		return false, errors.New("已有 tmpfiles 规则，无法确认上传缓冲子目录受到递归保护")
	}
	if protected {
		return false, nil
	}
	if err := os.Mkdir(rulesDir, 0755); err != nil && !errors.Is(err, os.ErrExist) {
		return false, err
	}

	tmp, err := os.CreateTemp(rulesDir, ".ols-wpanel-upload-cleanup-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.WriteString(olsUploadCleanupRule)
	modeErr := tmp.Chmod(0644)
	if err := errors.Join(writeErr, modeErr, tmp.Close()); err != nil {
		return false, err
	}
	// Publish a complete rule without replacing an administrator's concurrent addition.
	if err := os.Link(tmp.Name(), destination); err != nil {
		if errors.Is(err, os.ErrExist) {
			rules, readErr := effectiveRules()
			if readErr != nil {
				return false, fmt.Errorf("read effective systemd tmpfiles configuration: %w", readErr)
			}
			if protected, conflict := existingOLSUploadCleanupPolicy(rules); protected && !conflict {
				return false, nil
			}
			return false, fmt.Errorf("已有 %s，无法确认上传缓冲子目录受到递归保护", destination)
		}
		return false, err
	}
	return true, nil
}

func usesDefaultOLSUploadSwap(config []byte, managedConfig string) (usesDefault, hasManagedInclude bool) {
	depth := 0
	for line := range strings.SplitSeq(string(config), "\n") {
		code, _, _ := strings.Cut(line, "#")
		statement := strings.TrimSpace(code)
		fields := strings.Fields(statement)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "swappingdir":
			if depth != 0 || usesDefault || len(fields) != 2 || strings.TrimSuffix(fields[1], "/") != defaultOLSUploadSwapDir {
				return false, false
			}
			usesDefault = true
		case "include":
			if depth != 0 || hasManagedInclude || len(fields) != 2 || fields[1] != filepath.ToSlash(managedConfig) {
				return false, false
			}
			hasManagedInclude = true
		}
		if strings.HasSuffix(statement, "{") {
			depth++
		} else if statement == "}" {
			depth--
		}
		if depth < 0 {
			return false, false
		}
	}
	return usesDefault && depth == 0, hasManagedInclude
}

func existingOLSUploadCleanupPolicy(rules []byte) (protected, conflict bool) {
	nameInUse := false
	exclusionDepth, cleanupDepth := 0, 0
	for line := range strings.SplitSeq(string(rules), "\n") {
		if header, ok := strings.CutPrefix(strings.TrimSpace(line), "#"); ok {
			if path.Base(strings.TrimSpace(header)) == olsUploadCleanupFile {
				nameInUse = true
			}
			continue
		}
		fields := tmpfilesRuleFields(line)
		if len(fields) < 2 {
			continue
		}
		// Periodic systemd-tmpfiles --clean ignores boot-only directives.
		if strings.Contains(fields[0], "!") {
			continue
		}
		rulePath := strings.ReplaceAll(fields[1], "[!", "[^")
		if relative, ok := strings.CutPrefix(rulePath, "%T/"); ok {
			rulePath = "/tmp/" + relative
		} else if rulePath == "%T" {
			rulePath = "/tmp"
		}
		rulePath = path.Clean(rulePath)
		if !path.IsAbs(rulePath) {
			continue
		}
		directive := strings.TrimRight(fields[0], "+-=~^")
		hasAge := len(fields) >= 6 && fields[5] != "-"
		if directive == "x" && !hasAge {
			exclusionDepth = max(exclusionDepth, swapAncestorMatchDepth(rulePath))
			continue
		}
		if hasAge {
			cleanupDepth = max(cleanupDepth, swapAncestorMatchDepth(rulePath))
		}
		// A rule targeting the swap directory or a child can clean it independently
		// even when an ancestor is excluded from the normal /tmp cleanup.
		for pattern := rulePath; pattern != "/"; pattern = path.Dir(pattern) {
			if match, _ := path.Match(pattern, defaultOLSUploadSwapDir); match {
				conflict = true
				break
			}
		}
	}
	protected = exclusionDepth > cleanupDepth
	return protected, conflict || (nameInUse && !protected)
}

// Read the six policy fields, including quoted words and C-style escapes.
// The remaining argument belongs to the directive, not to its age or path.
func tmpfilesRuleFields(line string) []string {
	var fields []string
	for len(fields) < 6 {
		line = strings.TrimLeft(line, " \t\r")
		if line == "" {
			break
		}
		var word strings.Builder
		var quote byte
		for len(line) > 0 {
			c := line[0]
			if c == '\\' {
				if len(line) >= 2 && strings.ContainsRune("s'\"", rune(line[1])) {
					c = line[1]
					if c == 's' {
						c = ' '
					}
					word.WriteByte(c)
					line = line[2:]
					continue
				}
				r, wide, rest, err := strconv.UnquoteChar(line, 0)
				if err != nil || r == 0 {
					return nil
				}
				if wide {
					word.WriteRune(r)
				} else {
					word.WriteByte(byte(r))
				}
				line = rest
				continue
			}
			if quote == 0 && (c == ' ' || c == '\t' || c == '\r') {
				break
			}
			line = line[1:]
			if quote == 0 && (c == '"' || c == '\'') {
				quote = c
			} else if c == quote {
				quote = 0
			} else {
				word.WriteByte(c)
			}
		}
		if quote != 0 {
			return nil
		}
		fields = append(fields, word.String())
	}
	return fields
}

// A more specific cleanup root can be processed independently of a broader exclusion.
func swapAncestorMatchDepth(pattern string) int {
	for dir := defaultOLSUploadSwapDir; ; dir = path.Dir(dir) {
		if match, _ := path.Match(pattern, dir); match {
			return len(dir)
		}
		if dir == "/" {
			return 0
		}
	}
}
