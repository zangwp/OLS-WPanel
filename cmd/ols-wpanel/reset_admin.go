package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/zangwp/OLS-WPanel/internal/accountsecurity"
	"github.com/zangwp/OLS-WPanel/internal/config"
	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/sqlitefile"
	"golang.org/x/crypto/bcrypt"
)

func resetAllAdmin(configPath string) error {
	webPass, basicPass := rand.Text(), rand.Text()
	webHash, err := bcrypt.GenerateFromPassword([]byte(webPass), 12)
	if err != nil {
		return fmt.Errorf("生成面板登录密码失败: %w", err)
	}
	basicHash, err := bcrypt.GenerateFromPassword([]byte(basicPass), 12)
	if err != nil {
		return fmt.Errorf("生成入口认证密码失败: %w", err)
	}
	if err := persistAdminReset(database.GetDB(), configPath, string(webHash), string(basicHash)); err != nil {
		return fmt.Errorf("重置管理员凭据失败: %w", err)
	}

	fmt.Println("已将入口认证和面板登录的用户名重置为 wpadmin")
	fmt.Printf("入口认证密码: %s\n面板登录密码: %s\n", basicPass, webPass)
	fmt.Println("登录后可在「面板设置」中修改密码。")
	if err := exec.Command("systemctl", "restart", "ols-wpanel.service").Run(); err != nil {
		return fmt.Errorf("新凭据已保存，但服务重启失败，请执行 systemctl restart ols-wpanel.service: %w", err)
	}
	return nil
}

func persistAdminReset(db *sql.DB, configPath, webHash, basicHash string) error {
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	var oldUsername string
	err = tx.QueryRow("SELECT id,username FROM admin_users ORDER BY id LIMIT 1").Scan(&id, &oldUsername)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.Exec(`INSERT INTO admin_users (id, username, password_hash) VALUES (1,'wpadmin',?)`, webHash); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		if _, err := tx.Exec(`UPDATE admin_users SET username='wpadmin', password_hash=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`, webHash, id); err != nil {
			return err
		}
		if oldUsername != "wpadmin" {
			// Older installations may be recovered before the account audit migration runs.
			var hasAudit bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table'
				AND name IN ('account_security_events','account_security_preferences'))`).Scan(&hasAudit); err != nil {
				return err
			}
			if hasAudit {
				if err := accountsecurity.RenameUserTx(ctx, tx, oldUsername, "wpadmin"); err != nil {
					return err
				}
			}
		}
	}

	original, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(original, &document); err != nil {
		return err
	}
	if document == nil {
		return fmt.Errorf("配置文件缺少面板设置")
	}
	for section, hash := range map[string]string{"basic_auth": basicHash, "admin": webHash} {
		fields := make(map[string]json.RawMessage)
		if raw := document[section]; raw != nil {
			if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
				return fmt.Errorf("配置节 %s 格式无效", section)
			}
		}
		fields["username"] = json.RawMessage(`"wpadmin"`)
		fields["password_hash"], _ = json.Marshal(hash)
		document[section], err = json.Marshal(fields)
		if err != nil {
			return err
		}
	}
	updated, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	if err := config.WriteAccountConfig(configPath, updated); err != nil {
		return err
	}
	if err := sqlitefile.CommitOnConn(conn, tx); err != nil {
		if restoreErr := config.WriteAccountConfig(configPath, original); restoreErr != nil {
			return fmt.Errorf("数据库提交失败且无法恢复配置文件，请检查磁盘后重新运行 o password: %w", restoreErr)
		}
		return err
	}
	return nil
}
