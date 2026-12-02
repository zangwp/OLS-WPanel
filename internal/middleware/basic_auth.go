package middleware

import (
	"log"
	"net/http"

	"github.com/zangwp/OLS-WPanel/internal/config"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

type BasicAuthChecker struct {
	RecordAttempt func(ip string, attemptType string) error
	IsBanned      func(ip string) (bool, error)
}

func BasicAuth(checker *BasicAuthChecker) gin.HandlerFunc {
	return func(c *gin.Context) {
		ip := c.ClientIP()

		if checker.IsBanned != nil {
			banned, err := checker.IsBanned(ip)
			if err != nil {
				log.Printf("查询面板访问封禁状态失败 ip=%s: %v", ip, err)
				c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{
					"success": false,
					"message": "面板暂时无法确认访问权限，请稍后重试",
				})
				return
			}
			if banned {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"success": false,
					"message": "IP已被临时封禁，请稍后再试",
				})
				return
			}
		}

		user, pass, ok := c.Request.BasicAuth()
		if !ok {
			c.Header("WWW-Authenticate", `Basic realm="`+config.ProductName+` Authentication"`)
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		cfg := config.AppConfig
		if cfg == nil {
			c.Header("WWW-Authenticate", `Basic realm="`+config.ProductName+` Authentication"`)
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		credentials := cfg.BasicAuthCredentials()
		if user != credentials.Username ||
			bcrypt.CompareHashAndPassword([]byte(credentials.PasswordHash), []byte(pass)) != nil {
			if checker.RecordAttempt != nil {
				if err := checker.RecordAttempt(ip, "basic_auth"); err != nil {
					log.Printf("记录面板访问失败次数出错: %v", err)
					c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"success": false, "message": "面板暂时无法确认访问权限，请稍后重试"})
					return
				}
			}
			c.Header("WWW-Authenticate", `Basic realm="`+config.ProductName+` Authentication"`)
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		c.Set("authenticated_user", user)
		c.Next()
	}
}
