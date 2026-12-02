package executor

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/models"
)

// Background rebuilds also run from callers that already own the maintenance
// slot. Serialize rendering separately so those callers need not claim it twice.
var vhostWriters sync.Map // site ID -> completion channel, removed on release

func lockSiteVHostWrite(id int) func() {
	done := make(chan struct{})
	for {
		existing, busy := vhostWriters.LoadOrStore(id, done)
		if !busy {
			return func() {
				vhostWriters.Delete(id)
				close(done)
			}
		}
		<-existing.(chan struct{})
	}
}

// All settings used for rendering must come from the same site operation, even
// when a queue payload was created before another operation finished.
func lockSiteVHostSettings(snapshot *models.Website, operation string) (*models.Website, func(), error) {
	site, release, err := lockCurrentVHostSite(snapshot, operation)
	if err != nil {
		return nil, nil, err
	}
	if err := checkEditableVHostSite(site); err != nil {
		release()
		return nil, nil, err
	}
	return site, release, nil
}

func lockCurrentVHostSite(snapshot *models.Website, operation string) (*models.Website, func(), error) {
	if snapshot == nil || snapshot.ID <= 0 {
		return nil, nil, errors.New("网站不存在")
	}
	id := snapshot.ID
	if !TryAcquireSiteOpLock(id, operation) {
		return nil, nil, ErrVHostSiteBusy
	}
	unlockWriter := lockSiteVHostWrite(id)
	release := func() {
		unlockWriter()
		ReleaseSiteOpLock(id)
	}
	site, err := database.WebsiteByID(context.Background(), database.GetDB(), id)
	if err != nil {
		release()
		return nil, nil, err
	}
	return site, release, nil
}

var ErrVHostSiteBusy = errors.New("该网站正在执行其它维护操作，请稍后重试")

func checkEditableVHostSite(site *models.Website) error {
	switch site.Status {
	case models.StatusPaused:
		return errors.New("网站已暂停，请先启用网站再修改此设置")
	case models.StatusMigrated:
		return errors.New("网站已迁移，请先恢复网站再修改此设置")
	case models.StatusDeleting:
		return errors.New("网站正在删除，无法修改此设置")
	}
	locked, err := SiteMigrationLocked(context.Background(), site.ID, site.Domain)
	if err != nil {
		return err
	}
	if locked {
		return errors.New("网站正在搬家迁移中")
	}
	return loadVHostSettings(site)
}

func loadVHostSettings(site *models.Website) error {
	if site.PHPVersion == "" {
		site.PHPVersion = "8.3" // Legacy sites used 8.3 before per-site selection.
	}
	if site.CDNRealIPEnabled {
		groups, err := GetWebsiteCDNRealIPGroups(site.ID)
		if err != nil {
			return fmt.Errorf("读取网站 CDN 配置组失败: %w", err)
		}
		site.CDNRealIPGroups = groups
	}
	return nil
}
