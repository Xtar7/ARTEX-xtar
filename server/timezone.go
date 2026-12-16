package server

import (
	"os"
	"strings"
	"sync"
	"time"

	// 内嵌 IANA 时区库：slim 镜像和 Windows 都可能没有 zoneinfo，
	// 不内嵌的话 LoadLocation 会失败并静默退回进程本地时区（容器里通常是 UTC）。
	_ "time/tzdata"
)

// defaultAppTimezone 与前端文案一致（execution-schedule.tsx：默认 Asia/Shanghai）。
const defaultAppTimezone = "Asia/Shanghai"

var (
	appLocationOnce sync.Once
	appLocation     = time.Local
)

// AppLocation 返回解释「不带时区的本地时间」所用的时区。
// 解析顺序 ARTEX_TZ → TZ → Asia/Shanghai；都不可用时退回 time.Local。
//
// 运行时段、日期边界都按这个时区解释：容器默认 UTC 时，
// 用户填的「16:00」不再被当成 UTC 16:00。
func AppLocation() *time.Location {
	appLocationOnce.Do(func() {
		for _, name := range []string{os.Getenv("ARTEX_TZ"), os.Getenv("TZ"), defaultAppTimezone} {
			name = strings.TrimSpace(name)
			if name == "" || name == "Local" {
				continue
			}
			loc, err := time.LoadLocation(name)
			if err != nil {
				continue
			}
			appLocation = loc
			return
		}
	})
	return appLocation
}
