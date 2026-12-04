package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coldrainh/yuanshi/internal/rscan"
	"github.com/coldrainh/yuanshi/internal/rscan/testapp"
)

// 用 rscan 自带靶场跑真正的 xss_scan 扫描路径（含 budget 包装），确认修复后
// 工具链本身仍能产出发现，而不是"压缩/加边界时把功能改坏了"。
func TestXSSScanEngineStillFindsOnFixture(t *testing.T) {
	if testing.Short() {
		t.Skip("-short 跳过靶场端到端")
	}
	t.Setenv("YUANSHI_XSS_SCAN_TIMEOUT_SECONDS", "120")
	srv := httptest.NewServer(testapp.New())
	defer srv.Close()

	start := time.Now()
	res, timedOut, err := runScanWithBudget(context.Background(), rscan.Options{
		Targets:   []string{srv.URL + "/"},
		Confirm:   false,
		EnableDOM: false,
		MaxPages:  40,
		MaxDepth:  1,
		Logf:      func(string, ...any) {},
	})
	if err != nil {
		t.Fatalf("扫描报错: %v", err)
	}
	if timedOut {
		t.Fatal("120s budget 下不应超时")
	}
	if res == nil || len(res.Findings) == 0 {
		t.Fatal("靶场有已知反射型漏洞，bounded scan 却 0 命中 —— 引擎路径被打坏了")
	}
	t.Logf("靶场命中 %d 条，用时 %s", len(res.Findings), time.Since(start).Round(time.Millisecond))
}

// 到点必须"带着已产出的结果停"，并明确标 timedOut，而不是伪装成 0 命中的成功。
func TestXSSScanBudgetTimesOutWithPartial(t *testing.T) {
	t.Setenv("YUANSHI_XSS_SCAN_TIMEOUT_SECONDS", "1")
	// 每次请求都慢 300ms 的站点：1s 预算内必然被 deadline 打断。
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/p?q=1">next</a></body></html>`))
	}))
	defer slow.Close()

	res, timedOut, err := runScanWithBudget(context.Background(), rscan.Options{
		Targets:   []string{slow.URL + "/"},
		EnableDOM: false,
		MaxPages:  50,
		MaxDepth:  2,
		Logf:      func(string, ...any) {},
	})
	if err != nil {
		t.Fatalf("超时不应变成 error（会丢掉已产出的发现）: %v", err)
	}
	if !timedOut {
		t.Fatal("1s 预算 + 慢站点，应判定为超时")
	}
	_ = res // 允许为空：被掐断时可能还没确认任何注入点
}

// 父 ctx 被取消（任务暂停/终止）必须如实报错，不能伪装成"跑完了 0 命中"。
func TestXSSScanParentCancelIsError(t *testing.T) {
	t.Setenv("YUANSHI_XSS_SCAN_TIMEOUT_SECONDS", "60")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := runScanWithBudget(ctx, rscan.Options{
		Targets:   []string{"http://127.0.0.1:1"},
		EnableDOM: false,
		MaxPages:  1,
		MaxDepth:  1,
		Logf:      func(string, ...any) {},
	})
	if err == nil {
		t.Fatal("父 ctx 已取消时应返回 error")
	}
}

// 请求预算必须按 deadline 与限速反推：否则引擎默认的六万预算 + 二十每秒
// 远超同步调用的时限，扫描永远死在抓取阶段，表现就是稳定的 0 命中。
func TestXSSScanBudgetScalesWithDeadline(t *testing.T) {
	// 8 分钟 @ 8/s × 0.7 ≈ 2688
	if got := xssScanBudget(8*time.Minute, 8); got < 2000 || got > 3500 {
		t.Fatalf("8min@8/s 预算应在 2000~3500 之间, got %d", got)
	}
	// 预算必须随 deadline 单调增长。
	short := xssScanBudget(1*time.Minute, 8)
	long := xssScanBudget(10*time.Minute, 8)
	if long <= short {
		t.Fatalf("预算应随 deadline 增长: 1min=%d, 10min=%d", short, long)
	}
	// 极短 deadline 也要给到下限，否则连一个有参数的页面都测不完。
	if got := xssScanBudget(5*time.Second, 8); got != xssScanMinBudget {
		t.Fatalf("极短 deadline 应回落下限 %d, got %d", xssScanMinBudget, got)
	}
	// 超长 deadline + 高速率要封顶，防止写成天文数字。
	if got := xssScanBudget(time.Hour, 100); got != xssScanMaxBudget {
		t.Fatalf("超长 deadline + 高速率应封顶 %d, got %d", xssScanMaxBudget, got)
	}
	// 不限时（0）交给引擎默认。
	if got := xssScanBudget(0, 8); got != 0 {
		t.Fatalf("不限时应返回 0（用引擎默认）, got %d", got)
	}
}

// 默认限速必须低于引擎的 20/s：同步调用要在有限时间里把三阶段都跑完。
func TestXSSScanRateDefault(t *testing.T) {
	t.Setenv("YUANSHI_XSS_SCAN_RATE", "")
	if got := xssScanRate(); got != defaultXSSScanRate {
		t.Fatalf("默认限速应为 %v, got %v", defaultXSSScanRate, got)
	}
	if defaultXSSScanRate >= 20 {
		t.Fatal("默认限速不应达到引擎默认的 20/s —— 那会让同步调用在抓取阶段耗光时间")
	}
	t.Setenv("YUANSHI_XSS_SCAN_RATE", "0")
	if got := xssScanRate(); got != 0 {
		t.Fatalf("0 应表示不限速, got %v", got)
	}
	t.Setenv("YUANSHI_XSS_SCAN_RATE", "bogus")
	if got := xssScanRate(); got != defaultXSSScanRate {
		t.Fatalf("非法值应回落默认, got %v", got)
	}
}

// DOM 页数上限必须随 deadline 缩放，且系数按实测（6 秒/目标）而不是拍脑袋：
// 估小的代价是 DOM 一路跑到 deadline、整轮被标成 interrupted，比估大严重得多。
func TestDOMCapScalesWithDeadline(t *testing.T) {
	if got := defaultDOMCapFor(0); got != 0 {
		t.Fatalf("不限时应返回 0（不封顶）, got %d", got)
	}
	short := defaultDOMCapFor(2 * time.Minute)
	long := defaultDOMCapFor(20 * time.Minute)
	if long <= short {
		t.Fatalf("DOM 上限应随 deadline 增长: 2min=%d, 20min=%d", short, long)
	}
	if got := defaultDOMCapFor(10 * time.Second); got != 12 {
		t.Fatalf("极短 deadline 应回落下限 12, got %d", got)
	}
	if got := defaultDOMCapFor(10 * time.Hour); got != 400 {
		t.Fatalf("超长 deadline 应封顶 400, got %d", got)
	}
	// 8 分钟默认预算下放行的目标数必须能在预算内跑完（实测 6 秒/目标）。
	if got := defaultDOMCapFor(8 * time.Minute); got > 60 {
		t.Fatalf("8 分钟预算放行了 %d 个 DOM 目标，实测跑不完（约 6 秒/个）", got)
	}
}
