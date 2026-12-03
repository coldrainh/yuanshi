package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/rscan"
	"github.com/Autumn-27/artex/internal/rscan/testapp"
)

// 用 rscan 自带靶场跑真正的 xss_scan 扫描路径（含 budget 包装），确认修复后
// 工具链本身仍能产出发现，而不是"压缩/加边界时把功能改坏了"。
func TestXSSScanEngineStillFindsOnFixture(t *testing.T) {
	if testing.Short() {
		t.Skip("-short 跳过靶场端到端")
	}
	t.Setenv("ARTEX_XSS_SCAN_TIMEOUT_SECONDS", "120")
	srv := httptest.NewServer(testapp.New())
	defer srv.Close()

	start := time.Now()
	findings, timedOut, err := runScanWithBudget(context.Background(), rscan.Options{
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
	if len(findings) == 0 {
		t.Fatal("靶场有已知反射型漏洞，bounded scan 却 0 命中 —— 引擎路径被打坏了")
	}
	t.Logf("靶场命中 %d 条，用时 %s", len(findings), time.Since(start).Round(time.Millisecond))
}

// 到点必须"带着已产出的结果停"，并明确标 timedOut，而不是伪装成 0 命中的成功。
func TestXSSScanBudgetTimesOutWithPartial(t *testing.T) {
	t.Setenv("ARTEX_XSS_SCAN_TIMEOUT_SECONDS", "1")
	// 每次请求都慢 300ms 的站点：1s 预算内必然被 deadline 打断。
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/p?q=1">next</a></body></html>`))
	}))
	defer slow.Close()

	findings, timedOut, err := runScanWithBudget(context.Background(), rscan.Options{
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
	_ = findings // 允许为空：被掐断时可能还没确认任何注入点
}

// 父 ctx 被取消（任务暂停/终止）必须如实报错，不能伪装成"跑完了 0 命中"。
func TestXSSScanParentCancelIsError(t *testing.T) {
	t.Setenv("ARTEX_XSS_SCAN_TIMEOUT_SECONDS", "60")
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
