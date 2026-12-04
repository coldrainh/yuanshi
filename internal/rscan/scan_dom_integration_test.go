//go:build domintegration

// 本测试需要无头浏览器（chromedp 自动探测 Chrome）并运行约 5 分钟，
// 故默认不编译。显式运行：
//
//	go test ./internal/rscan/ -tags domintegration -run TestScanDOMAgainstFixture -count=1 -v
package rscan

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coldrainh/yuanshi/internal/rscan/model"
	"github.com/coldrainh/yuanshi/internal/rscan/testapp"
)

// TestScanDOMAgainstFixture 用靶场验证 DOM 型污点追踪：6 类输入源 × 各 sink
// 的用例应被检出，而做了来源/原型防护的对照端点不应误报。
func TestScanDOMAgainstFixture(t *testing.T) {
	app := testapp.New()
	srv := httptest.NewServer(app)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()

	findings, err := Scan(ctx, Options{
		Targets:      []string{srv.URL + "/"},
		Confirm:      true, // DOM 确认执行 + 反射型载荷验证
		EnableDOM:    true,
		EnableStored: false,
		TestCombo:    false,
		MaxPages:     120,
		MaxDepth:     2,
		RateLimit:    0,
	})
	if err != nil {
		t.Fatalf("Scan 失败: %v", err)
	}

	dom := map[string]bool{}
	var confirmed int
	for _, f := range findings {
		if f.Kind == model.KindDOM || f.DOMSink != "" {
			dom[f.URL] = true
			if f.Confidence == model.ConfConfirmed {
				confirmed++
			}
		}
	}
	t.Logf("DOM finding %d 条，其中浏览器确认执行 %d 条", len(dom), confirmed)

	var missed []string
	for _, c := range testapp.DOMCases() {
		found := false
		for u := range dom {
			if strings.Contains(u, c.Path) {
				found = true
				break
			}
		}
		if found {
			t.Logf("✓ DOM 检出 %-24s %-22s → %s", c.Path, c.Source, c.Sink)
		} else {
			missed = append(missed, c.Path)
			t.Errorf("✗ DOM 未检出 %-24s %-22s → %s", c.Path, c.Source, c.Sink)
		}
	}

	// 防护正确的对照端点不应误报。
	for _, f := range findings {
		for _, p := range testapp.SafePaths() {
			if strings.Contains(f.URL, p) {
				t.Errorf("误报：安全端点 %s 上报了 %s（param=%s, sink=%s）", p, f.Kind, f.Param, f.DOMSink)
			}
		}
	}

	if len(missed) > 0 {
		t.Fatalf("DOM 漏报 %d 条: %s", len(missed), strings.Join(missed, ", "))
	}
}
