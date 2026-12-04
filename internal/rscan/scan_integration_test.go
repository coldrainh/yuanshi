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

// TestScanAgainstFixture 用 rscan 自带的完整靶场做端到端验证：从首页爬取，
// 断言能检出全部已知反射型漏洞、不误报安全端点、且不触碰破坏性端点。
func TestScanAgainstFixture(t *testing.T) {
	if testing.Short() {
		t.Skip("skip fixture integration test in -short mode")
	}
	app := testapp.New()
	srv := httptest.NewServer(app)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	findings, err := Scan(ctx, Options{
		Targets:      []string{srv.URL + "/"},
		Confirm:      false, // 只发无害探针，验证侦察阶段的检出能力
		EnableDOM:    false,
		EnableStored: false,
		TestCombo:    false,
		MaxPages:     120,
		MaxDepth:     2,
		RateLimit:    0,
	})
	if err != nil {
		t.Fatalf("Scan 失败: %v", err)
	}
	t.Logf("引擎共产出 %d 条 finding", len(findings))

	// 1) 检出能力：Expected() 的每条已知反射型漏洞都应命中。
	type hit struct{ path, param string }
	reflected := map[hit]bool{}
	for _, f := range findings {
		if f.Kind == model.KindReflected {
			reflected[hit{f.URL, f.Param}] = true
		}
	}
	var missed []string
	for _, v := range testapp.Expected() {
		found := false
		for h := range reflected {
			if strings.Contains(h.path, v.Path) && h.param == v.Param {
				found = true
				break
			}
		}
		if found {
			t.Logf("✓ 检出 %-18s param=%-5s — %s", v.Path, v.Param, v.Comment)
		} else {
			missed = append(missed, v.Path)
			t.Errorf("✗ 未检出 %-18s param=%-5s — %s", v.Path, v.Param, v.Comment)
		}
	}

	// 2) 防误报：SafePaths() 上的任何 finding 都算误报。
	safe := testapp.SafePaths()
	for _, f := range findings {
		for _, p := range safe {
			if strings.Contains(f.URL, p) {
				t.Errorf("误报：安全端点 %s 上报了 %s（param=%s, ctx=%s）", p, f.Kind, f.Param, f.Context)
			}
		}
	}

	// 3) 破坏性端点防护：扫描器不得触碰 /logout、/account/delete 等。
	if n := app.DangerousHits(); n != 0 {
		t.Errorf("扫描器触碰了破坏性端点 %d 次，作用域闸门失效", n)
	} else {
		t.Log("✓ 未触碰任何破坏性端点")
	}

	if len(missed) > 0 {
		t.Fatalf("漏报 %d 条: %s", len(missed), strings.Join(missed, ", "))
	}
}
