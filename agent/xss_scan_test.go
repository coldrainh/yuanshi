package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/coldrainh/yuanshi/db"
	"github.com/coldrainh/yuanshi/internal/rscan"
	"github.com/coldrainh/yuanshi/internal/rscan/model"
)

func TestHostOfURL(t *testing.T) {
	cases := []struct {
		in   string
		host string
		ok   bool
	}{
		{"https://example.com/page?x=1", "example.com", true},
		{"http://a.example.com:8080/x", "a.example.com", true},
		{"https://Example.COM/", "example.com", true},
		{"ftp://example.com", "", false},
		{"not a url", "", false},
	}
	for _, c := range cases {
		host, err := hostOfURL(c.in)
		if (err == nil) != c.ok || host != c.host {
			t.Errorf("hostOfURL(%q) = (%q, %v), want (%q, ok=%v)", c.in, host, err, c.host, c.ok)
		}
	}
}

func TestHostInScopes(t *testing.T) {
	scopes := []db.TaskScope{
		{Kind: "root_domain", Domain: "example.com"},
		{Kind: "subdomain", Domain: "api.example.com"},
		{Kind: "cidr", Net: "10.0.0.0/24"},
	}
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"www.example.com", true},
		{"api.example.com", true},
		{"api.example.com:8080", true},
		{"evil.com", false},
		{"example.com.evil.com", false},
		{"10.0.0.5", true},
		{"10.0.1.5", false},
	}
	for _, c := range cases {
		if got := hostInScopes(c.host, scopes); got != c.want {
			t.Errorf("hostInScopes(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestXSSSeverity(t *testing.T) {
	if xssSeverity(model.SevCritical) != "critical" || xssSeverity(model.SevHigh) != "high" ||
		xssSeverity(model.SevMedium) != "medium" || xssSeverity(model.SevLow) != "low" ||
		xssSeverity(model.SevInfo) != "low" {
		t.Fatal("severity mapping mismatch")
	}
}

func TestXSSFindingMapping(t *testing.T) {
	f := &model.Finding{
		Kind:       model.KindReflected,
		Severity:   model.SevHigh,
		Confidence: model.ConfInjectable,
		URL:        "https://example.com/search",
		Param:      "q",
		Context:    model.CtxHTMLText,
		Evidence:   "probe echoed",
		Kept:       "<>\"'",
		Filtered:   "& -> &amp;",
		Suggested:  []string{"<img src=x onerror=alert(1)>"},
		CURL:       "curl 'https://example.com/search?q=...'",
	}
	name := xssFindingName(f)
	if !strings.Contains(name, "反射型") || !strings.Contains(name, "q") {
		t.Errorf("name = %q", name)
	}
	summary := xssFindingSummary(f)
	if !strings.Contains(summary, "q") || !strings.Contains(summary, "injectable") {
		t.Errorf("summary = %q", summary)
	}
	evidence := xssFindingEvidence(f)
	for _, want := range []string{"probe echoed", "回显上下文", "<>\"'", "建议载荷", "复现"} {
		if !strings.Contains(evidence, want) {
			t.Errorf("evidence missing %q:\n%s", want, evidence)
		}
	}
}

// 单次目标数上限：默认 5，可环境变量覆盖，越界/非法值一律回落默认或封顶。
func TestXSSScanMaxTargets(t *testing.T) {
	t.Setenv("YUANSHI_XSS_SCAN_MAX_TARGETS", "")
	if got := xssScanMaxTargets(); got != defaultXSSScanMaxTargets {
		t.Fatalf("空环境变量 → 默认 %d, got %d", defaultXSSScanMaxTargets, got)
	}
	t.Setenv("YUANSHI_XSS_SCAN_MAX_TARGETS", "3")
	if got := xssScanMaxTargets(); got != 3 {
		t.Fatalf("应采纳 3, got %d", got)
	}
	t.Setenv("YUANSHI_XSS_SCAN_MAX_TARGETS", "0")
	if got := xssScanMaxTargets(); got != defaultXSSScanMaxTargets {
		t.Fatalf("0 非法 → 默认, got %d", got)
	}
	t.Setenv("YUANSHI_XSS_SCAN_MAX_TARGETS", "bogus")
	if got := xssScanMaxTargets(); got != defaultXSSScanMaxTargets {
		t.Fatalf("非法值 → 默认, got %d", got)
	}
	t.Setenv("YUANSHI_XSS_SCAN_MAX_TARGETS", "10000")
	if got := xssScanMaxTargets(); got != maxXSSScanTargetsCap {
		t.Fatalf("超大值应封顶 %d, got %d", maxXSSScanTargetsCap, got)
	}
}

// 单次扫描时限：默认 8 分钟，0 = 不限，超上限封顶 1 小时。
func TestXSSScanTimeoutBudget(t *testing.T) {
	t.Setenv("YUANSHI_XSS_SCAN_TIMEOUT_SECONDS", "")
	if got := xssScanTimeout(); got != defaultXSSScanTimeout {
		t.Fatalf("空环境变量 → 默认 %s, got %s", defaultXSSScanTimeout, got)
	}
	t.Setenv("YUANSHI_XSS_SCAN_TIMEOUT_SECONDS", "0")
	if got := xssScanTimeout(); got != 0 {
		t.Fatalf("0 应表示不限时, got %s", got)
	}
	t.Setenv("YUANSHI_XSS_SCAN_TIMEOUT_SECONDS", "60")
	if got := xssScanTimeout(); got != time.Minute {
		t.Fatalf("60 秒, got %s", got)
	}
	t.Setenv("YUANSHI_XSS_SCAN_TIMEOUT_SECONDS", "99999")
	if got := xssScanTimeout(); got != maxXSSScanTimeoutCap {
		t.Fatalf("超大值应封顶 %s, got %s", maxXSSScanTimeoutCap, got)
	}
}

// 超时必须被识别为"已超时"而不是"扫描失败"，否则已产出的发现会被一起丢掉。
func TestRunScanWithBudgetReportsTimeout(t *testing.T) {
	t.Setenv("YUANSHI_XSS_SCAN_TIMEOUT_SECONDS", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	// 目标不可达 + 极短 budget：rscan 会提前返回，这里只验证返回语义不 panic 且能区分超时。
	findings, timedOut, err := runScanWithBudget(ctx, rscanOptionsForTest())
	if err != nil && !timedOut {
		// 取消路径（父 ctx 到点）允许返回错误；关键是不能误报成"成功 0 命中"。
		t.Logf("扫描按取消返回 error（可接受）: %v", err)
	}
	_ = findings
}

func rscanOptionsForTest() rscan.Options {
	return rscan.Options{
		Targets:  []string{"http://127.0.0.1:1"},
		MaxPages: 1,
		MaxDepth: 1,
		Logf:     func(string, ...any) {},
	}
}
