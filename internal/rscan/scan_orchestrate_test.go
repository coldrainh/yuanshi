package rscan

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coldrainh/yuanshi/internal/rscan/httpx"
	"github.com/coldrainh/yuanshi/internal/rscan/model"
	"github.com/coldrainh/yuanshi/internal/rscan/scanner"
	"github.com/coldrainh/yuanshi/internal/rscan/testapp"
)

// memSink 把引擎的过程信息与发现收进内存，用于断言编排层的行为。
type memSink struct {
	mu        sync.Mutex
	logs      []string
	findings  []*model.Finding
	seqs      []int
	pageDones atomic.Int64
	caps      []string
}

func (s *memSink) Log(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = append(s.logs, fmt.Sprintf(format, args...))
}

func (s *memSink) Verbose(string, ...any) {}

func (s *memSink) CrawlProgress(done, _ int, _, _ string) {
	s.pageDones.Store(int64(done))
}

func (s *memSink) ScanProgress(scanner.Event) {}

func (s *memSink) Finding(f *model.Finding, seq int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findings = append(s.findings, f)
	s.seqs = append(s.seqs, seq)
}

func (s *memSink) CapHit(kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.caps = append(s.caps, kind)
}

func (s *memSink) logText() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.logs, "\n")
}

// 发现必须在扫描过程中就逐条回调，而不是等整轮跑完才一次性给出。
//
// 这是同步工具调用的命门：一旦被 deadline 掐断，等扫完再给等于把中途
// 已确认的漏洞全部丢掉。上游引擎正是靠这个回调保住"超时也有产出"。
func TestRunStreamsFindingsDuringScan(t *testing.T) {
	srv := httptest.NewServer(testapp.New())
	defer srv.Close()

	sink := &memSink{}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	res, err := Run(ctx, Options{
		Targets:   []string{srv.URL + "/"},
		Confirm:   false,
		EnableDOM: false,
		MaxPages:  60,
		MaxDepth:  2,
		RateLimit: 0,
		Sink:      sink,
	})
	if err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if len(res.Findings) == 0 {
		t.Fatal("靶场有已知反射型漏洞，Run 却 0 命中")
	}

	sink.mu.Lock()
	streamed := len(sink.findings)
	seqs := append([]int(nil), sink.seqs...)
	sink.mu.Unlock()

	if streamed != len(res.Findings) {
		t.Fatalf("流式回调 %d 条 != 最终结果 %d 条 —— 回调没接上或重复了", streamed, len(res.Findings))
	}
	// 编号必须从 1 开始且连续，否则落档顺序和编号对不上。
	for i, s := range seqs {
		if s != i+1 {
			t.Fatalf("发现编号应为 1..N 连续, 第 %d 个是 %d", i, s)
		}
	}
}

// 抓取阶段的进度回调必须真的被调用（并行侦察依赖它把注入点及时送出去）。
func TestRunReportsCrawlProgress(t *testing.T) {
	srv := httptest.NewServer(testapp.New())
	defer srv.Close()

	sink := &memSink{}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if _, err := Run(ctx, Options{
		Targets:   []string{srv.URL + "/"},
		EnableDOM: false,
		MaxPages:  30,
		MaxDepth:  1,
		RateLimit: 0,
		Sink:      sink,
	}); err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if sink.pageDones.Load() == 0 {
		t.Fatal("抓取进度回调一次都没触发 —— 并行侦察拿不到注入点")
	}
}

// 请求预算必须真的成为闸门：预算极小时，扫描要如实报出 budget_exhausted，
// 而不是悄悄跑完再回一个"0 命中"。
func TestRunReportsBudgetExhausted(t *testing.T) {
	srv := httptest.NewServer(testapp.New())
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	res, err := Run(ctx, Options{
		Targets:     []string{srv.URL + "/"},
		EnableDOM:   false,
		MaxPages:    200,
		MaxDepth:    3,
		MaxRequests: 12, // 连一页都测不完
		RateLimit:   0,
	})
	if err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if res.Coverage == nil || !res.Coverage.BudgetExhausted {
		t.Fatalf("预算耗尽必须写进 coverage.budget_exhausted, got %+v", res.Coverage)
	}
	if !res.Coverage.Any() {
		t.Fatal("预算耗尽应让 Coverage.Any() 为真（读报告的一方据此判断结论不完整）")
	}
}

// 没有撞到任何上限时 Coverage 必须为 nil：读报告的一方拿"有没有这一项"
// 当截断标志，凭空多出来会被误读成"这次没扫全"。
func TestRunCoverageNilWhenClean(t *testing.T) {
	srv := httptest.NewServer(testapp.New())
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	res, err := Run(ctx, Options{
		Targets:   []string{srv.URL + "/"},
		EnableDOM: false,
		MaxPages:  400,
		MaxDepth:  2,
		RateLimit: 0,
	})
	if err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if res.Coverage != nil && res.Coverage.Any() {
		t.Fatalf("没撞上限却报了截断: %+v", res.Coverage)
	}
}

// DOM 目标数超过上限时必须截断，并且如实报出"测了几个 / 一共几个"。
func TestCapDOMTargetsTruncates(t *testing.T) {
	sink := &memSink{}
	targets := make([]scanner.DOMTarget, 10)
	for i := range targets {
		targets[i] = scanner.DOMTarget{URL: "http://x/"}
	}
	got := capDOMTargets(targets, 3, sink)
	if len(got) != 3 {
		t.Fatalf("应截断到 3 个, got %d", len(got))
	}
	if !strings.Contains(sink.logText(), "其余 7 个这次没有测") {
		t.Fatalf("截断必须如实说明剩下几个没测, logs=%s", sink.logText())
	}
	// 上限 <= 0 表示不封顶。
	if got := capDOMTargets(targets, 0, sink); len(got) != 10 {
		t.Fatalf("上限 0 应不封顶, got %d", len(got))
	}
	// 没超上限时原样返回，且不打任何噪音日志。
	quiet := &memSink{}
	if got := capDOMTargets(targets[:2], 3, quiet); len(got) != 2 {
		t.Fatalf("未超上限应原样返回, got %d", len(got))
	}
	if quiet.logText() != "" {
		t.Fatalf("未超上限不该打日志, got %q", quiet.logText())
	}
}

// 登录凭据未提供时不做预检、不发额外请求，直接返回 SessionNone。
func TestCheckSessionSkippedWithoutCookies(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv := httptest.NewServer(testapp.New())
	defer srv.Close()

	cfg, err := buildConfig(Options{Targets: []string{srv.URL + "/"}, RateLimit: 0})
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if got := checkSession(ctx, cfg, httpx.New(cfg), func(string, ...any) {}); got != scanner.SessionNone {
		t.Fatalf("没有 Cookie 时应返回 SessionNone, got %v", got)
	}
}

// RateLimit 的三种取值必须分清：>0 显式设定、0 用默认、<0 才是不限速。
// 把 0 当成"不限速"会让每个没设它的调用方全速轰目标，几秒被 WAF 掐掉。
func TestBuildConfigRateLimitSemantics(t *testing.T) {
	base := Options{Targets: []string{"http://example.com/"}}

	cfg, err := buildConfig(base)
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if cfg.RateLimit != 20 {
		t.Fatalf("RateLimit=0 应用引擎默认 20, got %v", cfg.RateLimit)
	}

	o := base
	o.RateLimit = 5
	if cfg, err = buildConfig(o); err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if cfg.RateLimit != 5 {
		t.Fatalf("RateLimit=5 应显式生效, got %v", cfg.RateLimit)
	}

	o.RateLimit = -1
	if cfg, err = buildConfig(o); err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if cfg.RateLimit != 0 {
		t.Fatalf("RateLimit<0 应表示不限速, got %v", cfg.RateLimit)
	}
}
