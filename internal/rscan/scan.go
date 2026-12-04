// Package rscan 是对 r1s1226/rscan XSS 检测引擎的移植与再封装。
//
// 它保留了 rscan 的检测核心——无损探针、反射型 HTML 上下文分析、DOM 型
// 运行时污点追踪、客户端模板注入、按上下文/sink 的载荷建议与无头浏览器
// 执行确认——同时裁剪掉与 ARTEX 已有能力重复的部分（被动资产收集、报告
// 渲染、Web UI、独立命令行），作为 ARTEX 的内置 XSS 扫描引擎，由 xss_scan
// 工具驱动。
//
// 编排（本文件）对齐上游 internal/engine：边爬边测、逐条回调、DOM 目标封顶、
// 覆盖度与诊断账目、登录态预检、参数试探。上游那套编排是整轮扫描的骨架，
// 缺了它检测核心再准也跑不出结果——实测表现是"爬取吃光预算、DOM 一轮没跑、
// 最后回一个 0 命中的空结果"。
package rscan

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/coldrainh/yuanshi/internal/rscan/config"
	"github.com/coldrainh/yuanshi/internal/rscan/crawler"
	"github.com/coldrainh/yuanshi/internal/rscan/httpx"
	"github.com/coldrainh/yuanshi/internal/rscan/model"
	"github.com/coldrainh/yuanshi/internal/rscan/report"
	"github.com/coldrainh/yuanshi/internal/rscan/scanner"
	"github.com/coldrainh/yuanshi/internal/rscan/verify"
)

// Options 是一次 XSS 扫描的配置，由 xss_scan 工具从 agent 参数构造。
type Options struct {
	Targets      []string          // 起始 URL，必填
	AllowHosts   []string          // 额外允许触达的主机，支持 *.example.com 通配
	AllowSubdoms bool              // 是否允许目标域的子域
	Confirm      bool              // 是否发送攻击载荷并用无头浏览器确认（默认只发无害探针）
	EnableDOM    bool              // 是否做 DOM 型运行时污点检测（需要无头浏览器）
	EnableStored bool              // 是否做存储型两阶段检测
	TestCombo    bool              // 是否做多参数组合检测
	TestHeaders  bool              // 是否把 Referer/UA 等请求头也当注入点
	TestPath     bool              // 是否把 URL 路径段也当注入点
	MaxDepth     int               // 最大爬取深度，<=0 用默认
	MaxPages     int               // 最大页面数，<=0 用默认
	MaxRequests  int               // 全局请求预算，<=0 用默认
	Concurrency  int               // 并发 worker，<=0 用默认
	RateLimit    float64           // 每秒请求上限；>0 生效，0 用默认（20），<0 表示不限速
	Headers      map[string]string // 附加请求头，如 Authorization
	Cookies      string            // 原始 Cookie 头
	BrowserPath  string            // Chrome/Edge 可执行文件路径，空则自动探测
	BrowserPool  int               // 浏览器标签页并发数，<=0 用默认
	SkipParams   []string          // 不注入的参数名（覆盖默认黑名单）

	// MaxPagesPerHost 限制单个主机最多抓多少页，0 表示不限。
	// 多目标同批扫描时这道闸门是必须的：其中一个内容站能把全局页数额度吃光。
	MaxPagesPerHost int

	// Sequential 为真时抓取全部结束后才开始检测，不与抓取并行。
	Sequential bool
	// ParallelDOM 为真时抓取期间就对已抓完的页面提前做 DOM 检测。
	ParallelDOM bool
	// DOMPageCap 限制 DOM 检测最多测多少个页面，0 表示不限。
	//
	// DOM 这一轮按"页面 + 带参端点"算规模，大站能到几千个目标，每个都要
	// 用浏览器打开并跑完污点追踪——那是几个小时。同步工具调用必须能封顶。
	DOMPageCap int
	// ParamFuzz 为真时把脚本里挖到的参数名拿到已知端点上试一遍。
	ParamFuzz bool
	// BlindURL 非空时投放盲打载荷并以它作为回调地址。
	BlindURL string
	// NoRender 为真时不用浏览器渲染页面（只影响抓取，不影响 DOM 检测）。
	NoRender bool
	// NoFingerprint 为真时跳过技术识别与已知入口探测。
	NoFingerprint bool
	// Caps 是五个可调的固定上限，全 0 = 全部默认。
	Caps crawler.CapOptions

	// Sink 接收过程信息与逐条发现，可为 nil（全部丢弃）。
	Sink Sink
	// Logf 是 Sink 为 nil 时的日志出口，可为 nil。
	Logf func(format string, args ...any)
}

// Sink 接收引擎跑出来的一切。命令行把它们打到终端，工具层转成日志与发现登记，
// 测试里可以收进内存。引擎本身不碰任何输出设备，也不写文件。
type Sink interface {
	// Log 是面向使用者的过程信息。
	Log(format string, args ...any)
	// Verbose 是只在排查问题时才需要看的细节。
	Verbose(format string, args ...any)
	// CrawlProgress 每抓完一个页面回调一次。
	CrawlProgress(done, queued int, url, note string)
	// ScanProgress 每测完一个注入点回调一次。
	ScanProgress(ev scanner.Event)
	// Finding 在发现一个问题时立刻回调，seq 是从 1 开始的统一编号。
	//
	// 立刻回调而不是等扫完再一起给，是因为一次扫描动辄几十分钟：
	// 中途被打断、被封禁或者断电，已经查到的东西不能跟着没了。
	Finding(f *model.Finding, seq int)
}

// CapNotifier 是 Sink 可以选择实现的扩展：某道上限第一次撞顶时收到一次通知。
type CapNotifier interface {
	CapHit(kind string)
}

// ScanStats 是一次扫描的计数（scanner.Stats 里有 atomic，不能按值搬出去）。
type ScanStats struct {
	PointsTested   int64 `json:"points_tested"`
	PointsReflect  int64 `json:"points_reflected"`
	PointsProtect  int64 `json:"points_protected"`
	PointsPartial  int64 `json:"points_partial"`
	PayloadsSent   int64 `json:"payloads_sent"`
	BrowserChecks  int64 `json:"browser_checks"`
	BrowserConfirm int64 `json:"browser_confirmed"`
	Blocked        int64 `json:"blocked"`
	Escalations    int64 `json:"escalations"`
	Requests       int64 `json:"requests"`
	Pages          int   `json:"pages"`
	Endpoints      int   `json:"endpoints"`
	InjectionPoint int   `json:"injection_points"`
}

// Result 是一次扫描的产出。
type Result struct {
	Findings []*model.Finding
	// Pages 是抓到的页面地址；Points 是登记的全部注入点。
	Pages  []string
	Points []*model.InjectionPoint
	// Interrupted 为真表示扫描被中断，结果只覆盖已完成的部分。
	Interrupted bool
	// Coverage 记录这次扫描被哪些上限截断了；没有被截断时为空。
	Coverage *report.Coverage
	// Diagnostics 是抓取账目：入口落点、抓取健康度、发现的地址为什么没抓、渲染账。
	Diagnostics *report.Diagnostics
	// PartialPoints 是有回显但探针未完整回显、判不准的注入点数。
	PartialPoints int64
	// Outliers 是转义方式异常、值得人工过一眼的回显。
	Outliers []scanner.EscapeOutlier
	// Gadgets 是页面所用前端库命中的已知可利用构造。
	Gadgets []scanner.MatchedGadget
	// Session 是登录凭据的实际状况。
	Session scanner.SessionState
	// MessageLeads 是不检查来源、又能落到危险接收点的 message 处理器。
	MessageLeads map[string][]crawler.MessageHandler
	// GadgetReads 是"读了从没被赋值的属性、而它流向危险接收点"的位置（只在主机可被原型污染时给出）。
	GadgetReads map[string][]crawler.GadgetRead
	// BlockedHosts 是因持续拦截被放弃的主机。
	BlockedHosts []string
	// BlindTable 是盲打投放的对照表，没投放时为空。
	BlindTable string
	// Techs 是识别到的技术及判定依据。
	Techs map[string]string
	// BrowserOK 表示无头浏览器起来了；为假时 DOM 检测与执行确认都不可用。
	BrowserOK bool
	// DOMTargets / DOMTested 是 DOM 这一轮的规模与实际上限截断情况。
	DOMTargets int
	DOMTested  int
	Stats      ScanStats
}

// Scan 运行一次完整 XSS 扫描并返回发现的漏洞。
//
// ctx 被取消时会尽快停下并返回已产出的结果（而不是丢弃）。默认只发无害
// 探针，Confirm 为 true 时才发送攻击载荷并在无头浏览器里确认执行。
func Scan(ctx context.Context, o Options) ([]*model.Finding, error) {
	res, err := Run(ctx, o)
	if err != nil {
		return nil, err
	}
	return res.Findings, nil
}

// Run 执行一次完整扫描并返回结构化结果。
func Run(ctx context.Context, o Options) (*Result, error) {
	started := time.Now()

	logf, verbosef := o.Logf, o.Logf
	if o.Sink != nil {
		logf, verbosef = o.Sink.Log, o.Sink.Verbose
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if verbosef == nil {
		verbosef = func(string, ...any) {}
	}
	sink := o.Sink
	if sink == nil {
		sink = nopSink{logf: logf}
	}

	cfg, err := buildConfig(o)
	if err != nil {
		return nil, err
	}
	cli := httpx.New(cfg)
	cli.MarkAuthoritative(cfg.SeedURLs...)
	cli.MarkAuthoritative(cfg.Targets...)

	// ---- 登录凭据先验一次 ----
	// 放在最前面，是因为凭据坏掉的代价太大：使用者以为自己在扫登录后的区域，
	// 实际扫的还是公开页面，而公开页面早被几千个人扫过了。
	sessionState := checkSession(ctx, cfg, cli, logf)

	// ---- 浏览器 ----
	// 要在抓取之前就绪：前端渲染的站点得靠它才爬得动。
	var ver scanner.Verifier
	var renderer crawler.Renderer
	var browser *verify.Browser
	browserOK := false
	if (cfg.VerifyExec || cfg.EnableDOM) && ctx.Err() == nil {
		logf("正在启动无头浏览器...")
		br, err := verify.NewBrowser(ctx, cfg)
		if err != nil {
			logf("警告: 无头浏览器启动失败: %v", err)
			logf("      将跳过浏览器验证，DOM 型检测不可用；前端渲染的站点也会爬不动。")
		} else {
			browser, browserOK = br, true
			br.Log = verbosef
			defer br.Close()
			ver = br
			if !o.NoRender {
				renderer = browserRenderer{br: br}
			}
		}
	}

	// ---- 爬虫 ----
	cw := crawler.New(cfg, cli)
	cw.Log = verbosef
	cw.Progress = sink.CrawlProgress
	cw.Renderer = renderer
	cw.NoFingerprint = o.NoFingerprint
	if o.MaxPagesPerHost > 0 {
		cw.MaxPagesPerHost = o.MaxPagesPerHost
	}
	if !o.Caps.IsZero() {
		if err := o.Caps.Validate(); err != nil {
			return nil, err
		}
		for _, n := range cw.SetCaps(o.Caps) {
			logf("注意: %s", n)
		}
	}

	// 各道上限第一次撞顶时立刻提示，不必等几个小时后的结尾汇总。
	watchDone := make(chan struct{})
	crawlDone := make(chan struct{})
	watchExited := make(chan struct{})
	go func() {
		defer close(watchExited)
		watchCaps(ctx, watchDone, crawlDone, cfg, cw, cli, sink)
	}()
	defer func() {
		close(watchDone)
		<-watchExited
	}()

	sc := scanner.New(cfg, cli, ver)
	sc.Log = logf
	sc.Verbose = verbosef
	sc.Progress = sink.ScanProgress

	// 发现回调串行执行并统一编号：检测是并发的，不串行编号会跳着走。
	seq := newCounter()
	sc.OnFinding = func(fd *model.Finding, _ int) {
		sink.Finding(fd, seq.next())
	}

	// ---- 抓取与侦察并行 ----
	// 抓一个大站点要几分钟到几十分钟。等全部抓完再开测，这段时间里一条结果
	// 都看不到，中途被掐断更是什么都没留下。所以注入点一被发现就推给侦察协程。
	//
	// Confirm 模式不走这条路：那个模式会真的发攻击载荷，和抓取交织在一起，
	// 出了问题很难判断是哪一步惹的。
	streaming := !o.Sequential && !o.Confirm
	stream := startReconStream(ctx, cw, sc, streaming)
	if streaming {
		logf("正在抓取站点，同时侦察已发现的注入点（只发无害探针）...")
	} else {
		logf("正在抓取站点...")
	}

	// ---- 并行 DOM ----
	dom := startParallelDOM(ctx, o, cfg, ver, browser, sc, cw, sink)
	defer func() {
		if dom != nil {
			dom.Stop()
		}
	}()

	crawlErr := cw.Run(ctx)
	close(crawlDone)
	if dom != nil {
		dom.CrawlEnded()
	}
	stream.wait()
	if crawlErr != nil && ctx.Err() == nil {
		return nil, fmt.Errorf("抓取失败: %w", crawlErr)
	}

	points := cw.Points()
	pages := cw.Pages()
	if techs := cw.Techs(); len(techs) > 0 {
		names := make([]string, 0, len(techs))
		for t := range techs {
			names = append(names, t)
		}
		sort.Strings(names)
		logf("识别到的技术: %s", strings.Join(names, ", "))
	}
	logf("发现 %d 个页面，%d 个端点，%d 个注入点", len(pages), cw.Endpoints(), len(points))
	reportCaps(cfg, cw, sink)
	diag := collectDiagnostics(cfg, cw)
	reportLedger(diag, len(pages), sink)

	// ---- 参数试探 ----
	// 爬虫只能发现页面上写出来的参数；很多参数只在前端脚本拼 URL 时出现过一次。
	var fuzzExtra []*model.InjectionPoint
	if o.ParamFuzz && ctx.Err() == nil {
		pool := scanner.ParamPool(cw.ScriptParams(), points, 120)
		eps := scanner.EndpointsForFuzz(pages, points)
		if len(pool) > 0 && len(eps) > 0 {
			logf("正在试探候选参数: %d 个名字 x %d 个端点...", len(pool), len(eps))
			if extra := sc.DiscoverParams(ctx, eps, pool); len(extra) > 0 {
				logf("参数试探发现 %d 个有回显的新参数", len(extra))
				fuzzExtra = extra
				points = append(points, extra...)
			}
		}
	}

	// ---- 反射型 ----
	if ctx.Err() == nil {
		switch {
		case o.Confirm:
			logf("正在验证反射型 XSS（会发送攻击载荷）...")
			sc.Mode = scanner.ModeConfirm
			sc.ScanReflected(ctx, points)
		case streaming:
			// 抓取阶段发现的注入点已经边爬边测完了，这里只补参数试探新造出来的。
			if len(fuzzExtra) > 0 {
				logf("正在侦察参数试探新发现的 %d 个注入点...", len(fuzzExtra))
				sc.ScanRecon(ctx, fuzzExtra)
			}
		default:
			logf("正在侦察注入点，共 %d 个参数（只发无害探针）...", len(points))
			sc.ScanRecon(ctx, points)
		}
	}

	// ---- 盲打投放 ----
	var blindTable string
	if o.BlindURL != "" && ctx.Err() == nil {
		logf("正在投放盲打载荷（回调 %s）...", o.BlindURL)
		if plants := sc.ScanBlind(ctx, points, o.BlindURL); len(plants) > 0 {
			blindTable = scanner.BlindTable(plants, o.BlindURL)
			logf("已投放 %d 条，对照表已落档。回调可能几分钟到几天后才到。", len(plants))
		} else {
			logf("没有可投放的位置")
		}
	}

	// ---- 存储型 ----
	if cfg.EnableStored && ctx.Err() == nil {
		logf("正在检测存储型 XSS...")
		sc.ScanStored(ctx, points, pages)
	}

	// ---- 多参数组合 ----
	// 放在逐参数侦察之后：那一轮已经判定了每个参数单独能不能利用，
	// 这一轮只报"非组合不可"的，避免和前面重复。
	if cfg.TestCombo && ctx.Err() == nil {
		sc.ScanMultiParam(ctx, points)
	}

	// ---- DOM 型 ----
	dom.Quiesce()

	domRan := false
	domTargets, domTested := 0, 0
	if cfg.EnableDOM && ver != nil && ctx.Err() == nil {
		domRan = true
		targets := scanner.BuildDOMTargets(pages, points, cw.ScriptParams(), cw.MessageHandlers())
		domTargets = len(targets)
		targets = capDOMTargets(targets, o.DOMPageCap, sink)
		domTested = len(targets)
		if dom == nil {
			logf("正在检测 DOM 型 XSS，共 %d 个页面...", len(targets))
			sc.ScanDOM(ctx, targets)
		} else {
			scanDOMFinal(ctx, sc, dom, targets, sink)
		}
	} else if cfg.EnableDOM && ver == nil {
		logf("DOM 型检测已跳过：无头浏览器不可用，这一轮一条都没测。")
	}

	// 出报告之前，提前检测的协程必须已经全部退出：它们不能还在登记发现。
	dom.Stop()

	interrupted := ctx.Err() != nil
	if interrupted {
		logf("扫描被中断，下面是已完成部分的结果。")
	}
	logf("扫描用时 %s，共发出 %d 个请求。", time.Since(started).Round(time.Second), cli.Sent())

	// ---- 覆盖情况 ----
	sum := report.Summary{
		Requests:        cli.Sent(),
		Pages:           len(pages),
		Endpoints:       cw.Endpoints(),
		InjectionPoints: len(points),
		ReflectedPoints: sc.Stats.PointsReflect.Load(),
		ProtectedPoints: sc.Stats.PointsProtect.Load(),
		PayloadsSent:    sc.Stats.PayloadsSent.Load(),
		BrowserChecks:   sc.Stats.BrowserChecks.Load(),
		Blocked:         cli.Blocked() + sc.Stats.Blocked.Load(),
		Coverage:        collectCoverage(cfg, cw, cli),
	}
	sum.Coverage = queryProbeCoverage(sum.Coverage, domRan, sc)
	rlIn := rateLimitInputs{
		HTTP: cli.RateStats(), PagesLimited: pageLimited(cw),
	}
	rlIn.Probes, rlIn.Aux, rlIn.ScanHosts = sc.RateLimitStats()
	rlIn.PageHosts = pageLimitHosts(cw)
	rlIn.Pages = len(pages)
	sum.Coverage = withRateLimit(sum.Coverage, rlIn)
	reportBudget(cfg, cli, sink)
	reportRateLimit(sum.Coverage, rlIn, sink)

	findings := sc.Findings()

	return &Result{
		Findings:      findings,
		Pages:         pages,
		Points:        points,
		Interrupted:   interrupted,
		Coverage:      sum.Coverage,
		Diagnostics:   diag,
		PartialPoints: sc.Stats.PointsPartial.Load(),
		Outliers:      sc.EscapeOutliers(),
		Gadgets:       sc.Gadgets(),
		Session:       sessionState,
		MessageLeads:  riskyMessageHandlers(cw),
		GadgetReads:   reachableGadgetReads(cw, sc),
		BlockedHosts:  sc.BlockedHosts(),
		BlindTable:    blindTable,
		Techs:         cw.Techs(),
		BrowserOK:     browserOK,
		DOMTargets:    domTargets,
		DOMTested:     domTested,
		Stats: ScanStats{
			PointsTested:   sc.Stats.PointsTested.Load(),
			PointsReflect:  sc.Stats.PointsReflect.Load(),
			PointsProtect:  sc.Stats.PointsProtect.Load(),
			PointsPartial:  sc.Stats.PointsPartial.Load(),
			PayloadsSent:   sc.Stats.PayloadsSent.Load(),
			BrowserChecks:  sc.Stats.BrowserChecks.Load(),
			BrowserConfirm: sc.Stats.BrowserConfirm.Load(),
			Blocked:        cli.Blocked() + sc.Stats.Blocked.Load(),
			Escalations:    sc.Stats.Escalations.Load(),
			Requests:       cli.Sent(),
			Pages:          len(pages),
			Endpoints:      cw.Endpoints(),
			InjectionPoint: len(points),
		},
	}, nil
}

// buildConfig 把 Options 折进 config.Config 并编译。
func buildConfig(o Options) (*config.Config, error) {
	cfg := config.Default()
	cfg.Targets = o.Targets
	cfg.AllowHosts = o.AllowHosts
	cfg.AllowSubdoms = o.AllowSubdoms
	cfg.EnableDOM = o.EnableDOM
	cfg.EnableStored = o.EnableStored
	cfg.TestCombo = o.TestCombo
	cfg.VerifyExec = o.Confirm
	if o.MaxDepth > 0 {
		cfg.MaxDepth = o.MaxDepth
	}
	if o.MaxPages > 0 {
		cfg.MaxPages = o.MaxPages
	}
	if o.MaxRequests > 0 {
		cfg.MaxRequests = o.MaxRequests
	}
	if o.Concurrency > 0 {
		cfg.Concurrency = o.Concurrency
	}
	// RateLimit: >0 显式设定；0 用默认（每秒 20）；<0 表示不限速。
	// 这里踩过一次：把 0 当成"不限速"会让每个没设它的调用方在默认并发下
	// 全速轰目标，几秒钟就被 WAF 掐掉，之后整轮扫描都是 0 命中。
	if o.RateLimit > 0 {
		cfg.RateLimit = o.RateLimit
	} else if o.RateLimit < 0 {
		cfg.RateLimit = 0
	}
	if o.BrowserPool > 0 {
		cfg.BrowserPool = o.BrowserPool
	}
	if len(o.Headers) > 0 {
		cfg.Headers = o.Headers
	}
	if o.Cookies != "" {
		cfg.Cookies = o.Cookies
	}
	if o.BrowserPath != "" {
		cfg.BrowserPath = o.BrowserPath
	}
	if len(o.SkipParams) > 0 {
		cfg.SkipParams = o.SkipParams
	}
	if o.TestHeaders {
		cfg.TestHeaders = true
	}
	// TestPath 默认在 config.Default 里已经是 true；这里只在显式要求时确认一次。
	cfg.TestPath = cfg.TestPath || o.TestPath

	if err := cfg.Compile(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// browserRenderer 用 rscan 的无头浏览器实现 crawler.Renderer，让爬虫能抓取
// 前端渲染的 SPA 页面并捕获运行时发出的网络请求（真实接口与参数名）。
type browserRenderer struct{ br *verify.Browser }

func (r browserRenderer) Render(ctx context.Context, rawURL string) (crawler.RenderResult, error) {
	cap, err := r.br.CaptureNetwork(ctx, rawURL)
	if err != nil {
		return crawler.RenderResult{}, err
	}
	out := crawler.RenderResult{Links: cap.Links}
	for _, q := range cap.Requests {
		out.Requests = append(out.Requests, crawler.RenderRequest{
			Method: q.Method, URL: q.URL, Type: q.Type,
		})
	}
	return out, nil
}

// nopSink 是 Sink 为 nil 时的空实现。
type nopSink struct{ logf func(string, ...any) }

func (n nopSink) Log(format string, args ...any) {
	if n.logf != nil {
		n.logf(format, args...)
	}
}
func (n nopSink) Verbose(string, ...any)                 {}
func (n nopSink) CrawlProgress(int, int, string, string) {}
func (n nopSink) ScanProgress(scanner.Event)             {}
func (n nopSink) Finding(*model.Finding, int)            {}
func (n nopSink) CapHit(string)                          {}
