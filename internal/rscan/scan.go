// Package rscan 是对 r1s1226/rscan XSS 检测引擎的移植与再封装。
//
// 它保留了 rscan 的检测核心——无损探针、反射型 HTML 上下文分析、DOM 型
// 运行时污点追踪、客户端模板注入、按上下文/sink 的载荷建议与无头浏览器
// 执行确认——同时裁剪掉与 ARTEX 已有能力重复的部分（被动资产收集、报告
// 渲染、Web UI、独立命令行），作为 ARTEX 的内置 XSS 扫描引擎，由 xss_scan
// 工具驱动。
package rscan

import (
	"context"
	"fmt"

	"github.com/Autumn-27/artex/internal/rscan/config"
	"github.com/Autumn-27/artex/internal/rscan/crawler"
	"github.com/Autumn-27/artex/internal/rscan/httpx"
	"github.com/Autumn-27/artex/internal/rscan/model"
	"github.com/Autumn-27/artex/internal/rscan/scanner"
	"github.com/Autumn-27/artex/internal/rscan/verify"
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
	MaxDepth     int               // 最大爬取深度，<=0 用默认
	MaxPages     int               // 最大页面数，<=0 用默认
	MaxRequests  int               // 全局请求预算，<=0 用默认
	Concurrency  int               // 并发 worker，<=0 用默认
	RateLimit    float64           // 每秒请求上限，<0 用默认
	Headers      map[string]string // 附加请求头，如 Authorization
	Cookies      string            // 原始 Cookie 头
	BrowserPath  string            // Chrome/Edge 可执行文件路径，空则自动探测
	Logf         func(format string, args ...any)
}

// Scan 运行一次完整 XSS 扫描并返回发现的漏洞。
//
// ctx 被取消时会尽快停下并返回已产出的结果（而不是丢弃）。默认只发无害
// 探针，Confirm 为 true 时才发送攻击载荷并在无头浏览器里确认执行。
func Scan(ctx context.Context, o Options) ([]*model.Finding, error) {
	logf := o.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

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
	if o.RateLimit >= 0 {
		cfg.RateLimit = o.RateLimit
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

	if err := cfg.Compile(); err != nil {
		return nil, err
	}

	cli := httpx.New(cfg)

	// 无头浏览器：DOM 检测与 confirm 确认都依赖它。启动失败不致命，降级为
	// 纯 HTTP 反射型检测。
	var ver scanner.Verifier
	var browser *verify.Browser
	if (cfg.EnableDOM || cfg.VerifyExec) && ctx.Err() == nil {
		br, err := verify.NewBrowser(ctx, cfg)
		if err != nil {
			logf("警告: 无头浏览器启动失败，将跳过 DOM 检测与执行确认: %v", err)
		} else {
			browser = br
			ver = br
			defer br.Close()
		}
	}

	cw := crawler.New(cfg, cli)
	cw.Log = logf
	if browser != nil {
		cw.Renderer = browserRenderer{br: browser}
	}

	if err := cw.Run(ctx); err != nil && ctx.Err() == nil {
		return nil, fmt.Errorf("抓取失败: %w", err)
	}

	points := cw.Points()
	pages := cw.Pages()
	logf("发现 %d 个页面、%d 个注入点", len(pages), len(points))

	sc := scanner.New(cfg, cli, ver)
	sc.Log = logf
	sc.Verbose = logf

	// 反射型：默认只发无害探针判断上下文；confirm 模式才发攻击载荷。
	if ctx.Err() == nil {
		if o.Confirm {
			logf("验证反射型 XSS（会发送攻击载荷）...")
			sc.Mode = scanner.ModeConfirm
			sc.ScanReflected(ctx, points)
		} else {
			logf("侦察注入点（只发无害探针）...")
			sc.ScanRecon(ctx, points)
		}
	}
	// 存储型两阶段检测。
	if cfg.EnableStored && ctx.Err() == nil {
		logf("检测存储型 XSS...")
		sc.ScanStored(ctx, points, pages)
	}
	// 多参数组合检测。
	if cfg.TestCombo && ctx.Err() == nil {
		sc.ScanMultiParam(ctx, points)
	}
	// DOM 型运行时污点追踪。
	if cfg.EnableDOM && ver != nil && ctx.Err() == nil {
		targets := scanner.BuildDOMTargets(pages, points, cw.ScriptParams(), cw.MessageHandlers())
		logf("检测 DOM 型 XSS，共 %d 个页面...", len(targets))
		sc.ScanDOM(ctx, targets)
	}

	return sc.Findings(), nil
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
