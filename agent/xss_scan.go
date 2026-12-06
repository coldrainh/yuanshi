package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coldrainh/yuanshi/db"
	"github.com/coldrainh/yuanshi/internal/rscan"
	"github.com/coldrainh/yuanshi/internal/rscan/model"
	"github.com/coldrainh/yuanshi/internal/rscan/scanner"
	actool "github.com/Autumn-27/norma/tool"
)

// xss_scan 的三条硬边界。它是同步扫描（rscan 跑完才返回，自身没有超时），
// 而它挂在 worker 的一个 turn 上：目标一多，单次调用就会跑十几分钟乃至更久，
// 期间要么撞上 LLM 侧的抖动、要么被 ctx 取消，最终写回一个"0 命中"的空结果，
// 看起来就像"扫了但什么都没发现"。
//
// 因此这里强制三件事：
//  1. 单次目标数上限（默认 5）——把"每批 10-30 域"这种批量塞法直接挡在入口；
//  2. 扫描自身的 deadline（默认 8 分钟）——到点即停，但把已产出的发现照常上报，
//     并在结果里标 timeout=true，避免"超时=零结果"这种误读；
//  3. 请求预算按 deadline 反推——这是最容易被忽略的一条。引擎默认请求预算
//     六万、默认限速每秒二十个，两者相乘是五十分钟，远超八分钟的 deadline。
//     不按 deadline 收缩预算，扫描永远死在"抓取阶段吃光时间、侦察一条没跑"，
//     表现就是稳定的 0 命中。
//
// 三者都可用环境变量覆盖：YUANSHI_XSS_SCAN_MAX_TARGETS、
// YUANSHI_XSS_SCAN_TIMEOUT_SECONDS（0=不限）、YUANSHI_XSS_SCAN_RATE。
const (
	defaultXSSScanMaxTargets = 5
	defaultXSSScanTimeout    = 8 * time.Minute
	maxXSSScanTargetsCap     = 50
	maxXSSScanTimeoutCap     = time.Hour

	// defaultXSSScanRate 是每秒请求数上限。低于引擎默认的 20：同步调用要在
	// 有限时间里把"抓取 + 侦察 + DOM"三阶段都跑完，而 20/s 在大站上几乎
	// 全部时间都花在抓取上。8/s 让同样的预算能覆盖更多注入点。
	defaultXSSScanRate = 8.0
	// xssScanMinBudget 是请求预算的下限：再低就连一个有参数的页面都测不完。
	xssScanMinBudget = 600
	// xssScanMaxBudget 是请求预算的上限，防止有人把 deadline 设成 0（不限时）
	// 时又顺手把预算写成天文数字。
	xssScanMaxBudget = 120000
	// xssScanBudgetShare 是"deadline 内能发多少请求"的折扣系数。
	// 取 0.7：留三成余量给浏览器渲染、DOM 检测这类不计入 HTTP 预算但同样
	// 吃时间的动作，以及限速器的突发额度。
	xssScanBudgetShare = 0.7
)

func xssScanMaxTargets() int {
	raw := strings.TrimSpace(os.Getenv("YUANSHI_XSS_SCAN_MAX_TARGETS"))
	if raw == "" {
		return defaultXSSScanMaxTargets
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return defaultXSSScanMaxTargets
	}
	if n > maxXSSScanTargetsCap {
		return maxXSSScanTargetsCap
	}
	return n
}

func xssScanTimeout() time.Duration {
	raw := strings.TrimSpace(os.Getenv("YUANSHI_XSS_SCAN_TIMEOUT_SECONDS"))
	if raw == "" {
		return defaultXSSScanTimeout
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return defaultXSSScanTimeout
	}
	d := time.Duration(n) * time.Second
	if d > maxXSSScanTimeoutCap {
		return maxXSSScanTimeoutCap
	}
	return d // 0 = 不限时
}

// xssScanRate 是每秒请求数上限；返回 0 表示不限速。
func xssScanRate() float64 {
	raw := strings.TrimSpace(os.Getenv("YUANSHI_XSS_SCAN_RATE"))
	if raw == "" {
		return defaultXSSScanRate
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil || f < 0 {
		return defaultXSSScanRate
	}
	return f
}

// xssScanBudget 按 deadline 与限速反推请求预算。
//
// 这是修复"真实目标上稳定 0 命中"的关键一步：引擎默认预算六万、默认限速
// 二十，两者相乘远大于同步调用的时限，于是扫描永远在抓取阶段被掐断，
// 侦察和 DOM 一轮都没跑，最后返回一个空结果——而空结果和"没有漏洞"在
// 上游看来是同一件事。
func xssScanBudget(budget time.Duration, rate float64) int {
	if budget <= 0 {
		return 0 // 不限时：交给引擎默认
	}
	if rate <= 0 {
		// 不限速时按并发估算：每秒大致能发出 concurrency 个请求的量级，
		// 这里取一个保守值，避免把预算写成无意义的巨大数。
		return xssScanMaxBudget
	}
	n := int(budget.Seconds() * rate * xssScanBudgetShare)
	if n < xssScanMinBudget {
		return xssScanMinBudget
	}
	if n > xssScanMaxBudget {
		return xssScanMaxBudget
	}
	return n
}

// xssScan exposes the bundled rscan XSS engine as a per-task tool. It runs the
// engine synchronously (a scan can take minutes) and records every finding via
// the task's FindingRecorder, reusing YuanShi's existing evidence pipeline.
func (t *ToolSet) xssScan() actool.CoreTool {
	return writeTool("xss_scan",
		"对任务授权范围内的目标运行 XSS 扫描（反射型、DOM 型、存储型、客户端模板注入），结果自动登记为漏洞。\n"+
			"默认只发无害探针判断注入点与回显上下文，不发送攻击载荷、不触发 WAF；confirm=true 时才发送攻击载荷并用无头浏览器确认执行（仅建议自有测试环境）。\n"+
			"扫描是边爬边测的：注入点一被发现就立刻侦察并登记，不必等整轮抓取结束，因此超时也能保住已确认的发现。\n"+
			"targets 必须是任务范围内已明确的域名/IP。工具会校验每个目标的主机在任务范围内，越界目标会被拒绝。",
		obj(map[string]any{
			"targets": map[string]any{
				"type": "array", "items": map[string]any{"type": "string"},
				"description": "要扫描的目标 URL 列表（http/https），必须位于任务范围内",
			},
			"confirm":    map[string]any{"type": "boolean", "description": "是否发送攻击载荷并用无头浏览器确认执行；默认 false（只侦察）"},
			"enable_dom": map[string]any{"type": "boolean", "description": "是否做 DOM 型运行时污点检测；默认 true（需要无头浏览器）"},
			"max_pages":  intp("最大抓取页面数；<=0 用默认"),
			"max_depth":  intp("最大爬取深度；<=0 用默认"),
			"dom_page_cap": intp("DOM 检测最多测多少个页面；<=0 用默认（按时间预算推算）。" +
				"DOM 是最耗时的一轮，每个目标都要用浏览器打开并跑完污点追踪"),
			"max_pages_per_host": intp("单主机最多抓多少页；<=0 用默认。多目标同批扫描时防止某个内容站吃光全局页数额度"),
			"param_fuzz":         map[string]any{"type": "boolean", "description": "是否把脚本里挖到的参数名拿到已知端点上试一遍；默认 true"},
		}, "targets"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return t.runXSSScan(ctx, in)
		})
}

type xssScanArgs struct {
	Targets         []string `json:"targets"`
	Confirm         bool     `json:"confirm"`
	EnableDOM       *bool    `json:"enable_dom"`
	MaxPages        int      `json:"max_pages"`
	MaxDepth        int      `json:"max_depth"`
	DOMPageCap      int      `json:"dom_page_cap"`
	MaxPagesPerHost int      `json:"max_pages_per_host"`
	ParamFuzz       *bool    `json:"param_fuzz"`
}

// xssSink 把引擎的过程信息转成日志、把每条发现立刻写进漏洞管线。
//
// 逐条上报而不是等扫完再批量写，是这次修复的第二个要点：同步扫描随时可能
// 被 deadline 掐断，等扫完再写等于把中途已确认的漏洞全部丢掉。
type xssSink struct {
	ctx      context.Context
	ts       *ToolSet
	mu       chan struct{} // 串行化上报，避免并发写库
	reported atomic.Int64
	ids      []int64
	idsMu    chan struct{}
	err      error
}

func newXSSSink(ctx context.Context, ts *ToolSet) *xssSink {
	s := &xssSink{ctx: ctx, ts: ts}
	s.mu = make(chan struct{}, 1)
	s.idsMu = make(chan struct{}, 1)
	s.mu <- struct{}{}
	s.idsMu <- struct{}{}
	return s
}

func (s *xssSink) Log(format string, args ...any) {
	log.Printf("[xss_scan] "+format, args...)
}

func (s *xssSink) Verbose(format string, args ...any) {
	if os.Getenv("YUANSHI_XSS_SCAN_VERBOSE") == "" {
		return
	}
	log.Printf("[xss_scan:v] "+format, args...)
}

func (s *xssSink) CrawlProgress(done, queued int, rawURL, note string) {
	// 每页一行会把 worker 日志刷爆，只按百页节奏记一次。
	if done%100 != 0 {
		return
	}
	log.Printf("[xss_scan] 已抓取 %d 页（队列 %d）: %s %s", done, queued, rawURL, note)
}

func (s *xssSink) ScanProgress(ev scanner.Event) {
	if ev.Done%50 != 0 {
		return
	}
	log.Printf("[xss_scan] %s %d/%d %s %s", ev.Stage, ev.Done, ev.Total, ev.Method, ev.URL)
}

func (s *xssSink) Finding(f *model.Finding, seq int) {
	if f == nil {
		return
	}
	<-s.mu
	defer func() { s.mu <- struct{}{} }()
	if s.err != nil {
		return
	}
	recorded, err := s.ts.recordXSSFinding(s.ctx, f)
	if err != nil {
		s.err = err
		log.Printf("[xss_scan] 上报发现失败（后续发现仍会继续扫描）: %v", err)
		return
	}
	s.reported.Add(1)
	if recorded != nil {
		<-s.idsMu
		s.ids = append(s.ids, recorded.NodeID)
		s.idsMu <- struct{}{}
	}
}

func (s *xssSink) CapHit(kind string) {
	log.Printf("[xss_scan] 上限撞顶: %s", kind)
}

func (s *xssSink) Reported() int { return int(s.reported.Load()) }

func (s *xssSink) IDs() []int64 {
	<-s.idsMu
	out := append([]int64(nil), s.ids...)
	s.idsMu <- struct{}{}
	return out
}

func (s *xssSink) Err() error {
	<-s.mu
	defer func() { s.mu <- struct{}{} }()
	return s.err
}

func (t *ToolSet) runXSSScan(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	if t.ts == nil {
		return actool.Errorf("xss_scan 需要任务上下文；平台对话中无法运行扫描。"), nil
	}
	if t.findingRecorder == nil {
		return actool.Errorf("漏洞登记通道不可用；无法运行 xss_scan。"), nil
	}
	var a xssScanArgs
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if len(a.Targets) == 0 {
		return actool.Errorf("targets 不能为空"), nil
	}

	// 范围校验：只允许任务范围内的 host，防止引擎绕过拦截审批越权发请求。
	allowed, rejected, err := t.filterByScope(a.Targets)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if len(allowed) == 0 {
		return actool.Errorf(fmt.Sprintf("所有目标均不在任务范围内：%s。请先用 add_task_scope 明确范围或改用范围内的资产。", strings.Join(rejected, ", "))), nil
	}
	// 单次目标数上限：xss_scan 是同步扫描，一次塞几十个域名必然跑不完，还会连带把
	// 后续补扫的 budget 一起耗掉。挡在入口并给出拆批指引，比让它跑到一半被 ctx 砍掉好。
	if maxTargets := xssScanMaxTargets(); len(allowed) > maxTargets {
		return actool.Errorf(fmt.Sprintf(
			"单次 xss_scan 最多 %d 个目标（本次 %d 个，已按范围过滤后计数）。它是同步扫描，一次跑几十个域名会在中途被掐断、结果还会丢；"+
				"请拆成多批，每批 ≤%d 个（优先带参数的 endpoint/高价值域），先 confirm=false 侦察再对命中点 confirm=true。",
			maxTargets, len(allowed), maxTargets)), nil
	}

	enableDOM := true
	if a.EnableDOM != nil {
		enableDOM = *a.EnableDOM
	}
	paramFuzz := true
	if a.ParamFuzz != nil {
		paramFuzz = *a.ParamFuzz
	}

	budget := xssScanTimeout()
	rate := xssScanRate()
	reqBudget := xssScanBudget(budget, rate)
	domCap := a.DOMPageCap
	if domCap <= 0 {
		domCap = defaultDOMCapFor(budget)
	}
	pagesPerHost := a.MaxPagesPerHost
	if pagesPerHost <= 0 {
		// 单主机页数上限：多目标时防止其中一个内容站吃光全局页数额度。
		// 单目标时不设（0 = 不限），否则等于给主站人为砍掉一半覆盖面。
		if len(allowed) > 1 {
			pagesPerHost = defaultPagesPerHost
		}
	}
	maxPages := a.MaxPages
	if maxPages <= 0 && len(allowed) > 1 {
		// 多目标：按目标数分摊，避免第一个域把页数额度吃光。
		maxPages = defaultPagesPerTarget * len(allowed)
	}

	sink := newXSSSink(ctx, t)
	opts := rscan.Options{
		Targets:         allowed,
		Confirm:         a.Confirm,
		EnableDOM:       enableDOM,
		EnableStored:    true,
		TestCombo:       true,
		ParamFuzz:       paramFuzz,
		MaxPages:        maxPages,
		MaxDepth:        a.MaxDepth,
		MaxRequests:     reqBudget,
		RateLimit:       rate,
		MaxPagesPerHost: pagesPerHost,
		DOMPageCap:      domCap,
		// 抓取与侦察并行：这是"超时也能拿到结果"的前提。
		ParallelDOM: enableDOM && !a.Confirm,
		Sink:        sink,
	}

	res, timedOut, scanErr := runScanWithBudget(ctx, opts)
	if scanErr != nil {
		return actool.Errorf(scanErr.Error()), nil
	}

	// 兜底：引擎可能在 ctx 到点后仍返回了结果（它有意保留已产出的发现）。
	// 逐条上报已经把中途的发现写进去了，这里只补漏（理论上不会剩）。
	reported := sink.Reported()
	ids := sink.IDs()
	if err := sink.Err(); err != nil {
		return actool.Errorf(fmt.Sprintf("扫描完成但上报失败: %v", err)), nil
	}
	var findings []*model.Finding
	if res != nil {
		findings = res.Findings
	}
	if int(reported) < len(findings) {
		// 兜底补报：只在发现通道出过问题时才会走到，最多补到全量。
		extra, extraIDs, rerr := t.reportFindings(ctx, findings)
		if rerr != nil {
			return actool.Errorf(fmt.Sprintf("扫描完成但补报失败: %v", rerr)), nil
		}
		if extra > 0 {
			reported += extra
			ids = append(ids, extraIDs...)
		}
	}

	result := map[string]any{
		"targets":  allowed,
		"rejected": rejected,
		"findings": len(findings),
		"reported": reported,
		"budget": map[string]any{
			"requests":       reqBudget,
			"rate":           rate,
			"deadline":       budget.String(),
			"dom_cap":        domCap,
			"max_pages":      maxPages,
			"pages_per_host": pagesPerHost,
		},
		"note": "默认只发无害探针；confirm 模式才发送攻击载荷。",
	}
	if ids != nil {
		result["reported_ids"] = ids
	}
	if res != nil {
		result["stats"] = res.Stats
		result["browser"] = res.BrowserOK
		result["dom_targets"] = res.DOMTargets
		result["dom_tested"] = res.DOMTested
		if len(res.Techs) > 0 {
			result["techs"] = res.Techs
		}
		if res.Session != 0 {
			result["session"] = res.Session.String()
		}
		if len(res.BlockedHosts) > 0 {
			result["blocked_hosts"] = res.BlockedHosts
		}
		if len(res.Outliers) > 0 {
			result["escape_outliers"] = len(res.Outliers)
		}
		if len(res.Gadgets) > 0 {
			result["gadgets"] = len(res.Gadgets)
		}
		if res.PartialPoints > 0 {
			result["partial_points"] = res.PartialPoints
		}
		if res.Coverage != nil {
			result["coverage"] = res.Coverage
		}
	}
	if timedOut {
		result["timeout"] = true
		result["note"] = "扫描到达单次时限被中止，只上报了中途已确认的部分；请把目标拆得更小再补扫剩余目标。"
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("xss_scan partial (timeout): %s", raw)), nil
	}
	raw, _ := json.Marshal(result)
	return actool.Text(fmt.Sprintf("xss_scan finished: %s", raw)), nil
}

// xssDOMTargetCost 是单个 DOM 目标的实测墙钟成本（秒）。
//
// 这是量出来的，不是猜的：靶场上 70 个 DOM 目标吃掉约 420 秒，合 6 秒一个
// （4 个浏览器 lane 并行，单个目标的串行代价约 24 秒，含 settle 等待与多轮
// 片段/查询串/消息投递）。原来按 2 秒估，于是 8 分钟预算下放行了 70 个目标，
// DOM 一路跑到 deadline，整轮被标成 interrupted —— 用户看到的仍是"跑完了但
// 结果不全"。系数估小的代价比估大高得多：估大只是少测几个页面，估小是整轮作废。
const xssDOMTargetCost = 6.0

// xssDOMBudgetShare 是 DOM 检测能占的时间份额。
//
// 取一半：抓取与侦察在实测里只花几十秒（靶场 389 个请求 @ 8/s 约 50 秒），
// 剩下的时间 DOM 不拿去用就浪费了。但也不能全给它 —— 真实站点上抓取会
// 随页数和 JS 数量线性增长，留一半是给那部分的不确定性。
const xssDOMBudgetShare = 0.5

// defaultDOMCapFor 按时间预算推算 DOM 检测页数上限。
func defaultDOMCapFor(budget time.Duration) int {
	if budget <= 0 {
		return 0 // 不限时
	}
	share := budget.Seconds() * xssDOMBudgetShare
	n := int(share / xssDOMTargetCost)
	if n < 12 {
		return 12
	}
	if n > 400 {
		return 400
	}
	return n
}

// 多目标同批扫描时的页数额度。
const (
	defaultPagesPerHost   = 120
	defaultPagesPerTarget = 150
)

// runScanWithBudget 给 rscan.Run 套一层单次时限，并把「超时」与「真错误」区分开。
//
// rscan 在 ctx 被取消时不会返回 error，而是带着已经产出的结果往下走
// （见 internal/rscan/scan.go 的 crawler.Run 分支），所以只看 error 会把超时误报成成功。
// 逐条发现回调保证即使走到超时分支，已确认的漏洞也已经写进管线。
func runScanWithBudget(ctx context.Context, opts rscan.Options) (res *rscan.Result, timedOut bool, err error) {
	budget := xssScanTimeout()
	if budget <= 0 {
		res, err = rscan.Run(ctx, opts)
		return res, false, err
	}
	scanCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	res, err = rscan.Run(scanCtx, opts)
	switch {
	case errors.Is(scanCtx.Err(), context.DeadlineExceeded):
		// 是我们自己的预算到点，不是调用方取消：把已有结果留下，标注 partial。
		n := 0
		if res != nil {
			n = len(res.Findings)
		}
		log.Printf("[xss_scan] 到达单次时限 %s，返回已确认的 %d 条发现", budget, n)
		return res, true, nil
	case errors.Is(ctx.Err(), context.Canceled):
		// 任务被暂停/终止：让调用方看到取消，而不是伪装成跑完了。
		return res, false, fmt.Errorf("扫描被取消: %w", ctx.Err())
	}
	if err != nil {
		return res, false, fmt.Errorf("扫描失败: %w", err)
	}
	return res, false, nil
}

// filterByScope 把 targets 分成「范围内」与「越界」两组。任务未启用范围
// （scope 列表为空）时放行全部，与 coverage 关闭时的行为一致。
func (t *ToolSet) filterByScope(targets []string) (allowed, rejected []string, err error) {
	if t.as == nil || t.taskID <= 0 {
		return targets, nil, nil // 无资产库/无任务上下文时无法校验，交给引擎自身的 host 作用域兜底
	}
	scopes, err := t.as.ListTaskScope(t.taskID)
	if err != nil {
		return nil, nil, err
	}
	for _, raw := range targets {
		host, err := hostOfURL(raw)
		if err != nil {
			rejected = append(rejected, raw)
			continue
		}
		if len(scopes) == 0 || hostInScopes(host, scopes) {
			allowed = append(allowed, raw)
		} else {
			rejected = append(rejected, raw)
		}
	}
	return allowed, rejected, nil
}

// hostOfURL 提取 URL 的主机名（小写、去尾点）。
func hostOfURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("URL 无法解析 %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("目标必须是 http/https: %q", raw)
	}
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if h == "" {
		return "", fmt.Errorf("URL 缺少主机名: %q", raw)
	}
	return h, nil
}

// hostInScopes 判断 host 是否命中任一 host 级范围规则。company/icp/keyword
// 规则无法在主机名层面判定，由调用方在越界提示里引导补充精确规则。
func hostInScopes(host string, scopes []db.TaskScope) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	for _, s := range scopes {
		switch s.Kind {
		case "subdomain":
			if host == strings.ToLower(s.Domain) {
				return true
			}
		case "root_domain":
			d := strings.ToLower(s.Domain)
			if host == d || strings.HasSuffix(host, "."+d) {
				return true
			}
		case "ip", "cidr":
			if _, ipnet, err := net.ParseCIDR(s.Net); err == nil {
				if ip := net.ParseIP(host); ip != nil && ipnet.Contains(ip) {
					return true
				}
			}
		}
	}
	return false
}

// recordXSSFinding 把单条 rscan 发现写进 YuanShi 的漏洞管线。
func (t *ToolSet) recordXSSFinding(ctx context.Context, f *model.Finding) (*db.RecordedFinding, error) {
	input := db.RecordFindingInput{
		TaskID:        t.taskID,
		ExplorationID: t.ts.ID(),
		IntentID:      t.ownerNode,
		VulnClass:     "xss_" + string(f.Kind),
		Name:          xssFindingName(f),
		Severity:      xssSeverity(f.Severity),
		Summary:       xssFindingSummary(f),
		Evidence:      xssFindingEvidence(f),
		Worker:        t.worker,
	}
	recorded, err := t.findingRecorder.Record(ctx, input, nil)
	if err != nil {
		return nil, err
	}
	return recorded, nil
}

// reportFindings 批量补报（只在逐条上报通道出过问题时才会用到）。
func (t *ToolSet) reportFindings(ctx context.Context, findings []*model.Finding) (int, []int64, error) {
	var ids []int64
	for _, f := range findings {
		recorded, err := t.recordXSSFinding(ctx, f)
		if err != nil {
			return len(ids), ids, err
		}
		if recorded != nil {
			ids = append(ids, recorded.NodeID)
		}
	}
	return len(ids), ids, nil
}

func xssSeverity(s model.Severity) string {
	switch s {
	case model.SevCritical, model.SevHigh, model.SevMedium, model.SevLow:
		return string(s)
	default: // info 等
		return "low"
	}
}

func xssKindTitle(k model.XSSKind) string {
	switch k {
	case model.KindReflected:
		return "反射型"
	case model.KindStored:
		return "存储型"
	case model.KindDOM:
		return "DOM 型"
	default:
		return string(k)
	}
}

func xssFindingName(f *model.Finding) string {
	target := f.Param
	if target == "" {
		target = f.URL
	}
	return fmt.Sprintf("%s XSS（%s）", xssKindTitle(f.Kind), target)
}

func xssFindingSummary(f *model.Finding) string {
	conf := string(f.Confidence)
	if conf == "" {
		conf = "possible"
	}
	return fmt.Sprintf("%s XSS：参数 %s 在 %s 回显（上下文 %s，置信度 %s）",
		xssKindTitle(f.Kind), f.Param, f.URL, f.Context, conf)
}

func xssFindingEvidence(f *model.Finding) string {
	var b strings.Builder
	if f.Evidence != "" {
		b.WriteString(f.Evidence)
		b.WriteString("\n")
	}
	if f.Context != "" {
		fmt.Fprintf(&b, "回显上下文: %s\n", f.Context)
	}
	if f.Kept != "" {
		fmt.Fprintf(&b, "存活字符: %s\n", f.Kept)
	}
	if f.Filtered != "" {
		fmt.Fprintf(&b, "过滤/编码: %s\n", f.Filtered)
	}
	if f.Reflections > 0 {
		fmt.Fprintf(&b, "回显次数: %d\n", f.Reflections)
	}
	if len(f.Suggested) > 0 {
		fmt.Fprintf(&b, "建议载荷: %s\n", strings.Join(f.Suggested, ", "))
	}
	if f.ProbeURL != "" {
		fmt.Fprintf(&b, "探针地址: %s\n", f.ProbeURL)
	}
	if f.TriggerURL != "" {
		fmt.Fprintf(&b, "触发页面: %s\n", f.TriggerURL)
	}
	if f.DOMSink != "" {
		fmt.Fprintf(&b, "DOM sink: %s（source: %s）\n", f.DOMSink, f.DOMSource)
	}
	if f.Bypassed {
		b.WriteString("注：该条为绕过防护的写法。\n")
	}
	if f.CURL != "" {
		fmt.Fprintf(&b, "复现: %s\n", f.CURL)
	}
	return strings.TrimSpace(b.String())
}
