package rscan

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coldrainh/yuanshi/internal/rscan/config"
	"github.com/coldrainh/yuanshi/internal/rscan/crawler"
	"github.com/coldrainh/yuanshi/internal/rscan/httpx"
	"github.com/coldrainh/yuanshi/internal/rscan/model"
	"github.com/coldrainh/yuanshi/internal/rscan/report"
	"github.com/coldrainh/yuanshi/internal/rscan/scanner"
	"github.com/coldrainh/yuanshi/internal/rscan/verify"
)

// counter 给发现统一编号。
type counter struct {
	mu sync.Mutex
	n  int
}

func newCounter() *counter { return &counter{} }

func (c *counter) next() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
	return c.n
}

// reconStream 把抓取阶段新发现的注入点源源不断地送去侦察。
type reconStream struct {
	ch chan *model.InjectionPoint
	wg sync.WaitGroup
	on bool
}

// startReconStream 接好抓取到侦察的管道。enabled 为假时什么也不做。
func startReconStream(ctx context.Context, cw *crawler.Crawler, sc *scanner.Scanner, enabled bool) *reconStream {
	s := &reconStream{on: enabled}
	if !enabled {
		return s
	}
	// 缓冲开大一些：回调是在抓取协程里同步执行的，缓冲满了会把抓取卡住。
	s.ch = make(chan *model.InjectionPoint, 4096)
	cw.OnPoints = func(ps []*model.InjectionPoint) {
		for _, p := range ps {
			select {
			case s.ch <- p:
			case <-ctx.Done():
				return
			}
		}
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		sc.ScanReconStream(ctx, s.ch)
	}()
	return s
}

// wait 关掉入口并等侦察收尾。
func (s *reconStream) wait() {
	if !s.on {
		return
	}
	close(s.ch)
	s.wg.Wait()
}

// parallelDOMBlocker 返回并行 DOM 不能启用的原因（空串表示可以）。
func parallelDOMBlocker(o Options, cfg *config.Config, ver scanner.Verifier, browser *verify.Browser) string {
	switch {
	case !cfg.EnableDOM || ver == nil || browser == nil:
		return "没有可用的浏览器或已关闭 DOM 检测"
	case o.Sequential:
		return "已选择抓完再测（顺序模式）"
	case o.Confirm:
		return "验证模式（confirm）不并行"
	case cfg.BrowserPool < 2:
		return "浏览器标签页数只有 1，没有可让出的空位"
	}
	return ""
}

// startParallelDOM 按条件启动并行 DOM，返回 nil 表示没有启用（已经记过原因）。
func startParallelDOM(ctx context.Context, o Options, cfg *config.Config, ver scanner.Verifier,
	browser *verify.Browser, sc *scanner.Scanner, cw *crawler.Crawler, sink Sink) *scanner.DOMStream {

	if !o.ParallelDOM || ctx.Err() != nil {
		return nil
	}
	if reason := parallelDOMBlocker(o, cfg, ver, browser); reason != "" {
		sink.Log("并行 DOM 未启用: %s，按默认流程执行（抓取结束后再检测 DOM）。", reason)
		return nil
	}
	feed := scanner.DOMStreamOptions{
		Pool:             cfg.BrowserPool,
		Concurrency:      cfg.Concurrency,
		CrawlUsesBrowser: cw.Renderer != nil,
		Feed:             cw.DOMFeedSince,
		// Gov 只在浏览器确实存在时才赋值：把 nil 的 *verify.Browser 塞进接口会得到
		// 一个非 nil 的接口值，调用时才 panic。
		Gov:      browser,
		Logf:     sink.Log,
		Verbosef: sink.Verbose,
	}
	dom := sc.StartDOMStream(ctx, feed)
	if dom == nil {
		return nil
	}
	cw.EnableDOMFeed() // 要在 Run 之前
	sink.Log("并行 DOM 已开启: 抓取期间提前检测已抓完的页面（最多占用 %d/%d 个标签页），没来得及测的在抓取后补测。",
		dom.Lanes(), cfg.BrowserPool)
	return dom
}

// scanDOMFinal 是并行 DOM 开启时的收尾 DOM 阶段。
func scanDOMFinal(ctx context.Context, sc *scanner.Scanner, dom *scanner.DOMStream, targets []scanner.DOMTarget, sink Sink) {
	skipped, delta, fresh := sc.ClassifyFinal(targets, dom)
	sink.Log("正在检测 DOM 型 XSS，共 %d 个页面（其中 %d 个已提前测完直接跳过，%d 个只补缺口，%d 个照常检测）...",
		len(targets), skipped, delta, fresh)
	st := sc.ScanDOMResume(ctx, targets, dom)
	if ctx.Err() == nil {
		logParallelDOMSummary(sink, st)
	}
}

// logParallelDOMSummary 收尾阶段结束后交代并行 DOM 做了什么、补了什么。
func logParallelDOMSummary(sink Sink, st scanner.DOMStreamStats) {
	share := 0.0
	if all := st.EarlyLoads + st.FinalDeltaLoads; all > 0 {
		share = 100 * float64(st.FinalDeltaLoads) / float64(all)
	}
	sink.Log("并行 DOM 汇总: 提前测完 %d 页（浏览器访问 %d 次，被拦 %d 次，失败 %d 次）；补缺口 %d 页（访问 %d 次），补测访问占本次全部 DOM 访问的 %.1f%%；队列溢出 %d 页，记录封顶 %d 页。",
		st.EarlyDone, st.EarlyLoads, st.EarlyBlocked, st.EarlyFailed,
		st.FinalDelta, st.FinalDeltaLoads, share, st.QueueDropped, st.RecordsCap)
}

// capDOMTargets 按调用方给的上限截断 DOM 检测目标，上限 <= 0 时原样返回。
//
// 为什么需要这道闸门：这一轮的规模按"页面 + 带参端点"算，大站点上能到几千个
// 目标，每个都要用浏览器打开并跑完污点追踪——那是几个小时。同步工具调用必须封顶，
// 截断的代价要如实报出来：被截掉的那部分这次算没覆盖到。
func capDOMTargets(targets []scanner.DOMTarget, limit int, sink Sink) []scanner.DOMTarget {
	if limit <= 0 || len(targets) <= limit {
		return targets
	}
	sink.Log("注意: DOM 检测目标有 %d 个，按本次上限只测了前 %d 个。", len(targets), limit)
	sink.Log("      其余 %d 个这次没有测 —— 它们的结论是空白，不是没有问题。", len(targets)-limit)
	return targets[:limit]
}

// watchInterval 是盯上限的轮询间隔。计数都是内存里的整数，读一次几乎没有成本。
var watchInterval = 2 * time.Second

// 上限撞顶的种类，传给 CapNotifier。
const (
	CapPages  = "pages"
	CapHost   = "host"
	CapBudget = "budget"
)

// watchCaps 在扫描进行中盯着各道上限，第一次撞顶时立刻说一句。
//
// 结尾的汇总只在扫描结束时才出现，而一次大扫描要跑几个小时——页数或预算
// 早在开头就卡死了，使用者却要等到最后才知道这几个小时是在白扫。
func watchCaps(ctx context.Context, done <-chan struct{}, crawlDone <-chan struct{},
	cfg *config.Config, cw *crawler.Crawler, cli *httpx.Client, sink Sink) {

	logf := sink.Log
	notify := func(kind string) {
		if n, ok := sink.(CapNotifier); ok {
			n.CapHit(kind)
		}
	}

	tick := time.NewTicker(watchInterval)
	defer tick.Stop()

	var saidPages, saidHost, saidBudget bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-tick.C:
		}
		if crawlDone != nil {
			select {
			case <-crawlDone:
				saidPages, saidHost = true, true
			default:
			}
		}

		if !saidPages {
			if byPages, _ := cw.Capped(); byPages > 0 {
				saidPages = true
				logf("提示: 已达到页数上限（最多页数 %d），之后发现的新地址不再抓取。", cfg.MaxPages)
				logf("      它们 URL 上的参数仍会检测，但页面里的链接、表单、脚本不会再展开。")
				notify(CapPages)
			}
		}
		if !saidHost {
			if dropped, hosts := cw.HostCapped(); dropped > 0 && len(hosts) > 0 {
				saidHost = true
				logf("提示: 有主机已达单主机页数上限（每主机页数 %d），例如 %s，这些主机上更多页面不再抓取。",
					cw.MaxPagesPerHost, hosts[0].Host)
				notify(CapHost)
			}
		}
		if !saidBudget && cfg.MaxRequests > 0 && cli.Remaining() <= 0 {
			saidBudget = true
			logf("警告: 请求预算（%d）已用尽，之后的注入点侦察发不出请求。", cfg.MaxRequests)
			logf("      进度里显示的「无回显」不代表没有反射——那部分根本没有扫过。")
			notify(CapBudget)
		}
		if saidPages && saidHost && saidBudget {
			return
		}
	}
}

// checkSession 在扫描开始前验一次登录凭据。
//
// 做法是同一个地址取两次：一次带凭据，一次不带。凭据真的生效时，两次拿到的
// 页面在"登录态特征"上必然不同。只比登录态特征，不比长度或内容哈希：
// 页面上随处可见时间戳、随机 id、广告位，按内容比会一直误报。
func checkSession(ctx context.Context, cfg *config.Config, cli *httpx.Client, logf func(string, ...any)) scanner.SessionState {
	if strings.TrimSpace(cfg.Cookies) == "" || len(cfg.Targets) == 0 || ctx.Err() != nil {
		return scanner.SessionNone
	}
	target := cfg.Targets[0]

	// 限速的错误页上看不出登录态，拿它去比对只会得出「凭据没生效」的假结论。
	limited := false
	noteLimited := func(r *httpx.Response) {
		if r != nil && r.RateLimited && !limited {
			limited = true
			logf("无法验证登录凭据: 目标在限速 (HTTP %d)，取回的不是真实页面。", r.Status)
		}
	}

	withCred, err := cli.Do(ctx, &model.Request{Method: http.MethodGet, URL: target})
	if err != nil || withCred == nil || !withCred.IsHTML() {
		noteLimited(withCred)
		return scanner.SessionNone
	}
	noteLimited(withCred)

	// 同一个地址再取一次，这次不带会话。预先放一个不含任何会话的占位值，
	// 让客户端的"头为空时才填"跳过——这样走的还是同一个客户端，
	// 速率、预算、作用域闸门全都照旧生效。
	anon := &model.Request{Method: http.MethodGet, URL: target, Headers: http.Header{}}
	anon.Headers.Set("Cookie", "rscan=0")
	without, err := cli.Do(ctx, anon)
	if err != nil || without == nil || !without.IsHTML() {
		noteLimited(without)
		return scanner.SessionNone
	}
	noteLimited(without)
	if limited {
		return scanner.SessionNone
	}

	st := scanner.ClassifySession(withCred.Text(), without.Text())
	if w := scanner.SessionWarning(st); w != "" {
		logf("%s", w)
	} else if st == scanner.SessionActive {
		logf("登录凭据已生效，本次覆盖登录后的区域。")
	}
	return st
}

// reachableGadgetReads 只保留"这个主机确实能被原型链污染"的那些页面。
//
// 这道条件是必须的：脚本里"读一个没设过的键"本身很常见，那就是默认值处理；
// 只有在原型能被污染的前提下，那个位置才变成攻击者可控的入口。
func reachableGadgetReads(cw *crawler.Crawler, sc *scanner.Scanner) map[string][]crawler.GadgetRead {
	all := cw.GadgetReads()
	if len(all) == 0 {
		return nil
	}
	out := map[string][]crawler.GadgetRead{}
	for page, gs := range all {
		if !sc.PageHostPolluted(page) {
			continue
		}
		out[page] = gs
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// riskyMessageHandlers 挑出值得人工看的 message 处理器。
//
// 只留"不检查来源 + 有危险接收点"的：检查了来源的外站发不进去，
// 没有接收点的打通了也没用，两类都报出来只是噪声。
func riskyMessageHandlers(cw *crawler.Crawler) map[string][]crawler.MessageHandler {
	all := cw.MessageHandlers()
	if len(all) == 0 {
		return nil
	}
	out := map[string][]crawler.MessageHandler{}
	for page, hs := range all {
		var keep []crawler.MessageHandler
		for _, h := range hs {
			if h.Risky() {
				keep = append(keep, h)
			}
		}
		if len(keep) > 0 {
			out[page] = keep
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// reportBudget 在请求预算见底时说清楚。
//
// 预算耗尽是最隐蔽的一种"没扫到"：客户端对之后每个请求都返回"预算已用尽"，
// 抓取当成抓取失败记一笔，侦察和 DOM 检测则什么都发现不了——全程没有一句话
// 提到预算，最后报告照样写"未发现漏洞"。
func reportBudget(cfg *config.Config, cli *httpx.Client, sink Sink) {
	if cfg.MaxRequests <= 0 {
		return
	}
	if cli.Remaining() > 0 {
		return
	}
	sink.Log("")
	sink.Log("注意: 请求预算 (%d) 已经用尽，扫描是在半途停下的。", cfg.MaxRequests)
	sink.Log("      预算见底之后，后面的注入点侦察和 DOM 检测都发不出请求，")
	sink.Log("      等于那部分完全没有扫过——不能据此认为它们没有问题。")
}

// reportCaps 在上限真的把抓取截断时说明情况。
//
// 不说的话，结尾那句"未发现漏洞"会被理解成"这个站点是干净的"，
// 而实际情况是扫描器只看了其中一部分。
func reportCaps(cfg *config.Config, cw *crawler.Crawler, sink Sink) {
	byPages, byDepth := cw.Capped()
	hostDropped, hostCaps := cw.HostCapped()
	ppDropped, ppLimit := cw.PassiveCapped()
	_, jsQuota, jsUnread, jsLimit := cw.ScriptBudget()
	_, deepOver, deepLimit, deepShare := cw.DeepBudget()
	lateCapped := cw.LateSeedsCapped()
	wk := cw.WellKnownStats()
	wkDropped := wellKnownDropped(wk)
	if byPages == 0 && byDepth == 0 && hostDropped == 0 && ppDropped == 0 &&
		jsQuota == 0 && jsUnread == 0 && deepOver == 0 && lateCapped == 0 &&
		wkDropped == 0 && wk.UnreadSitemaps == 0 {
		return
	}
	sink.Log("")
	capped := byPages > 0 || byDepth > 0 || hostDropped > 0 || ppDropped > 0 ||
		jsQuota > 0 || deepOver > 0 || lateCapped > 0 || wkDropped > 0 || wk.UnreadSitemaps > 0
	if capped {
		sink.Log("注意: 本次抓取被上限截断，结论只覆盖已抓到的部分。")
	} else {
		sink.Log("注意: 有内容没能取到，结论只覆盖已抓到的部分。")
	}
	if byPages > 0 {
		sink.Log("      有 %d 个已发现的地址因页数上限（最多页数 %d）没有抓取。", byPages, cfg.MaxPages)
	}
	if byDepth > 0 {
		sink.Log("      有 %d 个地址因深度上限（抓取深度 %d）没有展开。", byDepth, cfg.MaxDepth)
	}
	if hostDropped > 0 {
		sink.Log("      有 %d 个地址因单主机页数上限（每主机页数 %d）没有抓取，主要在: %s。",
			hostDropped, cw.MaxPagesPerHost, hostCapNames(hostCaps))
		sink.Log("      这一道跟「最多页数」是两回事，调大「最多页数」对它没有作用。")
	}
	if ppDropped > 0 {
		sink.Log("      归档里另有 %d 个不同端点因配额（%d）被整个丢弃，连注入点都不会登记。", ppDropped, ppLimit)
	}
	if jsQuota > 0 {
		sink.Log("      另有 %d 个站内脚本因配额（上限 %d）没轮到读取。", jsQuota, jsLimit)
	}
	if jsUnread > 0 {
		sink.Log("      另有 %d 个站内脚本重试后仍然没能读取（超时、被拦或体积超限）。", jsUnread)
	}
	if deepOver > 0 {
		sink.Log("      另有 %d 个惰性分包或 source map 因深挖配额（全局 %d，每主机 %d）没有取回。",
			deepOver, deepLimit, deepShare)
	}
	if lateCapped > 0 {
		sink.Log("      抓取主体结束后才到的归档种子里，有 %d 个因后到种子的页数预算没有抓取。", lateCapped)
	}
	if wkDropped > 0 || wk.UnreadSitemaps > 0 {
		sink.Log("      robots.txt / sitemap 里另有约 %d 个入口没有采纳。", wkDropped)
	}
	if byPages > 0 || byDepth > 0 || hostDropped > 0 || lateCapped > 0 {
		sink.Log("      因页数或深度没抓的那些地址，其参数仍然登记为注入点并会被检测。")
	}
	if capped {
		sink.Log("      想扫全就加大对应上限重跑，同时注意请求预算 (%d) 这道总闸。", cfg.MaxRequests)
	}
}

// hostCapNames 把少抓得最多的几个主机拼成一句，最多列三个。
func hostCapNames(hosts []crawler.HostCap) string {
	var parts []string
	for i, h := range hosts {
		if i >= 3 {
			break
		}
		parts = append(parts, h.Host)
	}
	out := strings.Join(parts, "、")
	if len(hosts) > 3 {
		out += fmt.Sprintf(" 等共 %d 个主机", len(hosts))
	}
	return out
}

// ledgerHostsShown / ledgerFoldsShown 是说明行里最多点名几个主机 / 几类折叠。
const (
	ledgerHostsShown = 5
	ledgerFoldsShown = 3
)

// reportLedger 把抓取账目说成几行"说明:"（不是截断，不进 Any()）：
// 发现的地址为什么没抓，以及（只在退化的扫描里）抓取健康度。
func reportLedger(d *report.Diagnostics, pages int, sink Sink) {
	if d == nil {
		return
	}
	var lines []string
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }

	if d.Fetch != nil && (d.Fetch.Failures > 0 || pages <= 1 || d.NoUsablePage()) {
		s := fmt.Sprintf("说明: 页面抓取 %d 次，其中 %d 次没有拿到响应", d.Fetch.Attempts, d.Fetch.Failures)
		if len(d.Fetch.Errors) > 0 {
			var parts []string
			for _, e := range d.Fetch.Errors {
				parts = append(parts, fmt.Sprintf("%s %d 次", failClassName(e.Class), e.Count))
			}
			s += ": " + strings.Join(parts, ", ")
		}
		lines = append(lines, s+"。")
	}
	if c := d.Crawl; c != nil {
		if c.OutOfScope > 0 {
			var hs []string
			for i, h := range c.TopHosts {
				if i >= ledgerHostsShown {
					break
				}
				hs = append(hs, fmt.Sprintf("%s (%d)", h.Host, h.Count))
			}
			add("说明: 站点链接到 %d 个授权范围外的地址，没有访问。最多的主机: %s。", c.OutOfScope, strings.Join(hs, ", "))
		}
		if c.Dangerous > 0 {
			add("说明: 有 %d 个地址命中破坏性关键字（登出、删除一类），按只读约定没有访问。", c.Dangerous)
		}
		if c.SigFolded > 0 {
			add("说明: 同模板折叠: 有 %d 个地址属于已经抓满 %d 个实例的端点形状，没有重复抓取（URL 上的参数照常检测）。",
				c.SigFolded, crawler.MaxPagesPerEndpoint)
		}
		if c.LeftoverAtStop > 0 || c.LeftoverSeeds > 0 {
			add("说明: 扫描被中断时，还有 %d 个已发现的地址排在队列里没来得及抓取（另有 %d 个后到的种子）。",
				c.LeftoverAtStop, c.LeftoverSeeds)
		}
	}
	if len(lines) == 0 {
		return
	}
	sink.Log("")
	for _, l := range lines {
		sink.Log("%s", l)
	}
}

// failClassName 是失败原因类别在说明行里的叫法。
func failClassName(class string) string {
	switch class {
	case report.ErrClassDNS:
		return "域名解析失败"
	case report.ErrClassRefused:
		return "连接被拒绝"
	case report.ErrClassReset:
		return "连接被重置"
	case report.ErrClassTimeout:
		return "超时"
	case report.ErrClassTLS:
		return "TLS 握手失败"
	case report.ErrClassBudget:
		return "预算已用尽"
	}
	return "其他错误"
}

// wellKnownDropped 是 robots.txt / sitemap 因采纳上限没采纳的入口数（上界）。
func wellKnownDropped(wk crawler.WellKnownStats) int {
	n := wk.PoolDropped
	if wk.Candidates > wk.Adopted {
		n += wk.Candidates - wk.Adopted
	}
	if wk.HostCands > wk.HostSeeds {
		n += wk.HostCands - wk.HostSeeds
	}
	return n
}
