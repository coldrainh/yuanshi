package rscan

import (
	"net"
	"sort"
	"strings"

	"github.com/coldrainh/yuanshi/internal/rscan/config"
	"github.com/coldrainh/yuanshi/internal/rscan/crawler"
	"github.com/coldrainh/yuanshi/internal/rscan/httpx"
	"github.com/coldrainh/yuanshi/internal/rscan/report"
	"github.com/coldrainh/yuanshi/internal/rscan/scanner"
)

// 这一层只做"看见"和"说出来"，不参与任何放行或截断的决定：
// 读的都是各闸门本来就在记的计数，不改变哪些地址被抓、哪些请求被发。

// maxHostCapsKept 是留档里最多记几个"少抓得最多"的主机。
const maxHostCapsKept = 8

// maxRateHostsKept 是留档里最多记几个被限速的主机。
const maxRateHostsKept = 8

// collectCoverage 把各道上限的截断情况汇成一份留档，一道都没卡住时返回 nil。
func collectCoverage(cfg *config.Config, cw *crawler.Crawler, cli *httpx.Client) *report.Coverage {
	byPages, byDepth := cw.Capped()
	hostDropped, hostCaps := cw.HostCapped()
	ppDropped, _ := cw.PassiveCapped()
	_, jsQuota, jsUnread, _ := cw.ScriptBudget()
	_, deepOver, _, _ := cw.DeepBudget()
	wk := cw.WellKnownStats()

	cov := &report.Coverage{
		PagesCapped:      byPages,
		DepthCapped:      byDepth,
		HostPagesCapped:  hostDropped,
		PassiveDropped:   ppDropped,
		ScriptsOverQuota: jsQuota,
		ScriptsUnread:    jsUnread,
		DeepOverQuota:    deepOver,
		LateSeedsCapped:  cw.LateSeedsCapped(),
		WellKnownDropped: wellKnownDropped(wk),
		SitemapsUnread:   wk.UnreadSitemaps,
		FacetSkipped:     cw.FacetSkipped(),
		RouteCollapsed:   cw.RouteCollapsed(),
		BudgetExhausted:  cfg.MaxRequests > 0 && cli.Remaining() <= 0,
	}
	cov.CapAdvice = cw.CapAdvice()
	for i, h := range hostCaps {
		if i >= maxHostCapsKept {
			break
		}
		cov.HostCaps = append(cov.HostCaps, report.HostCap{Host: h.Host, Dropped: h.Dropped})
	}
	// 只有真的被截断了才写留档。有意折叠的计数（分面导航、取值路由）只在同时有截断时
	// 随之带上：单独存在时不写，读报告的一方拿"有没有 coverage 这一项"当截断的标志。
	if !cov.Any() {
		return nil
	}
	return cov
}

// withQueryProbeOff 把"哪些主机的 DOM 查询串探测因持续被拦而停掉了"并进覆盖留档。
func withQueryProbeOff(cov *report.Coverage, names []string, total int) *report.Coverage {
	if total <= 0 && len(names) == 0 {
		return cov
	}
	if cov == nil {
		cov = &report.Coverage{}
	}
	cov.QueryProbeOffHosts = append([]string(nil), names...)
	cov.QueryProbeOffCount = max(total, len(names))
	return cov
}

// queryProbeReporter 是扫描器里"哪些主机的 DOM 查询串轮被省掉了"的只读视图。
type queryProbeReporter interface {
	QueryProbeOffHosts() (names []string, total int)
}

// queryProbeCoverage 只在 DOM 阶段确实跑过时才把查询串探测被停掉的主机并进留档。
//
// 无条件并入会凭空多出一个 coverage 键：--no-dom、浏览器起不来、扫描在 DOM 阶段
// 之前被中断，这些情形下并没有什么 DOM 查询串探测被"停掉"。
func queryProbeCoverage(cov *report.Coverage, domRan bool, r queryProbeReporter) *report.Coverage {
	if !domRan || r == nil {
		return cov
	}
	names, total := r.QueryProbeOffHosts()
	return withQueryProbeOff(cov, names, total)
}

// collectDiagnostics 取抓取账目。账目全是计数和有界的名单，读它不发请求。
func collectDiagnostics(cfg *config.Config, cw *crawler.Crawler) *report.Diagnostics {
	return cw.Diagnostics(siblingPredicate(cfg))
}

// sharedHostingSuffixes 是"很多互不相干的租户共用的域名后缀"。
//
// alice.github.io 和 bob.github.io 同属 github.io，却是两个不同的主人，
// 不能因此当作"兄弟主机"提示使用者纳入扫描范围（那等于诱导他去扫别人的站点）。
var sharedHostingSuffixes = map[string]bool{
	"github.io": true, "githubusercontent.com": true, "gitlab.io": true, "bitbucket.io": true,
	"herokuapp.com": true, "herokudns.com": true, "amazonaws.com": true, "cloudfront.net": true,
	"azurewebsites.net": true, "azureedge.net": true, "cloudapp.net": true, "trafficmanager.net": true,
	"blob.core.windows.net": true, "windows.net": true, "appspot.com": true, "web.app": true,
	"firebaseapp.com": true, "netlify.app": true, "netlify.com": true, "vercel.app": true,
	"now.sh": true, "pages.dev": true, "workers.dev": true, "onrender.com": true, "fly.dev": true,
	"railway.app": true, "surge.sh": true, "glitch.me": true, "repl.co": true, "replit.app": true,
	"blogspot.com": true, "wordpress.com": true, "wixsite.com": true, "weebly.com": true,
	"tumblr.com": true, "myshopify.com": true, "shopifypreview.com": true, "squarespace.com": true,
	"ngrok.io": true, "ngrok-free.app": true, "elasticbeanstalk.com": true, "oraclecloud.com": true,
	"myqcloud.com": true, "aliyuncs.com": true, "vercel.dev": true, "deno.dev": true,
}

// siblingPredicate 返回"这个站外主机是不是目标的兄弟主机"的判断。
func siblingPredicate(cfg *config.Config) func(host string) bool {
	isIP := func(h string) bool { return net.ParseIP(strings.Trim(h, "[]")) != nil }
	domains := map[string]bool{}
	for _, t := range cfg.Targets {
		if h := targetHost(t); h != "" && !isIP(h) {
			if d := registrableDomain(h); !sharedHostingSuffixes[d] {
				domains[d] = true
			}
		}
	}
	return func(host string) bool {
		return !isIP(host) && domains[registrableDomain(host)]
	}
}

// targetHost 取目标写法里的主机名：兼容 https://a.b/x、a.b、*.a.b 几种写法。
func targetHost(t string) string {
	t = strings.TrimSpace(t)
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	t = strings.TrimPrefix(t, "*.")
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if i := strings.LastIndexByte(t, '@'); i >= 0 {
		t = t[i+1:]
	}
	if i := strings.LastIndexByte(t, ':'); i >= 0 && !strings.Contains(t[i:], "]") {
		t = t[:i]
	}
	return strings.ToLower(t)
}

// registrableDomain 取可注册域名（简化版，只认一小撮两段式后缀）。
func registrableDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if i := strings.IndexByte(host, ':'); i > 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	twoLevel := map[string]bool{
		"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
		"com.au": true, "net.au": true, "org.au": true,
		"com.br": true, "com.cn": true, "net.cn": true, "org.cn": true,
		"co.jp": true, "co.kr": true, "co.in": true, "com.tw": true,
	}
	if twoLevel[strings.Join(parts[len(parts)-2:], ".")] && len(parts) >= 3 {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

// rateLimitInputs 是汇总限速情况所需的各处计数。
type rateLimitInputs struct {
	HTTP           httpx.RateSnapshot         // 客户端逐主机的应答 / 限速计数
	Probes, Aux    int64                      // 扫描器里因限速无法判断的注入点 / 辅助探测
	ScanHosts      []scanner.HostInconclusive // 其逐主机明细
	PagesLimited   int                        // 爬虫里被限速的页面抓取次数
	PageHosts      []report.HostCount         // 其逐主机明细
	Pages          int                        // 抓到的页面数
	PassiveLimited int64                      // 归档查询被限速的应答数（本移植版不做归档，恒为 0）
}

// withRateLimit 把限速情况并进覆盖留档。
//
// 偶发的几个 429（什么都没丢）不值得说：此时原样返回 cov，读报告的一方
// 与没有这项功能时看到的一样。只有限速持续、或有探测因此没有结论时才带上。
func withRateLimit(cov *report.Coverage, in rateLimitInputs) *report.Coverage {
	hosts := mergeRateHosts(in)
	sustained := in.PagesLimited > 0 && in.Pages <= 1
	for _, h := range sustainedCandidates(in.HTTP) {
		if h.Sustained() {
			sustained = true
		}
	}
	if !sustained && in.Probes == 0 && in.Aux == 0 {
		return cov
	}
	if cov == nil {
		cov = &report.Coverage{}
	}
	cov.RateLimitedRequests = int(in.HTTP.RateLimited)
	cov.RateLimitedHosts = hosts
	cov.ProbesInconclusive = int(in.Probes)
	cov.AuxInconclusive = int(in.Aux)
	cov.RateLimitedPages = in.PagesLimited
	cov.PassiveRateLimited = int(in.PassiveLimited)
	cov.RateLimitSustained = sustained
	return cov
}

// sustainedCandidates 把客户端的逐主机计数换成报告里的主机条目，供判断"持续限速"用（不截断）。
func sustainedCandidates(s httpx.RateSnapshot) []report.RateLimitHost {
	out := make([]report.RateLimitHost, 0, len(s.Hosts))
	for _, h := range s.Hosts {
		out = append(out, report.RateLimitHost{Host: h.Host, Count: int(h.RateLimited), Requests: int(h.Requests)})
	}
	return out
}

// mergeRateHosts 合并三处的逐主机明细，被拒最多的在前，最多 maxRateHostsKept 个。
func mergeRateHosts(in rateLimitInputs) []report.RateLimitHost {
	by := map[string]*report.RateLimitHost{}
	get := func(host string) *report.RateLimitHost {
		h := by[host]
		if h == nil {
			h = &report.RateLimitHost{Host: host}
			by[host] = h
		}
		return h
	}
	for _, h := range in.HTTP.Hosts {
		e := get(h.Host)
		e.Count, e.Requests = int(h.RateLimited), int(h.Requests)
		// 向上取整到秒：目标要 0.5 秒也算 1 秒，不写成 0（0 会被省略，读起来像"没要求"）。
		e.RetryAfterSecs = int((h.RetryAfterMax + 999_999_999) / 1_000_000_000)
	}
	for _, h := range in.ScanHosts {
		e := get(h.Host)
		e.Inconclusive, e.Aux = h.Probes, h.Aux
	}
	for _, h := range in.PageHosts {
		get(h.Host).Pages = h.Count
	}
	out := make([]report.RateLimitHost, 0, len(by))
	for _, h := range by {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if x, y := a.Inconclusive+a.Aux, b.Inconclusive+b.Aux; x != y {
			return x > y
		}
		if a.Pages != b.Pages {
			return a.Pages > b.Pages
		}
		return a.Host < b.Host
	})
	if len(out) > maxRateHostsKept {
		out = out[:maxRateHostsKept]
	}
	return out
}

// reportRateLimit 在扫描结束时说一声目标限速的情况。没有限速痕迹就什么都不说。
func reportRateLimit(cov *report.Coverage, in rateLimitInputs, sink Sink) {
	if cov.RateLimitNotable() {
		lines := strings.Split(cov.RateLimitText(), "\n")
		sink.Log("")
		for i, ln := range lines {
			if i > 0 {
				ln = "      " + strings.TrimSpace(ln)
			}
			sink.Log("%s", ln)
		}
		return
	}
	if in.HTTP.RateLimited > 0 {
		sink.Log("")
		sink.Log("提示: 目标对 %d 个请求（共 %d 个应答）返回了限速响应 (HTTP 429)，次数不多，没有探测因此无法判断。",
			in.HTTP.RateLimited, in.HTTP.Requests)
	}
}

// pageLimited / pageLimitHosts 是爬虫里被限速的页面抓取统计。
func pageLimited(cw *crawler.Crawler) int {
	n, _ := cw.RateLimitedPages()
	return n
}

func pageLimitHosts(cw *crawler.Crawler) []report.HostCount {
	_, hosts := cw.RateLimitedPages()
	return hosts
}
