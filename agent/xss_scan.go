package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/rscan"
	"github.com/Autumn-27/artex/internal/rscan/model"
	actool "github.com/Autumn-27/norma/tool"
)

// xssScan exposes the bundled rscan XSS engine as a per-task tool. It runs the
// engine synchronously (a scan can take minutes) and records every finding via
// the task's FindingRecorder, reusing ARTEX's existing evidence pipeline.
func (t *ToolSet) xssScan() actool.CoreTool {
	return writeTool("xss_scan",
		"对任务授权范围内的目标运行 XSS 扫描（反射型、DOM 型、存储型、客户端模板注入），结果自动登记为漏洞。\n"+
			"默认只发无害探针判断注入点与回显上下文，不发送攻击载荷、不触发 WAF；confirm=true 时才发送攻击载荷并用无头浏览器确认执行（仅建议自有测试环境）。\n"+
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
		}, "targets"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return t.runXSSScan(ctx, in)
		})
}

type xssScanArgs struct {
	Targets   []string `json:"targets"`
	Confirm   bool     `json:"confirm"`
	EnableDOM *bool    `json:"enable_dom"`
	MaxPages  int      `json:"max_pages"`
	MaxDepth  int      `json:"max_depth"`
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

	enableDOM := true
	if a.EnableDOM != nil {
		enableDOM = *a.EnableDOM
	}

	opts := rscan.Options{
		Targets:      allowed,
		Confirm:      a.Confirm,
		EnableDOM:    enableDOM,
		EnableStored: true,
		TestCombo:    true,
		MaxPages:     a.MaxPages,
		MaxDepth:     a.MaxDepth,
		Logf:         func(format string, args ...any) { log.Printf("[xss_scan] "+format, args...) },
	}

	findings, scanErr := rscan.Scan(ctx, opts)
	if scanErr != nil {
		return actool.Errorf(fmt.Sprintf("扫描失败: %v", scanErr)), nil
	}

	reported, ids, reportErr := t.reportFindings(ctx, findings)
	if reportErr != nil {
		return actool.Errorf(fmt.Sprintf("扫描完成但上报失败: %v", reportErr)), nil
	}

	result := map[string]any{
		"targets":      allowed,
		"rejected":     rejected,
		"findings":     len(findings),
		"reported":     reported,
		"reported_ids": ids,
		"note":         "默认只发无害探针；confirm 模式才发送攻击载荷。",
	}
	raw, _ := json.Marshal(result)
	return actool.Text(fmt.Sprintf("xss_scan finished: %s", raw)), nil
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

// reportFindings 把 rscan 的发现写入 ARTEX 的漏洞管线，返回上报条数与 finding ID。
func (t *ToolSet) reportFindings(ctx context.Context, findings []*model.Finding) (int, []int64, error) {
	var ids []int64
	for _, f := range findings {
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
			return len(ids), ids, err
		}
		ids = append(ids, recorded.NodeID)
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
