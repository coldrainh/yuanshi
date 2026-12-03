package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// buildBigOverview 造一份"最坏情况"的规划者快照：15 段近 3000 字符的冷区 digest、
// 50 条上千字符的 hint、20 条事实、30 条意图 —— 正是实测线上 worker 首条消息的形状。
func buildBigOverview() map[string]any {
	body := strings.Repeat("探索摘要正文。", 400) // ~2800 字符
	digests := make([]map[string]any, 0, 15)
	for i := 0; i < 15; i++ {
		digests = append(digests, map[string]any{"id": i + 1, "body": body, "member_count": 20})
	}
	hints := make([]map[string]any, 0, 50)
	for i := 0; i < 50; i++ {
		hints = append(hints, map[string]any{"id": i + 1, "state": "active", "text": strings.Repeat("hint 要求。", 200)})
	}
	facts := make([]map[string]any, 0, 20)
	for i := 0; i < 20; i++ {
		facts = append(facts, map[string]any{"id": i + 1, "summary": strings.Repeat("事实摘要。", 120), "from_intent": i})
	}
	intents := make([]map[string]any, 0, 30)
	for i := 0; i < 30; i++ {
		intents = append(intents, map[string]any{"id": 1000 + i, "state": "open", "summary": strings.Repeat("意图摘要。", 200)})
	}
	return map[string]any{
		"task":                map[string]any{"description": "MSRC", "goal": "全量挖掘"},
		"goals":               []map[string]any{{"id": 1, "state": "open", "text": "逐域名 XSS 覆盖"}},
		"hints":               hints,
		"cold_digests":        digests,
		"recent_facts":        facts,
		"open_intents":        intents,
		"recent_done_intents": intents,
		"running_intents":     intents[:2],
		"finding_list":        []map[string]any{{"id": 11, "summary": strings.Repeat("漏洞摘要。", 100)}},
		"facts":               123,
		"findings_total":      3,
		"done_intents_total":  260,
		"frontier_open":       0,
		"related_tasks":       []map[string]any{{"id": 7}},
		"coverage":            map[string]any{"denominator": 400},
	}
}

func TestCompactWorkerOverviewBoundsSize(t *testing.T) {
	data := buildBigOverview()
	raw, _ := json.Marshal(data)
	if len(raw) < 150_000 {
		t.Fatalf("fixture 不够大（%d 字节），测不出压缩效果", len(raw))
	}

	out := compactWorkerOverview(data)
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if len(b) > workerOverviewMaxBytes {
		t.Fatalf("压缩后仍超预算：%d > %d", len(b), workerOverviewMaxBytes)
	}
	// 至少要比原快照小一个量级，否则这次改动等于没做。
	if ratio := float64(len(b)) / float64(len(raw)); ratio > 0.15 {
		t.Fatalf("压缩比过高：%d/%d = %.3f", len(b), len(raw), ratio)
	}
	if _, ok := out["coverage"]; ok {
		t.Fatal("worker 视图不该带 coverage")
	}
	if _, ok := out["related_tasks"]; ok {
		t.Fatal("worker 视图不该带 related_tasks")
	}
	// 计数类信息必须保留：worker 判断"别人测过多少"全靠它们。
	for _, k := range []string{"facts", "findings_total", "done_intents_total", "frontier_open", "task"} {
		if _, ok := out[k]; !ok {
			t.Fatalf("压缩丢掉了必要的 %q", k)
		}
	}
}

func TestCompactWorkerOverviewTruncatesFields(t *testing.T) {
	out := compactWorkerOverview(buildBigOverview())

	hints, _ := out["hints"].([]map[string]any)
	if len(hints) != workerOverviewHints {
		t.Fatalf("hints 条数 = %d, want %d", len(hints), workerOverviewHints)
	}
	text, _ := hints[0]["text"].(string)
	if utf8.RuneCountInString(text) > workerOverviewHintRunes+len("…(截断，全文按 id 取)") {
		t.Fatalf("hint 未截断：%d 字符", utf8.RuneCountInString(text))
	}
	if !strings.Contains(text, "截断") {
		t.Fatal("截断标记丢失，模型会以为拿到的是全文")
	}

	digests, _ := out["cold_digests"].([]map[string]any)
	if len(digests) != workerOverviewDigests {
		t.Fatalf("cold_digests 条数 = %d, want %d", len(digests), workerOverviewDigests)
	}
	if body, _ := digests[0]["body"].(string); utf8.RuneCountInString(body) > workerOverviewDigestRunes+len("…(截断，全文按 id 取)") {
		t.Fatalf("digest body 未截断：%d 字符", utf8.RuneCountInString(body))
	}
}

// renderWorkerGraphOverview 必须容忍空/缺字段的快照（老库、空任务）。
func TestRenderWorkerGraphOverviewDegrades(t *testing.T) {
	if got := renderWorkerGraphOverview(nil); got != "" {
		t.Fatalf("nil 快照应返回空串，got %q", got)
	}
	data := map[string]any{"task": map[string]any{"goal": "x"}}
	out := renderWorkerGraphOverview(data)
	if !strings.Contains(out, "全局探索态势") {
		t.Fatal("正常快照应带态势标题")
	}
	if !strings.Contains(out, `"task"`) {
		t.Fatal("task 字段应保留")
	}
}
