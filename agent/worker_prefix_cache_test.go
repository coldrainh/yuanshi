package agent

import (
	"strings"
	"testing"

	"github.com/coldrainh/yuanshi/db"
)

// 意图块、资产块、工作目录、启动指令 —— 这些是 worker 执行漏洞挖掘的**全部依据**。
// 改动把它们从 system 挪到 user，必须保证：内容一字不差、仍在模型视野内、
// system 前缀变得稳定（缓存可复用）。
func TestIntentMovesToUserWithoutLosingContent(t *testing.T) {
	intent := &db.Node{
		ID:      1292,
		Payload: []byte(`{"summary":"继续 XSS 全量覆盖扫描：取本批 12 个域，逐域调用 xss_scan","asset_ids":[1,2,3]}`),
	}
	runDir := "/root/Yuanshi/data/tasks/1/i1292"
	overview := "【全局探索态势】..."

	// 新结构：system 只留稳定内容
	system := workerSystem("127.0.0.1:8788", "", "/root/Yuanshi")
	if c := constraintBlock(nil); c != "" {
		system += c
	}

	// user 首条消息：意图块 + 资产块 + runDir + 启动指令 + overview
	intentTurn := renderIntentTask(intent)
	intentTurn += "\n\n本意图 asset_ids 对应的目标资产：\n[1,2,3]"
	intentTurn += renderRunDirHint(runDir)
	intentTurn += "\n\n开始执行上面这条意图：只做它、只产生事实、assets、finding、做完即停。"
	user := intentTurn + overview

	// ① 意图相关的全部关键内容必须在 user 里
	for _, want := range []string{
		"继续 XSS 全量覆盖扫描",
		"1292",
		"本意图 asset_ids 对应的目标资产",
		runDir,
		"开始执行上面这条意图",
		overview,
	} {
		if !strings.Contains(user, want) {
			t.Fatalf("user 消息缺少关键内容 %q", want)
		}
	}
	// ② system 里不得残留意图级内容（否则前缀不稳定）
	for _, leak := range []string{"继续 XSS 全量覆盖扫描", "1292", "/tasks/", runDir, "asset_ids"} {
		if strings.Contains(system, leak) {
			t.Fatalf("system 里仍含意图级内容 %q，会破坏前缀缓存", leak)
		}
	}
	// ③ system 仍包含角色/规约等稳定内容，模型不会失去行为约束
	if !strings.Contains(system, "执行者") {
		t.Fatal("system 应保留角色定义")
	}
	if !strings.Contains(system, "中间产物输出规约") {
		t.Fatal("system 应保留产物规约")
	}
}

// 同一任务下，不同意图的 system 必须逐字节相同 —— 这是缓存命中的直接前提。
func TestSystemStableAcrossIntents(t *testing.T) {
	a := &db.Node{ID: 1, Payload: []byte(`{"summary":"测 A 站反射型 XSS","asset_ids":[]}`)}
	b := &db.Node{ID: 2, Payload: []byte(`{"summary":"测 B 站 DOM 型 XSS 与存储型","asset_ids":[9,10]}`)}

	sa := workerSystem("127.0.0.1:8788", "", "/root/Yuanshi") + constraintBlock(nil)
	sb := workerSystem("127.0.0.1:8788", "", "/root/Yuanshi") + constraintBlock(nil)
	if sa != sb {
		t.Fatal("同一任务不同意图的 system 必须逐字节相同，否则前缀缓存无法命中")
	}
	// 意图内容差异体现在 user，不影响 system
	if renderIntentTask(a) == renderIntentTask(b) {
		t.Fatal("不同意图的 user 块应不同")
	}
}

// runDir 提示必须在 user，且内容正确 —— worker 要靠它写中间产物。
func TestRunDirHintInUser(t *testing.T) {
	runDir := "/root/Yuanshi/data/tasks/7/i2565"
	hint := renderRunDirHint(runDir)
	if !strings.Contains(hint, runDir) {
		t.Fatal("runDir 提示缺失，worker 将不知道往哪写产物")
	}
	sys := workerSystem("127.0.0.1:8788", "", "/root/Yuanshi")
	if strings.Contains(sys, runDir) || strings.Contains(sys, "/tasks/") {
		t.Fatal("system 里不应含意图级路径")
	}
	if renderRunDirHint("") != "" {
		t.Fatal("空 runDir 应返回空串")
	}
}
