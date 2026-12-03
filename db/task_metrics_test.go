package db

import (
	"fmt"
	"testing"
	"time"
)

// 详情侧 TaskMetrics 与列表侧 TaskListMetricsAll 必须给出同一份数字。
// 两处展示的是同一个「本任务 token 总量」；口径一旦分叉就是线上 bug，
// 而历史上正是详情侧干脆没填，导致详情页 token 恒为 0。
func TestTaskMetricsMatchesListAggregate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	// 必须用 t.Cleanup 关连接，不能 defer：defer 在本函数 return 时执行，而
	// t.Cleanup 注册的清理回调在那之后才跑 —— 顺序反了，清理时连接已关闭，
	// DeleteTask 会静默失败，在真实库里留下垃圾任务（曾因此残留 3 条
	// metrics-consistency-* 任务）。t.Cleanup 是后进先出，先注册关连接，
	// 再注册删任务，删任务就会先于关连接执行。
	t.Cleanup(func() { _ = d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("metrics-consistency-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// 删任务同样交给 t.Cleanup，并检查错误：静默失败正是上次残留的成因。
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("cleanup task %d: %v", task.ID, err)
		}
	})

	// 造两条 result 活动：token 聚合只认 kind='result'。
	store := d.Exploration(task.ExplorationID)
	for _, u := range [][4]int{{1000, 50, 800, 0}, {2000, 60, 1500, 0}} {
		in, out, cr, cw := u[0], u[1], u[2], u[3]
		if _, err := store.AppendActivity(Activity{
			Kind: "result", Summary: "s", Detail: "d",
			InputTokens: &in, OutputTokens: &out,
			CacheReadTokens: &cr, CacheWriteTokens: &cw,
		}); err != nil {
			t.Fatalf("append activity: %v", err)
		}
	}

	all, err := d.TaskListMetricsAll()
	if err != nil {
		t.Fatalf("list metrics: %v", err)
	}
	one, err := d.TaskMetrics(fmt.Sprintf("%d", task.ID))
	if err != nil {
		t.Fatalf("single metrics: %v", err)
	}
	want, ok := all[task.ExplorationID]
	if !ok {
		t.Fatalf("list metrics 缺少任务 %d", task.ExplorationID)
	}
	if one.Tokens != want.Tokens {
		t.Fatalf("token 口径不一致：single=%+v list=%+v", one.Tokens, want.Tokens)
	}
	if one.Goals != want.Goals || one.RunningIntents != want.RunningIntents {
		t.Fatalf("聚合不一致：single=%+v list=%+v", one, want)
	}
	// 聚合确实算到了数。否则两边都是 0 也会「一致」，这条断言就没意义了。
	if one.Tokens.CacheReadTokens != 2300 || one.Tokens.InputTokens != 3000 {
		t.Fatalf("token 聚合结果不对：%+v", one.Tokens)
	}
}

// 不存在的任务必须报错，而不是返回零值——否则详情页会把「查不到」显示成「全 0」。
func TestTaskMetricsMissingTaskErrors(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if _, err := d.TaskMetrics("999999999"); err == nil {
		t.Fatal("不存在的任务应返回错误，而不是零值")
	}
}
