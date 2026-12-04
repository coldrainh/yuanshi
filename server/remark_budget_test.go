package server

import (
	"strings"
	"testing"

	"github.com/coldrainh/yuanshi/db"
)

// 赏金任务的备注要过 normalizeRemark（上限 db.MaxTaskRemarkRunes），而截断时会追加
// "…" 标记。截断预算必须扣除标记长度，否则截断后结果超过上限，任务创建被拒。
func TestRemarkTruncateBudgetStaysUnderLimit(t *testing.T) {
	budget := remarkTruncateBudget()
	if budget != db.MaxTaskRemarkRunes-truncateSuffixRunes {
		t.Fatalf("预算 %d 应等于上限 %d - 标记 %d", budget, db.MaxTaskRemarkRunes, truncateSuffixRunes)
	}
	for _, n := range []int{0, 1, 100, 1999, 2000, 2001, 5000} {
		long := strings.Repeat("界", n)
		got := truncateRunes(long, budget)
		nGot := len([]rune(got))
		if nGot > db.MaxTaskRemarkRunes {
			t.Fatalf("n=%d: 截断后 %d 个字符，超过上限 %d", n, nGot, db.MaxTaskRemarkRunes)
		}
		if n <= budget {
			if got != long {
				t.Fatalf("n=%d: 未达预算不应截断", n)
			}
		} else if !strings.HasSuffix(got, "…") {
			t.Fatalf("n=%d: 超预算应带截断标记", n)
		}
	}
}
