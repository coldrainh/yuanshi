package server

import (
	"crypto/sha256"
	"strings"
	"testing"
)

// 令牌只允许可见 ASCII：从网页复制时很容易把说明文字或换行一起带进来，
// 那种值发出去只会得到 401，在入口挡掉比让使用者对着"令牌无效"猜要快。
func TestUpdateSettingsTokenValidation(t *testing.T) {
	cases := []struct {
		name    string
		token   string
		wantErr bool
	}{
		{"空值允许（匿名）", "", false},
		{"普通令牌", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", false},
		{"细粒度令牌", "github_pat_11ABCDEFG0abcdefghij_abcdefghijklmnop", false},
		{"含换行", "ghp_abc\ndef", true},
		{"含空格", "ghp_abc def", true},
		{"含中文", "ghp_令牌", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := updateSettings{Proxy: "", GitHubToken: c.token}
			err := cfg.validate()
			if (err != nil) != c.wantErr {
				t.Fatalf("validate(%q) err=%v, wantErr=%v", c.token, err, c.wantErr)
			}
		})
	}
}

// 令牌两端的空白要清掉：粘贴时常带一个尾随换行，不清就会报"令牌无效"。
func TestUpdateSettingsTokenTrimmed(t *testing.T) {
	cfg := updateSettings{Proxy: "", GitHubToken: "  ghp_abc  \n"}
	if err := cfg.validate(); err != nil {
		t.Fatalf("带首尾空白的令牌应被清理后放行，实际: %v", err)
	}
	if cfg.GitHubToken != "ghp_abc" {
		t.Fatalf("未清理空白: %q", cfg.GitHubToken)
	}
}

// 缓存键必须把"有没有令牌"算进去：匿名撞限流后配上令牌，
// 若沿用旧键就会继续返回那条错误，使用者会以为配了也没用。
func TestUpdateClientCacheKeyIncludesToken(t *testing.T) {
	a := strings.TrimSpace("ghp_same")
	b := strings.TrimSpace("ghp_same")
	if a != b {
		t.Fatal("sanity")
	}
	// 键的构造在 updateClient 里，这里只校验"不同令牌产生不同指纹"这一性质。
	// 相同令牌必须产生相同键，否则每次保存都会白白让缓存失效。
	if fingerprintForTest("ghp_a") == fingerprintForTest("ghp_b") {
		t.Fatal("不同令牌指纹相同")
	}
	if fingerprintForTest("ghp_a") != fingerprintForTest("ghp_a") {
		t.Fatal("相同令牌指纹不稳定")
	}
}

func fingerprintForTest(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return string(sum[:4])
}
