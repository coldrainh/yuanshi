package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/coldrainh/yuanshi/selfupdate"
)

const updateSettingsKey = "update.network"

type updateSettings struct {
	Proxy string `json:"proxy"`
	// GitHubToken 是可选的只读令牌，用来提升 api.github.com 的配额。
	// 匿名是每 IP 每小时 60 次，按出口 IP 算 —— 在 NAT、企业网关、共享代理
	// 后面很容易被别人耗光，表现为"我从没查过却报限流"。配了它升到 5000 次。
	GitHubToken string `json:"github_token"`
}

func (cfg *updateSettings) validate() error {
	cfg.Proxy = strings.TrimSpace(cfg.Proxy)
	if _, err := selfupdate.ParseProxy(cfg.Proxy); err != nil {
		return err
	}
	cfg.GitHubToken = strings.TrimSpace(cfg.GitHubToken)
	// GitHub token 是 ASCII 定长串（ghp_/github_pat_ 前缀），出现别的字符
	// 基本是复制时把说明文字一起粘进来了。这类值发出去只会得到 401，
	// 在这里挡掉比让使用者对着"令牌无效"猜要快。
	for _, r := range cfg.GitHubToken {
		if r < 0x21 || r > 0x7e {
			return fmt.Errorf("GitHub 令牌只能包含可见 ASCII 字符（不要带空格或换行）")
		}
	}
	return nil
}

func (s *Server) loadUpdateSettings() (updateSettings, error) {
	cfg := updateSettings{}
	raw, ok, err := s.m.pg.GetSetting(updateSettingsKey)
	if err != nil {
		return cfg, fmt.Errorf("读取更新网络设置失败: %w", err)
	}
	if ok {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return cfg, fmt.Errorf("更新网络设置格式无效")
		}
	}
	if err := cfg.validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (s *Server) getUpdateSettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.loadUpdateSettings()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, cfg)
}

func (s *Server) putUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var cfg updateSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&cfg); err != nil {
		writeErr(w, 400, "更新网络设置格式无效")
		return
	}
	if err := cfg.validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.pg.SetSettingContext(r.Context(), updateSettingsKey, string(raw)); err != nil {
		writeErr(w, 500, "保存更新网络设置失败")
		return
	}
	writeJSON(w, 200, cfg)
}

// Capture one effective proxy for both release discovery and all asset downloads.
// A different proxy bypasses cached success/error results from the previous route.
// updateClient 返回更新用的 HTTP 客户端、缓存键与 GitHub 令牌。
//
// 缓存键把"有没有令牌"算进去：同一出口 IP 上，匿名查询撞限流后再配上令牌，
// 若沿用旧缓存键就会继续返回那个错误结果，使用者会以为配了也没用。
func (s *Server) updateClient() (*http.Client, string, string, error) {
	cfg, err := s.loadUpdateSettings()
	if err != nil {
		return nil, "", "", err
	}
	client, err := selfupdate.NewClient(cfg.Proxy)
	if err != nil {
		return nil, "", "", err
	}
	key := cfg.Proxy
	if cfg.GitHubToken != "" {
		// 只把令牌的指纹放进键里，不把令牌本身留在内存中的缓存键上。
		sum := sha256.Sum256([]byte(cfg.GitHubToken))
		key += fmt.Sprintf("|gh:%x", sum[:4])
	}
	return client, key, cfg.GitHubToken, nil
}
