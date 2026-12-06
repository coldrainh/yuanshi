package bounty

import (
	"context"
	"net/url"
	"strings"

	"github.com/coldrainh/yuanshi/db"
)

func (c *catalogClient) fetchChaos(ctx context.Context) (db.BountyBatch, error) {
	// ProjectDiscovery publishes the catalog behind the Chaos site's program list.
	//
	// 每条带 domains：该项目按公开语料归属的一级域名。这是 Chaos 唯一能提供的范围
	// 来源——没有它，整条目录只能是只读展示，建不出有目标的测试任务。它只到一级
	// 域名粒度，不含子域粒度的 in/out 排除项，所以下游仍要提示用户核对原项目页。
	var catalog struct {
		Programs []struct {
			Name    string   `json:"name"`
			URL     string   `json:"url"`
			Bounty  *bool    `json:"bounty"`
			Swag    *bool    `json:"swag"`
			Domains []string `json:"domains"`
		} `json:"programs"`
	}
	if err := c.read(ctx, "/dist/data.json?ref=main", &catalog); err != nil {
		return db.BountyBatch{}, err
	}
	if catalog.Programs == nil {
		return db.BountyBatch{}, &providerError{code: "bad_response"}
	}

	batch := db.BountyBatch{Complete: true}
	for _, entry := range catalog.Programs {
		name := strings.TrimSpace(entry.Name)
		link, err := url.Parse(strings.TrimSpace(entry.URL))
		if err != nil || link.Hostname() == "" || link.User != nil || (link.Scheme != "https" && link.Scheme != "http") ||
			name == "" || strings.ContainsRune(name, 0) || entry.Bounty == nil {
			return db.BountyBatch{}, &providerError{code: "bad_response"}
		}
		// Chaos has no program ID. The original URL identifies an entry across name changes.
		programURL := link.String()
		if !*entry.Bounty {
			batch.Issues = append(batch.Issues, bountyIssue(programURL, entry.Bounty))
			continue
		}
		batch.Programs = append(batch.Programs, db.BountySnapshot{
			Program: db.BountyProgram{
				ExternalID: programURL, Name: name, URL: programURL, Visibility: "public", Kind: "bounty",
				Status: db.BountyUnknown, SubmissionStatus: db.BountyUnknown, Participation: db.BountyUnknown,
			},
			Scopes: chaosScopes(entry.Domains, *entry.Bounty),
		})
	}
	return batch, nil
}

// chaosScopes 把 Chaos 的 domains 转成 in-scope 条目（一级域名粒度）。
//
// 脏值丢掉而不是让整批失败：目录是公开众包的，出现过空串、带路径、重复的条目；
// 而 provider 层任何一条非法记录都会把整个 batch 判成 bad_response，等于为了一个
// 域名把 800 条目录废掉。asset_type 用 domain，让下游的说明行与拦截规则映射都
// 能认出来。
func chaosScopes(domains []string, bounty bool) []db.BountyScope {
	if len(domains) == 0 {
		return nil
	}
	scopes := make([]db.BountyScope, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))
	for _, raw := range domains {
		domain := strings.ToLower(strings.TrimSpace(raw))
		if domain == "" || strings.ContainsAny(domain, " \t\r\n/") {
			continue
		}
		if _, dup := seen[domain]; dup {
			continue
		}
		seen[domain] = struct{}{}
		eligible := bounty
		scopes = append(scopes, db.BountyScope{
			Item: domain, AssetType: "domain", Stance: "in", BountyEligible: &eligible,
		})
	}
	if len(scopes) == 0 {
		return nil
	}
	return scopes
}
