package bounty

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/coldrainh/yuanshi/db"
)

type bugcrowdEngagement struct {
	ID         string `json:"id"`
	Attributes struct {
		Code      string `json:"code"`
		State     string `json:"state"`
		Name      string `json:"name"`
		Type      string `json:"engagement_type"`
		UpdatedAt string `json:"updated_at"`
	} `json:"attributes"`
}

type bugcrowdPage struct {
	Data       *[]bugcrowdEngagement `json:"data"`
	Pagination *struct {
		HasMore *bool `json:"has_more"`
	} `json:"pagination"`
}

type bugcrowdReward struct {
	Min *int64 `json:"min_cents"`
	Max *int64 `json:"max_cents"`
}

type bugcrowdScope struct {
	EngagementID  string            `json:"engagement_id"`
	UpdatedAt     string            `json:"last_updated_at"`
	VRTVersion    string            `json:"vrt_version"`
	VRTExclusions *[]map[string]any `json:"vrt_exclusions"`
	In            *[]struct {
		Type        string                    `json:"type"`
		Value       string                    `json:"value"`
		Description string                    `json:"description"`
		Rewards     map[string]bugcrowdReward `json:"reward_range"`
	} `json:"in_scope"`
	Out *[]struct {
		Type   string `json:"type"`
		Value  string `json:"value"`
		Reason string `json:"reason"`
	} `json:"out_of_scope"`
}

func (c *catalogClient) bugcrowdPage(ctx context.Context, limit, offset int) (bugcrowdPage, error) {
	var response bugcrowdPage
	err := c.read(ctx, fmt.Sprintf("/v1/engagements?limit=%d&offset=%d", limit, offset), &response)
	if err == nil && (response.Data == nil || response.Pagination == nil || response.Pagination.HasMore == nil) {
		err = &providerError{code: "bad_response"}
	}
	return response, err
}

func bugcrowdStatus(source string) string {
	switch enumKey(source) {
	case "draft":
		return "draft"
	case "launching":
		return "launching"
	case "launchpaused":
		return "launch_paused"
	case "inprogress":
		return "active"
	case "inprogresspaused", "paused":
		return "paused"
	case "finalizing":
		return "finalizing"
	case "completed":
		return "ended"
	case "canceling", "cancelling":
		return "canceling"
	case "canceled", "cancelled":
		return "canceled"
	default:
		return db.BountyUnknown
	}
}

// bugcrowdSubmission mirrors the engagement lifecycle, which is the only
// submission signal exposed by the Hacker API.
func bugcrowdSubmission(source string) string {
	switch enumKey(source) {
	case "inprogress":
		return "accepting"
	case "inprogresspaused", "paused", "launchpaused":
		return "paused"
	case "completed", "canceled", "cancelled", "canceling", "cancelling":
		return "closed"
	case "draft", "launching", "finalizing":
		return "not_open"
	default:
		return db.BountyUnknown
	}
}

func redactedScopeValue(value string) bool {
	return strings.EqualFold(strings.TrimSpace(value), "REDACTED")
}

func bugcrowdScopeSnapshot(program db.BountyProgram, source bugcrowdScope) db.BountySnapshot {
	result := db.BountySnapshot{Program: program}
	if source.In == nil || source.Out == nil {
		result.ScopeCode = "scope_unavailable"
	}
	paid := true
	if source.In != nil {
		for _, item := range *source.In {
			scope := db.BountyScope{Item: item.Value, AssetType: item.Type, Stance: "in", Note: item.Description}
			for _, reward := range item.Rewards {
				if !(reward.Max != nil && *reward.Max > 0) && !(reward.Min != nil && *reward.Min > 0) {
					continue
				}
				scope.BountyEligible = &paid
				if reward.Min != nil && *reward.Min >= 0 {
					min := float64(*reward.Min) / 100
					if result.Program.PayoutMin == nil || min < *result.Program.PayoutMin {
						result.Program.PayoutMin = &min
					}
				}
				if reward.Max != nil && *reward.Max > 0 {
					max := float64(*reward.Max) / 100
					if result.Program.PayoutMax == nil || max > *result.Program.PayoutMax {
						result.Program.PayoutMax = &max
					}
				}
			}
			if redactedScopeValue(item.Value) || redactedScopeValue(item.Description) || strings.TrimSpace(item.Value) == "" {
				result.ScopeCode = "scope_unavailable"
			}
			result.Scopes = append(result.Scopes, scope)
		}
	}
	if source.Out != nil {
		for _, item := range *source.Out {
			if redactedScopeValue(item.Value) || redactedScopeValue(item.Reason) || strings.TrimSpace(item.Value) == "" {
				result.ScopeCode = "scope_unavailable"
			}
			result.Scopes = append(result.Scopes, db.BountyScope{Item: item.Value, AssetType: item.Type, Stance: "out", Note: item.Reason})
		}
	}
	if result.ScopeCode == "" && source.VRTExclusions != nil {
		// The researcher API supplies VRT rules, while the full brief lives on the platform.
		if raw, err := json.MarshalIndent(struct {
			Version    string           `json:"vrt_version,omitempty"`
			Exclusions []map[string]any `json:"vrt_exclusions"`
		}{source.VRTVersion, *source.VRTExclusions}, "", "  "); err == nil {
			result.Program.PolicyText = string(raw)
		}
	}
	return result
}

func (c *catalogClient) fetchBugcrowd(ctx context.Context) (db.BountyBatch, error) {
	const limit = 100
	programs := []bugcrowdEngagement{}
	seen := map[string]bool{}
	for offset := 0; ; {
		response, err := c.bugcrowdPage(ctx, limit, offset)
		if err != nil {
			return db.BountyBatch{}, err
		}
		for _, item := range *response.Data {
			if !validSegment(item.ID) || seen[item.ID] {
				return db.BountyBatch{}, &providerError{code: "bad_response"}
			}
			seen[item.ID] = true
			programs = append(programs, item)
		}
		if !*response.Pagination.HasMore {
			break
		}
		size := len(*response.Data)
		if size == 0 {
			return db.BountyBatch{}, &providerError{code: "bad_response"}
		}
		offset += size
	}

	batch := db.BountyBatch{Complete: true}
	for _, item := range programs {
		var scope bugcrowdScope
		err := c.read(ctx, "/v1/engagements/"+url.PathEscape(item.ID)+"/scope", &scope)
		if err == nil && (scope.EngagementID != item.ID || strings.TrimSpace(item.Attributes.Name) == "") {
			err = &providerError{code: "bad_response"}
		}
		if err != nil {
			switch ConnectionResult(err).Code {
			case "invalid_token", "token_expired", "token_revoked", "insufficient_scope", "hacker_api_disabled", "identity_not_verified", "user_banned":
				return db.BountyBatch{}, err
			}
			batch.Issues = append(batch.Issues, catalogIssue(item.ID, err))
			continue
		}
		a := item.Attributes
		program := db.BountyProgram{ExternalID: item.ID, Name: a.Name, Status: bugcrowdStatus(a.State),
			SubmissionStatus: bugcrowdSubmission(a.State), SourceStatus: a.State,
			Kind: programKind(a.Type), PlatformUpdatedAt: laterTime(suppliedTime(a.UpdatedAt), suppliedTime(scope.UpdatedAt))}
		if validSegment(a.Code) {
			program.URL = "https://bugcrowd.com/engagements/" + url.PathEscape(a.Code)
		}
		snapshot := bugcrowdScopeSnapshot(program, scope)
		if !positive(snapshot.Program.PayoutMin) && !positive(snapshot.Program.PayoutMax) {
			if snapshot.ScopeCode != "" {
				batch.Issues = append(batch.Issues, catalogIssue(item.ID, &providerError{code: snapshot.ScopeCode}))
				continue
			}
			batch.Issues = append(batch.Issues, bountyIssue(item.ID, nil))
			continue
		}
		batch.Programs = append(batch.Programs, snapshot)
	}
	return batch, ctx.Err()
}
