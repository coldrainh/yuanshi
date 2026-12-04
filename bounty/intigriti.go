package bounty

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coldrainh/yuanshi/db"
)

type intigritiEnum struct {
	Value string `json:"value"`
}

type intigritiMoney struct {
	Value    *float64 `json:"value"`
	Currency string   `json:"currency"`
}

type intigritiOverview struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	Status               intigritiEnum  `json:"status"`
	Type                 intigritiEnum  `json:"type"`
	ConfidentialityLevel intigritiEnum  `json:"confidentialityLevel"`
	MinBounty            intigritiMoney `json:"minBounty"`
	MaxBounty            intigritiMoney `json:"maxBounty"`
	WebLinks             struct {
		Detail string `json:"detail"`
	} `json:"webLinks"`
}

type intigritiDetail struct {
	ID                   string        `json:"id"`
	Name                 string        `json:"name"`
	Status               intigritiEnum `json:"status"`
	Type                 intigritiEnum `json:"type"`
	ConfidentialityLevel intigritiEnum `json:"confidentialityLevel"`
	WebLinks             struct {
		Detail string `json:"detail"`
	} `json:"webLinks"`
	Domains struct {
		CreatedAt int64 `json:"createdAt"`
		Content   *[]struct {
			Endpoint    string        `json:"endpoint"`
			Type        intigritiEnum `json:"type"`
			Tier        intigritiEnum `json:"tier"`
			Description string        `json:"description"`
		} `json:"content"`
	} `json:"domains"`
	Rules struct {
		CreatedAt int64 `json:"createdAt"`
		Content   struct {
			Description string `json:"description"`
		} `json:"content"`
	} `json:"rulesOfEngagement"`
}

type intigritiPage struct {
	MaxCount *int                 `json:"maxCount"`
	Records  *[]intigritiOverview `json:"records"`
}

func (c *catalogClient) intigritiPage(ctx context.Context, limit, offset int) (intigritiPage, error) {
	var response intigritiPage
	err := c.read(ctx, fmt.Sprintf("/v1/programs?limit=%d&offset=%d", limit, offset), &response)
	if err == nil && response.Records == nil {
		err = &providerError{code: "bad_response"}
	}
	return response, err
}

func enumKey(value string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '_', '-':
			return -1
		default:
			return r
		}
	}, strings.ToLower(strings.TrimSpace(value)))
}

func programKind(value string) string {
	switch enumKey(value) {
	case "bugbounty", "bugbountyprogram", "bounty", "ondemandbugbounty":
		return "bounty"
	case "vdp", "vulnerabilitydisclosure", "vulnerabilitydisclosureprogram":
		return "vdp"
	case "pentest", "penetrationtest", "ptaas", "hybrid":
		return "other"
	default:
		return db.BountyUnknown
	}
}

func intigritiStatus(value string) string {
	switch enumKey(value) {
	case "wizard", "draft":
		return "draft"
	case "open":
		return "active"
	case "suspended":
		return "paused"
	case "closing":
		return "finalizing"
	case "closed":
		return "ended"
	default:
		return db.BountyUnknown
	}
}

// intigritiSubmission derives the submission state from the program
// lifecycle because the researcher API does not expose a separate field.
func intigritiSubmission(value string) string {
	switch enumKey(value) {
	case "open":
		return "accepting"
	case "suspended":
		return "paused"
	case "closing", "closed":
		return "closed"
	case "wizard", "draft":
		return "not_open"
	default:
		return db.BountyUnknown
	}
}

func epochTime(value int64) *time.Time {
	if value <= 0 {
		return nil
	}
	if value >= 1_000_000_000_000 {
		t := time.UnixMilli(value).UTC()
		return &t
	}
	t := time.Unix(value, 0).UTC()
	return &t
}

func preferSupplied(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}

func positive(amount *float64) bool {
	return amount != nil && *amount > 0
}

func (c *catalogClient) fetchIntigriti(ctx context.Context) (db.BountyBatch, error) {
	const limit = 100
	programs := []intigritiOverview{}
	seen := map[string]bool{}
	for offset := 0; ; {
		response, err := c.intigritiPage(ctx, limit, offset)
		if err != nil {
			return db.BountyBatch{}, err
		}
		for _, item := range *response.Records {
			if !validSegment(item.ID) || seen[item.ID] {
				return db.BountyBatch{}, &providerError{code: "bad_response"}
			}
			seen[item.ID] = true
			programs = append(programs, item)
		}
		size := len(*response.Records)
		offset += size
		if (response.MaxCount != nil && offset >= *response.MaxCount) || (response.MaxCount == nil && size < limit) {
			break
		}
		if size == 0 {
			return db.BountyBatch{}, &providerError{code: "bad_response"}
		}
	}
	type entry struct {
		snapshot *db.BountySnapshot
		issue    *db.BountySyncIssue
	}
	entries := make([]entry, len(programs))
	const workers = 8
	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	workerCount := min(workers, len(programs))
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				idx := int(nextIdx.Add(1) - 1)
				if idx >= len(programs) || ctx.Err() != nil {
					return
				}
				overview := programs[idx]
				min, max := overview.MinBounty.Value, overview.MaxBounty.Value
				kind := programKind(overview.Type.Value)
				if !(positive(min) || positive(max) || (kind == "bounty" && max == nil && min == nil)) {
					var confirmed *bool
					if kind == "vdp" || (max != nil && *max == 0) {
						no := false
						confirmed = &no
					}
					issue := bountyIssue(overview.ID, confirmed)
					entries[idx].issue = &issue
					continue
				}
				var detail intigritiDetail
				err := c.read(ctx, "/v1/programs/"+url.PathEscape(overview.ID), &detail)
				if err == nil && (detail.ID != overview.ID || strings.TrimSpace(preferSupplied(detail.Name, overview.Name)) == "") {
					err = &providerError{code: "bad_response"}
				}
				if err != nil {
					issue := catalogIssue(overview.ID, err)
					entries[idx].issue = &issue
					continue
				}
				status := preferSupplied(detail.Status.Value, overview.Status.Value)
				currency := preferSupplied(overview.MaxBounty.Currency, overview.MinBounty.Currency)
				if min != nil && max != nil && overview.MinBounty.Currency != "" && overview.MaxBounty.Currency != "" &&
					!strings.EqualFold(overview.MinBounty.Currency, overview.MaxBounty.Currency) {
					min, max, currency = nil, nil, ""
				}
				program := db.BountyProgram{
					ExternalID: overview.ID, Name: preferSupplied(detail.Name, overview.Name),
					URL:    httpsLink(preferSupplied(detail.WebLinks.Detail, overview.WebLinks.Detail)),
					Kind:   programKind(preferSupplied(detail.Type.Value, overview.Type.Value)),
					Status: intigritiStatus(status), SubmissionStatus: intigritiSubmission(status),
					SourceStatus: status, PolicyText: detail.Rules.Content.Description,
					PayoutCurrency: currency, PayoutMin: min, PayoutMax: max,
					PlatformUpdatedAt: laterTime(epochTime(detail.Domains.CreatedAt), epochTime(detail.Rules.CreatedAt)),
				}
				switch enumKey(preferSupplied(detail.ConfidentialityLevel.Value, overview.ConfidentialityLevel.Value)) {
				case "public":
					program.Visibility, program.Participation = "public", "open"
				case "registered":
					program.Visibility, program.Participation = "registered", "open"
				case "inviteonly":
					program.Visibility, program.Participation = "private", "invitation"
				case "application":
					program.Participation = "application"
				}
				snapshot := db.BountySnapshot{Program: program}
				if detail.Domains.Content == nil {
					snapshot.ScopeCode = "scope_unavailable"
				} else {
					for _, source := range *detail.Domains.Content {
						if strings.TrimSpace(source.Endpoint) == "" {
							snapshot.ScopeCode = "scope_unavailable"
							break
						}
						scope := db.BountyScope{Item: source.Endpoint, AssetType: source.Type.Value, Stance: db.BountyUnknown, Note: source.Description}
						switch enumKey(source.Tier.Value) {
						case "outofscope":
							scope.Stance = "out"
						case "nobounty":
							scope.Stance = "in"
							no := false
							scope.BountyEligible = &no
						case "tier1", "tier2", "tier3", "tier4", "tier5":
							scope.Stance = "in"
						}
						snapshot.Scopes = append(snapshot.Scopes, scope)
					}
				}
				entries[idx].snapshot = &snapshot
			}
		}()
	}
	wg.Wait()

	batch := db.BountyBatch{Complete: true}
	for _, e := range entries {
		if e.snapshot != nil {
			batch.Programs = append(batch.Programs, *e.snapshot)
		}
		if e.issue != nil {
			batch.Issues = append(batch.Issues, *e.issue)
		}
	}
	return batch, ctx.Err()
}
