package bounty

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/coldrainh/yuanshi/db"
)

type hackerProgram struct {
	ID         json.RawMessage `json:"id"`
	Attributes struct {
		Name         string `json:"name"`
		Handle       string `json:"handle"`
		State        string `json:"state"`
		Submission   string `json:"submission_state"`
		Policy       string `json:"policy"`
		Currency     string `json:"currency"`
		OffersBounty *bool  `json:"offers_bounties"`
		UpdatedAt    string `json:"updated_at"`
	} `json:"attributes"`
}

type hackerScope struct {
	Attributes struct {
		AssetIdentifier    string `json:"asset_identifier"`
		AssetType          string `json:"asset_type"`
		EligibleSubmission *bool  `json:"eligible_for_submission"`
		EligibleBounty     *bool  `json:"eligible_for_bounty"`
		Instruction        string `json:"instruction"`
		UpdatedAt          string `json:"updated_at"`
	} `json:"attributes"`
}

type hackerPage[T any] struct {
	Data  *[]T `json:"data"`
	Links struct {
		Next string `json:"next"`
	} `json:"links"`
}

func readHackerPage[T any](ctx context.Context, c *catalogClient, path string, page, size int) (hackerPage[T], error) {
	var reply hackerPage[T]
	err := c.read(ctx, fmt.Sprintf("%s?page%%5Bnumber%%5D=%d&page%%5Bsize%%5D=%d", path, page, size), &reply)
	if err != nil {
		return reply, err
	}
	if reply.Data == nil {
		return reply, &providerError{code: "bad_response"}
	}
	return reply, nil
}

func hackerID(value json.RawMessage) string {
	var id string
	if json.Unmarshal(value, &id) == nil {
		return strings.TrimSpace(id)
	}
	var number json.Number
	if json.Unmarshal(value, &number) == nil {
		return number.String()
	}
	return ""
}

func (c *catalogClient) fetchHackerOne(ctx context.Context) (db.BountyBatch, error) {
	programs := []hackerProgram{}
	seen := map[string]bool{}
	for page := 1; ; page++ {
		response, err := readHackerPage[hackerProgram](ctx, c, "/v1/hackers/programs", page, 100)
		if err != nil {
			return db.BountyBatch{}, err
		}
		for _, item := range *response.Data {
			id := hackerID(item.ID)
			if id == "" || seen[id] {
				return db.BountyBatch{}, &providerError{code: "bad_response"}
			}
			seen[id] = true
			programs = append(programs, item)
		}
		if response.Links.Next == "" {
			break
		}
		// Only the official endpoint is requested. A pagination link cannot redirect credentials.
		if len(*response.Data) == 0 {
			return db.BountyBatch{}, &providerError{code: "bad_response"}
		}
	}

	batch := db.BountyBatch{Complete: true}
	for _, item := range programs {
		id, a := hackerID(item.ID), item.Attributes
		if a.OffersBounty == nil || !*a.OffersBounty {
			batch.Issues = append(batch.Issues, bountyIssue(id, a.OffersBounty))
			continue
		}
		if !validSegment(a.Handle) || strings.TrimSpace(a.Name) == "" {
			batch.Issues = append(batch.Issues, catalogIssue(id, &providerError{code: "bad_response"}))
			continue
		}
		scopes, updated, err := c.hackerScopes(ctx, a.Handle)
		if err != nil {
			batch.Issues = append(batch.Issues, catalogIssue(id, err))
			continue
		}
		p := db.BountyProgram{
			ExternalID: id, Name: a.Name, URL: "https://hackerone.com/" + url.PathEscape(a.Handle),
			SourceStatus: a.State, Kind: "bounty", PolicyText: a.Policy, PayoutCurrency: a.Currency,
			PlatformUpdatedAt: laterTime(suppliedTime(a.UpdatedAt), updated),
		}
		switch a.State {
		case "public_mode":
			p.Visibility = "public"
		case "private_mode":
			p.Visibility = "private"
		}
		p.SubmissionStatus = submissionValue(a.Submission)
		batch.Programs = append(batch.Programs, db.BountySnapshot{Program: p, Scopes: scopes})
	}
	return batch, ctx.Err()
}

func submissionValue(value string) string {
	switch strings.ToLower(value) {
	case "open", "accepting":
		return "accepting"
	case "closed", "disabled":
		return "closed"
	case "paused":
		return "paused"
	case "not_open":
		return "not_open"
	default:
		return db.BountyUnknown
	}
}

func (c *catalogClient) hackerScopes(ctx context.Context, handle string) ([]db.BountyScope, *time.Time, error) {
	path := "/v1/hackers/programs/" + url.PathEscape(handle) + "/structured_scopes"
	scopes := []db.BountyScope{}
	var updated *time.Time
	for page := 1; ; page++ {
		response, err := readHackerPage[hackerScope](ctx, c, path, page, 100)
		if err != nil {
			return nil, nil, err
		}
		for _, item := range *response.Data {
			a := item.Attributes
			if strings.TrimSpace(a.AssetIdentifier) == "" {
				return nil, nil, &providerError{code: "bad_response"}
			}
			stance := db.BountyUnknown
			if a.EligibleSubmission != nil {
				stance = "out"
				if *a.EligibleSubmission {
					stance = "in"
				}
			}
			scopes = append(scopes, db.BountyScope{Item: a.AssetIdentifier, AssetType: a.AssetType, Stance: stance,
				SubmissionEligible: a.EligibleSubmission, BountyEligible: a.EligibleBounty, Note: a.Instruction})
			updated = laterTime(updated, suppliedTime(a.UpdatedAt))
		}
		if response.Links.Next == "" {
			return scopes, updated, nil
		}
		if len(*response.Data) == 0 || page >= 500 {
			return nil, nil, &providerError{code: "bad_response"}
		}
	}
}
