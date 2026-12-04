package bounty

import (
	"context"
	"net/url"
	"strings"

	"github.com/coldrainh/yuanshi/db"
)

func (c *catalogClient) fetchChaos(ctx context.Context) (db.BountyBatch, error) {
	// ProjectDiscovery publishes the catalog behind the Chaos site's program list.
	var catalog struct {
		Programs []struct {
			Name   string `json:"name"`
			URL    string `json:"url"`
			Bounty *bool  `json:"bounty"`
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
		batch.Programs = append(batch.Programs, db.BountySnapshot{Program: db.BountyProgram{
			ExternalID: programURL, Name: name, URL: programURL, Visibility: "public", Kind: "bounty",
			Status: db.BountyUnknown, SubmissionStatus: db.BountyUnknown, Participation: db.BountyUnknown,
		}})
	}
	return batch, nil
}
