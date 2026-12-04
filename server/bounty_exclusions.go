package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/coldrainh/yuanshi/bounty"
	"github.com/coldrainh/yuanshi/db"
)

type bountyExclusionsView struct {
	SourceURL  string                    `json:"source_url"`
	CanRefresh bool                      `json:"can_refresh"`
	Policy     *db.BountyExclusionPolicy `json:"policy"`
}

func (s *Server) bountyExclusionPolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.bountyDB(w)
	if pg == nil {
		return
	}
	id, ok := bountyIDParam(w, r)
	if !ok {
		return
	}
	before, err := pg.IntigritiExclusionPolicy(r.Context(), id)
	if err != nil {
		writeBountyCatalogReadError(w, "programs.exclusion_policy", err)
		return
	}
	source := bounty.IntigritiPublicProgramURL(before.ProgramURL)
	view := bountyExclusionsView{SourceURL: source, CanRefresh: before.Public && source != "", Policy: before.Policy}

	policy := db.BountyExclusionPolicy{SourceURL: source}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, view)
		return
	case http.MethodPost:
		if !view.CanRefresh {
			writeProductError(w, http.StatusForbidden, "bounty_policy_manual_only", "Only public program pages can be read anonymously.", nil)
			return
		}
		policy.Source = "website"
		if policy.Text, err = bounty.FetchIntigritiPublicExclusions(r.Context(), source); err != nil {
			writeProductError(w, http.StatusBadGateway, "bounty_policy_source_unavailable", "Could not read the exclusion policy from the public page.", nil)
			return
		}
	case http.MethodPut:
		policy.Source = "manual"
		if policy.Text, ok = readPastedBountyPolicy(w, r); !ok {
			return
		}
	}

	policy, err = pg.SaveIntigritiExclusionPolicy(r.Context(), id, before, policy)
	if errors.Is(err, sql.ErrNoRows) {
		writeProductError(w, http.StatusConflict, "bounty_policy_changed", "The saved policy changed. Reload it before retrying.", nil)
		return
	}
	if err != nil {
		writeBountyError(w, err)
		return
	}
	view.Policy = &policy
	writeJSON(w, http.StatusOK, view)
}

func readPastedBountyPolicy(w http.ResponseWriter, r *http.Request) (string, bool) {
	// A JSON escape sequence may occupy six bytes for one byte of text.
	const maxBody = 6*bounty.MaxIntigritiExclusionsSize + 128
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	var body struct {
		Text string `json:"text"`
	}
	if err == nil && json.Unmarshal(raw, &body) == nil {
		text := strings.TrimSpace(body.Text)
		if text != "" && len(text) <= bounty.MaxIntigritiExclusionsSize && !strings.ContainsRune(text, 0) {
			return text, true
		}
	}
	writeProductError(w, http.StatusBadRequest, "bounty_policy_invalid_text", "Enter a policy of at most 128 KiB.", nil)
	return "", false
}
