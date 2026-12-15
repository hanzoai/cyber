// Copyright © 2026 Hanzo AI. MIT License.

package control

import (
	"context"
	"path/filepath"
	"time"

	"github.com/zap-proto/zip"
)

// CaseOpenReq opens a case.
type CaseOpenReq struct {
	// ID names the case: lower-case letters, digits and -.
	ID string `json:"id" validate:"required"`
	// Title says what the case is about.
	Title string `json:"title" validate:"required"`
	// Source is who or what opened it.
	Source string `json:"source" validate:"required"`
}

// CaseList is the org's cases.
type CaseList struct {
	// Data maps each case's id to the entry that opened it.
	Data map[string]CaseEntry `json:"data"`
}

// CaseReadReq selects entries of a case.
type CaseReadReq struct {
	// Case is the case's id.
	Case string `path:"case"`
	// Kind keeps one kind of entry.
	Kind string `json:"kind"`
	// After keeps entries past this place in the chain.
	After int64 `json:"after"`
	// Limit is how many entries to answer, 200 unless stated, at most 1000.
	Limit int `json:"limit"`
}

// CaseEntries is a page of a case.
type CaseEntries struct {
	// Data holds the entries in order.
	Data []CaseEntry `json:"data"`
	// Head is the whole case's last place and hash.
	Head CaseHead `json:"head"`
}

// CaseAddReq appends entries to a case: all of them, or none.
type CaseAddReq struct {
	// Case is the case's id.
	Case string `path:"case"`
	// Entries are the statements to append, in order.
	Entries []CaseEntryReq `json:"entries" validate:"required"`
}

// CaseVerifyReq names the case to verify and, optionally, a head kept elsewhere.
type CaseVerifyReq struct {
	// Case is the case's id.
	Case string `path:"case"`
	// Seq is the place of a head recorded earlier.
	Seq int64 `json:"seq"`
	// Hash is the hash of that head.
	Hash string `json:"hash"`
}

// CaseRef names a case.
type CaseRef struct {
	// Case is the case's id.
	Case string `path:"case"`
}

// listCases returns the cases the caller's org has opened.
func (o ops) listCases(ctx context.Context, _ *NoIn) (*CaseList, error) {
	org, _, err := o.authorize(ctx)
	if err != nil {
		return nil, err
	}
	cases, err := o.store.ListCases(ctx, org)
	if err != nil {
		return nil, zip.Errorf(500, "list cases: %v", err)
	}
	return &CaseList{Data: cases}, nil
}

// openCase opens a case: an append-only, hash-chained ledger of what happened, what was collected, who is affected and what was done.
func (o ops) openCase(ctx context.Context, in *CaseOpenReq) (*CaseEntry, error) {
	org, actor, err := o.authorize(ctx)
	if err != nil {
		return nil, err
	}
	e, err := o.store.OpenCase(ctx, org, in.ID, actor, in.Title, in.Source)
	if err != nil {
		return nil, zip.ErrBadRequest(err.Error())
	}
	return &e, nil
}

// readCase returns entries of a case in order, each marked with the entry that corrected it.
func (o ops) readCase(ctx context.Context, in *CaseReadReq) (*CaseEntries, error) {
	org, _, err := o.authorize(ctx)
	if err != nil {
		return nil, err
	}
	all, err := o.store.ReadCase(ctx, org, in.Case)
	if err != nil {
		return nil, zip.Errorf(500, "read case: %v", err)
	}
	if len(all) == 0 {
		return nil, zip.ErrNotFound("no such case")
	}
	last := all[len(all)-1]
	out := &CaseEntries{Data: []CaseEntry{}, Head: CaseHead{Seq: last.Seq, Hash: last.Hash}}
	limit := in.Limit
	if limit <= 0 {
		limit = 200
	}
	for _, e := range all {
		if len(out.Data) == min(limit, 1000) {
			break
		}
		if e.Seq > in.After && (in.Kind == "" || e.Kind == in.Kind) {
			out.Data = append(out.Data, e)
		}
	}
	return out, nil
}

// addCase appends entries to a case, all or none. A correction is a new entry naming the one it replaces; a value that looks like a credential is refused.
func (o ops) addCase(ctx context.Context, in *CaseAddReq) (*CaseEntries, error) {
	org, actor, err := o.authorize(ctx)
	if err != nil {
		return nil, err
	}
	added, err := o.store.AddCase(ctx, org, in.Case, actor, in.Entries)
	if err != nil {
		return nil, zip.ErrBadRequest(err.Error())
	}
	last := added[len(added)-1]
	return &CaseEntries{Data: added, Head: CaseHead{Seq: last.Seq, Hash: last.Hash}}, nil
}

// verifyCase recomputes a case's hash chain, and checks it against a head kept elsewhere when one is given.
func (o ops) verifyCase(ctx context.Context, in *CaseVerifyReq) (*AuditVerifyReport, error) {
	org, _, err := o.authorize(ctx)
	if err != nil {
		return nil, err
	}
	rep, err := o.store.VerifyCase(ctx, org, in.Case, CaseHead{Seq: in.Seq, Hash: in.Hash})
	if err != nil {
		return nil, zip.Errorf(500, "verify case: %v", err)
	}
	return &rep, nil
}

// exportCase writes a case as CSV and JSON with a manifest of hashes, into a new directory beside the store.
func (o ops) exportCase(ctx context.Context, in *CaseRef) (*CaseExport, error) {
	org, _, err := o.authorize(ctx)
	if err != nil {
		return nil, err
	}
	if o.store.Path() == ":memory:" || !caseIDRe.MatchString(in.Case) {
		return nil, zip.ErrBadRequest("this store has no directory to export into, or the case id is not one")
	}
	dir := filepath.Join(filepath.Dir(o.store.Path()), "exports", in.Case+"-"+time.Now().UTC().Format("20060102T150405.000Z"))
	x, err := o.store.ExportCase(ctx, org, in.Case, dir)
	if err != nil {
		return nil, zip.ErrBadRequest(err.Error())
	}
	return &x, nil
}
