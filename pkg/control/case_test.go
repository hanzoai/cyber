package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var sum = strings.Repeat("ab", 32)

func evidence(path string) CaseEntryReq {
	return CaseEntryReq{Kind: "evidence", At: "2026-01-02T03:04:05-08:00", Title: "a log", Source: "test", Confidence: "confirmed",
		Fields: map[string]string{"path": path, "host": "h1", "size": "12", "sha256": sum, "collected_at": Unknown, "collected_by": Unknown}}
}

func openTestCase(t *testing.T) (*Store, context.Context) {
	t.Helper()
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	if _, err := s.OpenCase(ctx, "local", "c1", "ana", "test case", "test"); err != nil {
		t.Fatal(err)
	}
	return s, ctx
}

func add(t *testing.T, s *Store, r ...CaseEntryReq) []CaseEntry {
	t.Helper()
	out, err := s.AddCase(context.Background(), "local", "c1", "ana", r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCaseEntriesSayWhatIsKnown(t *testing.T) {
	s, ctx := openTestCase(t)
	e := add(t, s, evidence("/a"))[0]
	if e.At != "2026-01-02T11:04:05Z" {
		t.Errorf("at is not UTC: %s", e.At)
	}
	change := func(f func(*CaseEntryReq)) CaseEntryReq { r := evidence("/b"); f(&r); return r }
	for name, r := range map[string]CaseEntryReq{
		"a kind the ledger has not": change(func(r *CaseEntryReq) { r.Kind = "rumour" }),
		"no source":                 change(func(r *CaseEntryReq) { r.Source = "" }),
		"no confidence":             change(func(r *CaseEntryReq) { r.Confidence = "" }),
		"a missing required field":  change(func(r *CaseEntryReq) { delete(r.Fields, "collected_by") }),
		"a time with no zone":       change(func(r *CaseEntryReq) { r.At = "2026-01-02 03:04:05" }),
		"a hash that is not one":    change(func(r *CaseEntryReq) { r.Fields["sha256"] = "abc" }),
		"a private key":             change(func(r *CaseEntryReq) { r.Detail = "-----BEGIN OPENSSH PRIVATE KEY-----" }),
		"an API key":                change(func(r *CaseEntryReq) { r.Title = "found sk-" + strings.Repeat("a1", 12) }),
		"a password":                change(func(r *CaseEntryReq) { r.Detail = "password=hunter2" }),
		"a field for a secret":      change(func(r *CaseEntryReq) { r.Fields["api_key"] = "x" }),
		"a correction of nothing":   change(func(r *CaseEntryReq) { r.Corrects = "cse_none" }),
		"custody of nothing": {Kind: "custody", At: Unknown, Title: "moved", Source: "test", Confidence: "confirmed",
			Fields: map[string]string{"evidence": "cse_none", "act": "moved", "by": "ana"}},
	} {
		if _, err := s.AddCase(ctx, "local", "c1", "ana", []CaseEntryReq{evidence("/ok"), r}); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	// A refused batch leaves nothing behind.
	if all, _ := s.ReadCase(ctx, "local", "c1"); len(all) != 2 {
		t.Errorf("%d entries, want 2", len(all))
	}
	if _, err := s.AddCase(ctx, "local", "c2", "ana", []CaseEntryReq{evidence("/a")}); err == nil {
		t.Error("wrote to a case nobody opened")
	}
	if _, err := s.OpenCase(ctx, "local", "c1", "ana", "again", "test"); err == nil {
		t.Error("opened a case twice")
	}
}

func TestACorrectionKeepsWhatItReplaces(t *testing.T) {
	s, ctx := openTestCase(t)
	old := add(t, s, evidence("/wrong"))[0]
	fix := evidence("/right")
	fix.Corrects = old.ID
	fixed := add(t, s, fix)[0]
	all, err := s.ReadCase(ctx, "local", "c1")
	if err != nil {
		t.Fatal(err)
	}
	if all[1].Fields["path"] != "/wrong" || all[1].Corrected != fixed.ID || all[2].Corrects != old.ID {
		t.Errorf("%+v", all[1:])
	}
}

func TestACaseShowsAnyChange(t *testing.T) {
	s, ctx := openTestCase(t)
	add(t, s, evidence("/a"), evidence("/b"), evidence("/c"))
	rep, err := s.VerifyCase(ctx, "local", "c1", CaseHead{})
	if err != nil || !rep.Valid || rep.Events != 4 {
		t.Fatalf("%+v %v", rep, err)
	}
	head := CaseHead{Seq: int64(rep.Events), Hash: rep.LastHash}

	// Cutting the end off leaves a chain that is whole, so only the head kept elsewhere shows it.
	for _, q := range []string{`DROP TRIGGER cyber_audit_no_delete`, `DELETE FROM cyber_audit_events WHERE seq=4`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if rep, _ := s.VerifyCase(ctx, "local", "c1", CaseHead{}); !rep.Valid {
		t.Error("a shorter chain is still a chain")
	}
	if rep, _ := s.VerifyCase(ctx, "local", "c1", head); rep.Valid {
		t.Error("a head did not show the missing end")
	}
	for _, q := range []string{`DROP TRIGGER cyber_audit_no_update`, `UPDATE cyber_audit_events SET payload_json=replace(payload_json,'/a','/z') WHERE seq=2`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if rep, _ := s.VerifyCase(ctx, "local", "c1", CaseHead{}); rep.Valid || rep.FirstInvalidSeq != 2 {
		t.Errorf("a changed entry passed: %+v", rep)
	}
	if rep, _ := s.VerifyCase(ctx, "local", "none", CaseHead{}); rep.Valid {
		t.Error("a case that does not exist verified")
	}
}

func TestAnExportStandsOnItsOwn(t *testing.T) {
	s, ctx := openTestCase(t)
	e := evidence("/a, \"b\"")
	e.Title = "=HYPERLINK(1)"
	add(t, s, e)
	dir := filepath.Join(t.TempDir(), "out")
	x, err := s.ExportCase(ctx, "local", "c1", dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExportCase(ctx, "local", "c1", dir); err == nil {
		t.Error("overwrote an export")
	}
	manifest, _ := os.ReadFile(filepath.Join(dir, "MANIFEST.sha256"))
	digest := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	if digest(manifest) != x.ManifestSHA256 {
		t.Error("the manifest is not the one reported")
	}
	listed := 0
	for _, line := range strings.Split(strings.TrimSpace(string(manifest)), "\n") {
		want, name, _ := strings.Cut(line, "  ")
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || digest(b) != want {
			t.Errorf("%s: %v", name, err)
		}
		listed++
	}
	if files, _ := os.ReadDir(dir); len(files) != listed+1 {
		t.Errorf("%d files, %d in the manifest", len(files), listed)
	}
	csv, _ := os.ReadFile(filepath.Join(dir, "evidence.csv"))
	if !strings.Contains(string(csv), "'=HYPERLINK(1)") {
		t.Error("a spreadsheet would run a cell")
	}
	chain, _ := os.ReadFile(filepath.Join(dir, "chain.jsonl"))
	if rep, err := VerifyCaseFile(bytes.NewReader(chain)); err != nil || !rep.Valid || rep.LastHash != x.Head.Hash {
		t.Errorf("%+v %v", rep, err)
	}
	if rep, _ := VerifyCaseFile(bytes.NewReader(bytes.Replace(chain, []byte("HYPERLINK(1)"), []byte("HYPERLINK(2)"), 1))); rep.Valid {
		t.Error("a changed export verified")
	}
}

func TestCasesOverTheAPIStayInTheirOrg(t *testing.T) {
	app, _, _ := newTestApp(t, EngineConfig{})
	if code, b := doReq(t, app, http.MethodPost, "/v1/cyber/cases", "acme", "ana", CaseOpenReq{ID: "c1", Title: "x", Source: "test"}); code != http.StatusCreated {
		t.Fatalf("%d %s", code, b)
	}
	code, b := doReq(t, app, http.MethodPost, "/v1/cyber/cases/c1/entries", "acme", "ana", map[string]any{"entries": []CaseEntryReq{evidence("/a")}})
	var got CaseEntries
	if _ = json.Unmarshal(b, &got); code != http.StatusCreated || len(got.Data) != 1 || got.Data[0].Actor != "ana" || got.Head.Seq != 2 {
		t.Fatalf("%d %s", code, b)
	}
	if code, _ := doReq(t, app, http.MethodGet, "/v1/cyber/cases/c1/entries", "other", "bob", nil); code != http.StatusNotFound {
		t.Errorf("another org read the case: %d", code)
	}
	if code, b := doReq(t, app, http.MethodPost, "/v1/cyber/cases/c1/verify", "acme", "ana", map[string]any{"seq": got.Head.Seq, "hash": got.Head.Hash}); code != http.StatusOK || !strings.Contains(string(b), `"valid":true`) {
		t.Errorf("%d %s", code, b)
	}
}
