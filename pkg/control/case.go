// Copyright © 2026 Hanzo AI. MIT License.

package control

// case.go — a case ledger: what happened, what was collected, who is affected, what was
// done. An entry is a record on the store's hash-chained audit log (audit.go), one chain
// per case, so a case is verified by the code that verifies every other chain.
//
// Nothing is edited. A correction is a new entry naming the one it replaces. The tables
// refuse UPDATE and DELETE (store.go), which stops a mistake; the chain shows a change
// made around that. A chain cannot show that its end was cut off or that all of it was
// rebuilt, so whoever relies on one keeps a head (seq and hash) somewhere else and
// verifies against it.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	ocerrors "github.com/hanzoai/cyber/pkg/errors"
	"github.com/hanzoai/cyber/pkg/policy"
)

// Unknown is how a fact nobody has established is written. A required field is never
// left out: it says what is known, or says this.
const Unknown = "unknown"

const caseEvent = "case."

// caseKinds is every kind of entry and the fields it must state.
var caseKinds = map[string][]string{
	"case":     {},
	"event":    {"system"},
	"evidence": {"path", "host", "size", "sha256", "collected_at", "collected_by"},
	"custody":  {"evidence", "act", "by"},
	"identity": {"type", "value", "role"},
	"party":    {"name", "effect", "notified"},
	"action":   {"by", "system"},
	"rotation": {"name", "state"},
	"question": {"state"},
	// A person's decision on something a scan found, and the signature that makes it one.
	"decision":  {"host", "item_kind", "item", "digest", "state", "batch"},
	"signature": {"batch", "by", "items", "signature"},
}

var (
	caseIDRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	caseFieldRe  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	caseSHARe    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	caseSecretRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY|\b(sk|hk|pk|rk)[-_](live[-_]|ant[-_]|proj[-_])?[A-Za-z0-9]{16,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bAKIA[A-Z0-9]{16}\b|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)
	confidences  = []string{"confirmed", "likely", Unknown}
)

const (
	maxCaseField = 4000
	maxCaseBatch = 50000
)

// CaseEntry is one statement in a case.
type CaseEntry struct {
	// ID names the entry, and is what a correction or a custody record points to.
	ID string `json:"id"`
	// Seq is the entry's place in the case's chain, from 1.
	Seq int64 `json:"seq"`
	// Kind is case, event, evidence, custody, identity, party, action, rotation or question.
	Kind string `json:"kind"`
	// At is when it happened in UTC, RFC 3339, or "unknown". RecordedAt is when it was written down.
	At string `json:"at"`
	// Title is the statement in one line.
	Title string `json:"title"`
	// Detail is anything a reader needs beyond the title.
	Detail string `json:"detail,omitempty"`
	// Source is where the statement comes from: a file, a log, a person.
	Source string `json:"source"`
	// Confidence is confirmed, likely or unknown.
	Confidence string `json:"confidence"`
	// Corrects is the ID of the entry this one replaces.
	Corrects string `json:"corrects,omitempty"`
	// Fields holds the kind's own facts, such as path, host and sha256 for evidence.
	Fields map[string]string `json:"fields"`
	// Actor is who wrote the entry.
	Actor string `json:"actor"`
	// RecordedAt is when the entry was written, in UTC.
	RecordedAt string `json:"recordedAt"`
	// PrevHash is the hash of the entry before it.
	PrevHash string `json:"prevHash"`
	// Hash covers the entry and PrevHash.
	Hash string `json:"hash"`
	// Corrected is the ID of the entry that replaced this one, when one has.
	Corrected string `json:"corrected,omitempty"`
}

// CaseEntryReq is an entry as its author writes it.
type CaseEntryReq struct {
	// Kind is event, evidence, custody, identity, party, action, rotation or question.
	Kind string `json:"kind" validate:"required"`
	// At is when it happened: RFC 3339 with a zone, or "unknown".
	At string `json:"at" validate:"required"`
	// Title is the statement in one line.
	Title string `json:"title" validate:"required"`
	// Detail is anything a reader needs beyond the title.
	Detail string `json:"detail"`
	// Source is where the statement comes from.
	Source string `json:"source" validate:"required"`
	// Confidence is confirmed, likely or unknown.
	Confidence string `json:"confidence" validate:"required"`
	// Corrects is the ID of the entry this one replaces.
	Corrects string `json:"corrects"`
	// Fields holds the kind's own facts. Required ones that nobody knows are written "unknown".
	Fields map[string]string `json:"fields"`
}

// clean checks the request and puts its times in UTC. A value that looks like a
// credential is refused rather than masked: a ledger names where a secret is, and a
// masked entry would be a statement nobody made.
func (r *CaseEntryReq) clean() error {
	need, ok := caseKinds[r.Kind]
	if !ok {
		return fmt.Errorf("kind %q is not one of the ledger's", r.Kind)
	}
	for name, v := range map[string]string{"title": r.Title, "source": r.Source} {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("%s is required; write %q when it is", name, Unknown)
		}
	}
	if !slices.Contains(confidences, r.Confidence) {
		return fmt.Errorf("confidence is one of %s", strings.Join(confidences, ", "))
	}
	if r.Fields == nil {
		r.Fields = map[string]string{}
	}
	for _, f := range need {
		if strings.TrimSpace(r.Fields[f]) == "" {
			return fmt.Errorf("%s needs fields.%s; write %q when it is", r.Kind, f, Unknown)
		}
	}
	for f, v := range r.Fields {
		if !caseFieldRe.MatchString(f) {
			return fmt.Errorf("field name %q: lower-case letters, digits and _", f)
		}
		if strings.HasSuffix(f, "_at") {
			at, err := caseTime(v)
			if err != nil {
				return fmt.Errorf("fields.%s: %w", f, err)
			}
			r.Fields[f] = at
		}
	}
	at, err := caseTime(r.At)
	if err != nil {
		return fmt.Errorf("at: %w", err)
	}
	r.At = at
	if sum := r.Fields["sha256"]; sum != "" && sum != Unknown && !caseSHARe.MatchString(sum) {
		return errors.New("fields.sha256 is 64 lower-case hex digits")
	}
	texts := []string{r.Title, r.Detail, r.Source, r.Corrects}
	for f, v := range r.Fields {
		if ocerrors.IsSecretKey(f) {
			return fmt.Errorf("field %q names a credential; record its name and where it is, never its value", f)
		}
		texts = append(texts, v)
	}
	for _, v := range texts {
		if len(v) > maxCaseField {
			return fmt.Errorf("a value is at most %d bytes", maxCaseField)
		}
		if caseSecretRe.MatchString(v) || ocerrors.RedactString(v) != v {
			return errors.New("a value looks like a credential; record its name and where it is, never its value")
		}
	}
	return checkText(texts...)
}

func caseTime(v string) (string, error) {
	if v == Unknown {
		return v, nil
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return "", fmt.Errorf("%q is not RFC 3339 with a zone, nor %q", v, Unknown)
	}
	return t.UTC().Format(time.RFC3339Nano), nil
}

func (r CaseEntryReq) payload(id string) map[string]any {
	return map[string]any{"id": id, "at": r.At, "title": r.Title, "detail": r.Detail, "source": r.Source,
		"confidence": r.Confidence, "corrects": r.Corrects, "fields": r.Fields}
}

func entryOf(a AuditEvent) CaseEntry {
	text := func(k string) string { s, _ := a.Payload[k].(string); return s }
	e := CaseEntry{ID: text("id"), Seq: a.Seq, Kind: strings.TrimPrefix(a.Event, caseEvent), At: text("at"), Title: text("title"),
		Detail: text("detail"), Source: text("source"), Confidence: text("confidence"), Corrects: text("corrects"),
		Fields: map[string]string{}, Actor: a.Actor, RecordedAt: time.UnixMilli(a.CreatedAt).UTC().Format(time.RFC3339Nano),
		PrevHash: a.PrevHash, Hash: a.Hash}
	if fields, ok := a.Payload["fields"].(map[string]any); ok {
		for k, v := range fields {
			e.Fields[k], _ = v.(string)
		}
	}
	return e
}

// OpenCase starts a case. A case already open is left alone and reported.
func (s *Store) OpenCase(ctx context.Context, org, id, actor, title, source string) (CaseEntry, error) {
	if !caseIDRe.MatchString(id) {
		return CaseEntry{}, errors.New("a case id is lower-case letters, digits and -")
	}
	if _, n, err := s.caseHead(ctx, org, id); err != nil {
		return CaseEntry{}, err
	} else if n > 0 {
		return CaseEntry{}, fmt.Errorf("case %s is already open", id)
	}
	out, err := s.appendCase(ctx, org, id, actor, []CaseEntryReq{{Kind: "case", At: time.Now().UTC().Format(time.RFC3339Nano),
		Title: title, Source: source, Confidence: "confirmed"}})
	if err != nil {
		return CaseEntry{}, err
	}
	return out[0], nil
}

// AddCase appends entries to an open case: all of them, or none.
func (s *Store) AddCase(ctx context.Context, org, id, actor string, reqs []CaseEntryReq) ([]CaseEntry, error) {
	if len(reqs) == 0 || len(reqs) > maxCaseBatch {
		return nil, fmt.Errorf("between 1 and %d entries at a time", maxCaseBatch)
	}
	if _, n, err := s.caseHead(ctx, org, id); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, fmt.Errorf("no case %s; open it first", id)
	}
	for i := range reqs {
		if reqs[i].Kind == "case" {
			return nil, errors.New("a case is opened once")
		}
	}
	return s.appendCase(ctx, org, id, actor, reqs)
}

func (s *Store) appendCase(ctx context.Context, org, id, actor string, reqs []CaseEntryReq) ([]CaseEntry, error) {
	known := map[string]string{}
	old, err := s.ReadCase(ctx, org, id)
	if err != nil {
		return nil, err
	}
	for _, e := range old {
		known[e.ID] = e.Kind
	}
	events := make([]auditDraft, 0, len(reqs))
	for i := range reqs {
		r := &reqs[i]
		if err := r.clean(); err != nil {
			return nil, fmt.Errorf("entry %d: %w", i+1, err)
		}
		if r.Corrects != "" && known[r.Corrects] != r.Kind {
			return nil, fmt.Errorf("entry %d corrects %q, which is no %s in this case", i+1, r.Corrects, r.Kind)
		}
		if r.Kind == "custody" && known[r.Fields["evidence"]] != "evidence" {
			return nil, fmt.Errorf("entry %d: no evidence %q in this case", i+1, r.Fields["evidence"])
		}
		eid := genID("cse")
		known[eid] = r.Kind
		events = append(events, auditDraft{event: caseEvent + r.Kind, payload: r.payload(eid)})
	}
	written, err := s.appendAudit(ctx, org, id, actor, events)
	if err != nil {
		return nil, err
	}
	out := make([]CaseEntry, len(written))
	for i, a := range written {
		// The payload round-trips through JSON so the caller is told what was stored.
		raw, _ := json.Marshal(a.Payload)
		a.Payload = map[string]any{}
		_ = json.Unmarshal(raw, &a.Payload)
		out[i] = entryOf(a)
	}
	return out, nil
}

func (s *Store) caseHead(ctx context.Context, org, id string) (hash string, seq int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT hash, seq FROM cyber_audit_events WHERE org=$1 AND engagement_id=$2 AND event LIKE 'case.%' ORDER BY seq DESC LIMIT 1`, org, id).Scan(&hash, &seq)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, nil
	}
	return hash, seq, err
}

// ReadCase answers every entry in order, each marked with the one that corrected it.
func (s *Store) ReadCase(ctx context.Context, org, id string) ([]CaseEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seq,event,actor,payload_json,prev_hash,hash,created_at
		FROM cyber_audit_events WHERE org=$1 AND engagement_id=$2 AND event LIKE 'case.%' ORDER BY seq ASC`, org, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []CaseEntry
	at := map[string]int{}
	for rows.Next() {
		var a AuditEvent
		var raw string
		if err := rows.Scan(&a.Seq, &a.Event, &a.Actor, &raw, &a.PrevHash, &a.Hash, &a.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &a.Payload); err != nil {
			return nil, fmt.Errorf("entry %d does not read: %w", a.Seq, err)
		}
		e := entryOf(a)
		at[e.ID] = len(out)
		if i, ok := at[e.Corrects]; ok && e.Corrects != "" {
			out[i].Corrected = e.ID
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListCases answers the org's cases, oldest first, as the entries that opened them.
func (s *Store) ListCases(ctx context.Context, org string) (map[string]CaseEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT engagement_id,seq,event,actor,payload_json,prev_hash,hash,created_at
		FROM cyber_audit_events WHERE org=$1 AND event='case.case'`, org)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]CaseEntry{}
	for rows.Next() {
		var a AuditEvent
		var id, raw string
		if err := rows.Scan(&id, &a.Seq, &a.Event, &a.Actor, &raw, &a.PrevHash, &a.Hash, &a.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(raw), &a.Payload)
		out[id] = entryOf(a)
	}
	return out, rows.Err()
}

// CaseHead is a point a case is checked against later: keep it outside the ledger.
type CaseHead struct {
	// Seq is how many entries the case had.
	Seq int64 `json:"seq"`
	// Hash is the hash of the last of them.
	Hash string `json:"hash"`
}

// VerifyCase recomputes the case's chain. With a head it also requires the entry at that
// place to have that hash, which is what shows a chain cut short or built again.
func (s *Store) VerifyCase(ctx context.Context, org, id string, head CaseHead) (AuditVerifyReport, error) {
	rep, err := s.VerifyAuditChain(ctx, org, id)
	if err != nil || !rep.Valid {
		return rep, err
	}
	if rep.Events == 0 {
		rep.Valid, rep.Error = false, "no such case"
		return rep, nil
	}
	if head.Hash != "" {
		var hash string
		err := s.db.QueryRowContext(ctx, `SELECT hash FROM cyber_audit_events WHERE org=$1 AND engagement_id=$2 AND seq=$3`, org, id, head.Seq).Scan(&hash)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return rep, err
		}
		if hash != head.Hash {
			rep.Valid, rep.FirstInvalidSeq, rep.Error = false, head.Seq, fmt.Sprintf("entry %d is not the one this head was taken from", head.Seq)
		}
	}
	return rep, nil
}

// caseLine is one exported entry with everything its hash covers.
type caseLine struct {
	Org       string          `json:"org"`
	Case      string          `json:"case"`
	Seq       int64           `json:"seq"`
	Event     string          `json:"event"`
	Actor     string          `json:"actor"`
	Payload   json.RawMessage `json:"payload"`
	PrevHash  string          `json:"prevHash"`
	Hash      string          `json:"hash"`
	CreatedAt int64           `json:"createdAt"`
}

// CaseExport says what an export wrote.
type CaseExport struct {
	// Dir is the directory written.
	Dir string `json:"dir"`
	// Entries is how many entries it holds.
	Entries int `json:"entries"`
	// Head is the last entry's place and hash.
	Head CaseHead `json:"head"`
	// ManifestSHA256 is the hash of MANIFEST.sha256, which holds the hash of every other file.
	ManifestSHA256 string `json:"manifestSha256"`
}

// ExportCase writes the case into a new directory: chain.jsonl, which verifies on its
// own (VerifyCaseFile), case.json, one CSV per kind, and a manifest of hashes. It
// refuses a case whose chain does not verify, and a directory that exists.
func (s *Store) ExportCase(ctx context.Context, org, id, dir string) (CaseExport, error) {
	rep, err := s.VerifyCase(ctx, org, id, CaseHead{})
	if err != nil {
		return CaseExport{}, err
	}
	if !rep.Valid {
		return CaseExport{}, fmt.Errorf("not exported: %s", rep.Error)
	}
	entries, err := s.ReadCase(ctx, org, id)
	if err != nil {
		return CaseExport{}, err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return CaseExport{}, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return CaseExport{}, err
	}
	files := map[string]string{}
	write := func(name string, fill func(io.Writer) error) error {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		sum := sha256.New()
		err = fill(io.MultiWriter(f, sum))
		files[name] = hex.EncodeToString(sum.Sum(nil))
		return errors.Join(err, f.Sync(), f.Close())
	}
	if err := write("chain.jsonl", func(w io.Writer) error { return s.writeChain(ctx, w, org, id) }); err != nil {
		return CaseExport{}, err
	}
	if err := write("case.json", func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(map[string]any{"case": id, "head": CaseHead{int64(rep.Events), rep.LastHash}, "entries": entries})
	}); err != nil {
		return CaseExport{}, err
	}
	for kind, need := range caseKinds {
		if err := write(kind+".csv", func(w io.Writer) error { return writeCaseCSV(w, kind, need, entries) }); err != nil {
			return CaseExport{}, err
		}
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	lines := map[string]string{}
	for n, sum := range files {
		lines[n] = sum
	}
	if err := write("MANIFEST.sha256", func(w io.Writer) error {
		for _, n := range names {
			if _, err := fmt.Fprintf(w, "%s  %s\n", lines[n], n); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return CaseExport{}, err
	}
	return CaseExport{Dir: dir, Entries: len(entries), Head: CaseHead{int64(rep.Events), rep.LastHash}, ManifestSHA256: files["MANIFEST.sha256"]}, nil
}

func (s *Store) writeChain(ctx context.Context, w io.Writer, org, id string) error {
	rows, err := s.db.QueryContext(ctx, `SELECT seq,event,actor,payload_json,prev_hash,hash,created_at
		FROM cyber_audit_events WHERE org=$1 AND engagement_id=$2 ORDER BY seq ASC`, org, id)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for rows.Next() {
		l := caseLine{Org: org, Case: id}
		var raw string
		if err := rows.Scan(&l.Seq, &l.Event, &l.Actor, &raw, &l.PrevHash, &l.Hash, &l.CreatedAt); err != nil {
			return err
		}
		l.Payload = json.RawMessage(raw)
		if err := enc.Encode(l); err != nil {
			return err
		}
	}
	return rows.Err()
}

// writeCaseCSV writes one kind. A cell a spreadsheet would run as a formula gets a
// leading apostrophe; chain.jsonl holds the exact text.
func writeCaseCSV(w io.Writer, kind string, need []string, entries []CaseEntry) error {
	extra := map[string]bool{}
	for _, e := range entries {
		if e.Kind == kind {
			for f := range e.Fields {
				if !slices.Contains(need, f) {
					extra[f] = true
				}
			}
		}
	}
	cols := slices.Clone(need)
	more := make([]string, 0, len(extra))
	for f := range extra {
		more = append(more, f)
	}
	sort.Strings(more)
	cols = append(cols, more...)
	out := csv.NewWriter(w)
	row := func(cells ...string) error {
		for i, c := range cells {
			if c != "" && strings.ContainsRune("=+-@\t\r", rune(c[0])) {
				cells[i] = "'" + c
			}
		}
		return out.Write(cells)
	}
	if err := row(append([]string{"seq", "id", "at_utc", "title", "detail", "source", "confidence"}, append(slices.Clone(cols), "corrects", "corrected_by", "recorded_by", "recorded_at_utc", "hash")...)...); err != nil {
		return err
	}
	for _, e := range entries {
		if e.Kind != kind {
			continue
		}
		cells := []string{fmt.Sprint(e.Seq), e.ID, e.At, e.Title, e.Detail, e.Source, e.Confidence}
		for _, c := range cols {
			cells = append(cells, e.Fields[c])
		}
		if err := row(append(cells, e.Corrects, e.Corrected, e.Actor, e.RecordedAt, e.Hash)...); err != nil {
			return err
		}
	}
	out.Flush()
	return out.Error()
}

// VerifyCaseFile verifies an exported chain.jsonl with no database.
func VerifyCaseFile(r io.Reader) (AuditVerifyReport, error) {
	rep := AuditVerifyReport{LastHash: policy.GenesisHash}
	in := bufio.NewScanner(r)
	in.Buffer(make([]byte, 64*1024), 1<<20)
	for in.Scan() {
		var l caseLine
		if err := json.Unmarshal(in.Bytes(), &l); err != nil {
			return rep, fmt.Errorf("line %d: %w", rep.Events+1, err)
		}
		if rep.Events == 0 {
			rep.Org, rep.EngagementID = l.Org, l.Case
		}
		want, err := auditCanonicalHash(l.Org, l.Case, l.Seq, l.Event, l.Actor, string(l.Payload), l.PrevHash, l.CreatedAt)
		if err != nil {
			return rep, err
		}
		if l.Org != rep.Org || l.Case != rep.EngagementID || l.Seq != int64(rep.Events+1) || l.PrevHash != rep.LastHash || l.Hash != want {
			rep.FirstInvalidSeq, rep.Error = int64(rep.Events+1), fmt.Sprintf("line %d does not follow from the one before it, or was changed", rep.Events+1)
			return rep, nil
		}
		rep.Events, rep.LastHash = rep.Events+1, l.Hash
	}
	rep.Valid = rep.Events > 0 && in.Err() == nil
	return rep, in.Err()
}
