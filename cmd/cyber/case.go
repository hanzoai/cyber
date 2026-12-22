package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/hanzoai/cyber/pkg/control"
)

const caseUsage = `usage: cyber case <open|add|list|read|verify|export> [flags]

  open    --case ID --title T --source S
  add     --case ID --in FILE|-                 a JSON array of entries, or one per line; all or none
  add     --case ID --kind K --at TIME --title T --source S --confidence C [--detail D] [--corrects ID] [--field k=v ...]
  list
  read    --case ID [--kind K] [--after N] [--limit N]
  verify  --case ID [--seq N --hash H]          a head kept elsewhere shows a chain cut short or rebuilt
  verify  --file chain.jsonl                    an export, with no database
  export  --case ID [--out DIR]

Every command takes --data-dir (default $HANZO_CYBER_DATA_DIR), --org and --by.`

type fields map[string]string

func (f fields) String() string { return "" }
func (f fields) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok {
		return errors.New("k=v")
	}
	f[k] = val
	return nil
}

// runCase is the ledger at a terminal and for hanzo-mcp: JSON on stdout, errors on stderr.
func runCase(args []string) error {
	if len(args) == 0 {
		return errors.New(caseUsage)
	}
	who := "unknown"
	if u, err := user.Current(); err == nil {
		who = u.Username
	}
	fs := flag.NewFlagSet("case "+args[0], flag.ContinueOnError)
	var (
		r       control.CaseEntryReq
		dataDir = fs.String("data-dir", defaultDataDir(), "directory of the store")
		org     = fs.String("org", "local", "tenant org")
		by      = fs.String("by", who, "who is writing")
		id      = fs.String("case", "", "case id")
		in      = fs.String("in", "", "file of entries, or - for stdin")
		out     = fs.String("out", "", "new directory for the export")
		file    = fs.String("file", "", "exported chain.jsonl")
		seq     = fs.Int64("seq", 0, "place of a head kept elsewhere")
		hash    = fs.String("hash", "", "hash of that head")
		after   = fs.Int64("after", 0, "entries past this place")
		limit   = fs.Int("limit", 200, "how many entries")
	)
	r.Fields = map[string]string{}
	fs.StringVar(&r.Kind, "kind", "", "kind of entry")
	fs.StringVar(&r.At, "at", "", "when it happened: RFC 3339 with a zone, or unknown")
	fs.StringVar(&r.Title, "title", "", "the statement in one line")
	fs.StringVar(&r.Detail, "detail", "", "anything more")
	fs.StringVar(&r.Source, "source", "", "where the statement comes from")
	fs.StringVar(&r.Confidence, "confidence", "", "confirmed, likely or unknown")
	fs.StringVar(&r.Corrects, "corrects", "", "id of the entry this replaces")
	fs.Var(fields(r.Fields), "field", "k=v, repeatable")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	show := func(v any, err error) error {
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	verdict := func(rep control.AuditVerifyReport, err error) error {
		if err := show(rep, err); err != nil {
			return err
		}
		if !rep.Valid {
			return errors.New("the case does not verify")
		}
		return nil
	}
	if args[0] == "verify" && *file != "" {
		f, err := os.Open(expandHome(*file))
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		return verdict(control.VerifyCaseFile(f))
	}

	dir := expandHome(*dataDir)
	store, err := control.OpenStore(dir)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	switch args[0] {
	case "open":
		return show(store.OpenCase(ctx, *org, *id, *by, r.Title, r.Source))
	case "add":
		reqs := []control.CaseEntryReq{r}
		if *in != "" {
			if reqs, err = readEntries(*in); err != nil {
				return err
			}
		}
		added, err := store.AddCase(ctx, *org, *id, *by, reqs)
		if err != nil {
			return err
		}
		last := added[len(added)-1]
		ids := make([]string, 0, len(added))
		for _, e := range added {
			ids = append(ids, e.ID)
		}
		return show(map[string]any{"added": len(added), "ids": ids, "head": control.CaseHead{Seq: last.Seq, Hash: last.Hash}}, nil)
	case "list":
		return show(store.ListCases(ctx, *org))
	case "read":
		all, err := store.ReadCase(ctx, *org, *id)
		page := []control.CaseEntry{}
		for _, e := range all {
			if len(page) < *limit && e.Seq > *after && (r.Kind == "" || e.Kind == r.Kind) {
				page = append(page, e)
			}
		}
		return show(page, err)
	case "verify":
		return verdict(store.VerifyCase(ctx, *org, *id, control.CaseHead{Seq: *seq, Hash: *hash}))
	case "export":
		to := expandHome(*out)
		if to == "" {
			to = filepath.Join(dir, "exports", *id+"-"+time.Now().UTC().Format("20060102T150405Z"))
		}
		return show(store.ExportCase(ctx, *org, *id, to))
	}
	return errors.New(caseUsage)
}

func readEntries(path string) ([]control.CaseEntryReq, error) {
	var raw []byte
	var err error
	if path == "-" {
		raw, err = io.ReadAll(os.Stdin)
	} else {
		raw, err = os.ReadFile(expandHome(path))
	}
	if err != nil {
		return nil, err
	}
	var out []control.CaseEntryReq
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
		err := dec.Decode(&out)
		return out, err
	}
	for {
		var r control.CaseEntryReq
		if err := dec.Decode(&r); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, fmt.Errorf("entry %d: %w", len(out)+1, err)
		}
		out = append(out, r)
	}
}
