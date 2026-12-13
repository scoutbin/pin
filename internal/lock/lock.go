// Package lock implements the pin.lock format: parsing, canonical output,
// matching, merging and sensitivity policy.
package lock

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/scoutbin/pin/internal/event"
)

const (
	Unattributed   = "(unattributed)"
	NoPhase        = "-"
	CurrentVersion = 2

	// AnySubcommand matches a started program whatever subcommand it had,
	// or none. It only exists in hand-written entries.
	AnySubcommand = "*"

	maxLine = 64 << 10
)

// Entry is one lock line. Package, Phase and Chain hold decoded values.
// Subcommand is set for start entries only.
// Target and Dest hold decoded values too, except that for file and program
// targets a glob star is a raw `*` and a literal star or backslash is
// escaped with a backslash (see EscapeLiteral). Network targets are written
// as they appear in the lock.
type Entry struct {
	Sensitive  bool
	Package    string
	Phase      string
	Action     event.Action
	Target     string
	Dest       string
	Subcommand string
	Chain      []string
	Comment    string
}

// Lock is a parsed lock. Entries must only change through Add and Prune.
type Lock struct {
	Version  int
	Observed []event.Category
	Entries  []Entry

	idx map[string][]compiled
}

type compiled struct {
	target, dest pattern
	n            int // index in Lock.Entries
}

func canonicalObserved(in []event.Category) []event.Category {
	var out []event.Category
	for _, c := range event.Categories {
		for _, x := range in {
			if x == c {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

func New(observed []event.Category) *Lock {
	return &Lock{Version: CurrentVersion, Observed: canonicalObserved(observed), idx: map[string][]compiled{}}
}

func isAction(a event.Action) bool {
	switch a {
	case event.Connect, event.Start, event.Read, event.Write, event.Move, event.Delete:
		return true
	}
	return false
}

func compileTarget(a event.Action, held string) (pattern, error) {
	if a == event.Connect {
		return compileNet(held)
	}
	return compileFile(held)
}

func compileStart(held, sub string) (pattern, error) {
	if sub != AnySubcommand && sub != "" && !event.ValidSubcommand(sub) {
		return nil, errors.New("invalid subcommand")
	}
	p, err := compileProgram(held)
	if err != nil {
		return nil, err
	}
	return startPat{p, sub}, nil
}

func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// compileEntry validates e and compiles its targets.
func compileEntry(e Entry) (compiled, error) {
	var c compiled
	switch {
	case e.Package == "" || e.Phase == "" || len(e.Chain) == 0:
		return c, errors.New("package, phase and chain are required")
	case !isAction(e.Action):
		return c, fmt.Errorf("unknown action %q", e.Action)
	case !printable(e.Comment):
		return c, errors.New("comment is not printable")
	}
	for _, m := range e.Chain {
		if m == "" {
			return c, errors.New("empty program in chain")
		}
	}
	if (e.Dest != "") != (e.Action == event.Move) {
		return c, errors.New("only move takes a destination")
	}
	if e.Subcommand != "" && e.Action != event.Start {
		return c, errors.New("only start takes a subcommand")
	}
	var err error
	if e.Action == event.Start {
		c.target, err = compileStart(e.Target, e.Subcommand)
	} else {
		c.target, err = compileTarget(e.Action, e.Target)
	}
	if err != nil {
		return c, err
	}
	if e.Dest != "" {
		if c.dest, err = compileTarget(e.Action, e.Dest); err != nil {
			return c, err
		}
	}
	return c, nil
}

func (c compiled) covers(o compiled) bool {
	if !c.target.covers(o.target) {
		return false
	}
	return c.dest == nil || (o.dest != nil && c.dest.covers(o.dest))
}

func encChain(chain []string) string {
	t := make([]string, len(chain))
	for i, m := range chain {
		t[i] = enc(m)
	}
	return strings.Join(t, ">")
}

func encTargets(e Entry) (target, dest string) {
	switch e.Action {
	case event.Connect:
		return e.Target, e.Dest
	case event.Start:
		target = encTargetAs(e.Target, encProgram)
		if e.Subcommand != "" {
			target += ":" + e.Subcommand
		}
		return target, ""
	}
	target = encTarget(e.Target)
	if e.Dest != "" {
		dest = encTarget(e.Dest)
	}
	return target, dest
}

func matchKey(e Entry) string {
	return joinMatchKey(enc(e.Package), enc(e.Phase), e.Action, encChain(e.Chain))
}

func joinMatchKey(pkg, phase string, a event.Action, chain string) string {
	return pkg + " " + phase + " " + string(a) + " " + chain
}

// canonical is the lock line without marking and comment.
func canonical(e Entry) string {
	return keyOf(e).canonical(e.Action)
}

func (k sortKey) canonical(a event.Action) string {
	f := []string{k.pkg, k.phase, string(a), k.target}
	if k.dest != "" {
		f = append(f, k.dest)
	}
	return strings.Join(append(f, "by", k.chain), " ")
}

// Line returns the lock line of e, marked when e is sensitive.
func Line(e Entry) string {
	s := canonical(e)
	if Sensitive(e) {
		s = "! " + s
	}
	if e.Comment != "" {
		s += " # " + e.Comment
	}
	return s
}

// ID is a stable short hash of the canonical line without marking and comment.
func ID(e Entry) string {
	h := sha256.Sum256([]byte(canonical(e)))
	return hex.EncodeToString(h[:6])
}

type sortKey struct {
	pkg, phase, target, dest, chain string
	cat, act                        int
}

var actionRank = map[event.Action]int{
	event.Connect: 0, event.Start: 1, event.Read: 2, event.Write: 3, event.Move: 4, event.Delete: 5,
}

var categoryRank = map[event.Category]int{event.Network: 0, event.Process: 1, event.File: 2}

func keyOf(e Entry) sortKey {
	t, d := encTargets(e)
	return sortKey{enc(e.Package), enc(e.Phase), t, d, encChain(e.Chain), categoryRank[e.Action.Category()], actionRank[e.Action]}
}

func (a sortKey) less(b sortKey) bool {
	if a.pkg != b.pkg {
		if a.pkg == Unattributed || b.pkg == Unattributed {
			return a.pkg == Unattributed
		}
		return a.pkg < b.pkg
	}
	switch {
	case a.phase != b.phase:
		return a.phase < b.phase
	case a.cat != b.cat:
		return a.cat < b.cat
	case a.act != b.act:
		return a.act < b.act
	case a.target != b.target:
		return a.target < b.target
	case a.dest != b.dest:
		return a.dest < b.dest
	}
	return a.chain < b.chain
}

// SortEntries orders entries in place by the canonical sort key.
func SortEntries(entries []Entry) {
	type keyed struct {
		k sortKey
		e Entry
	}
	ks := make([]keyed, len(entries))
	for i, e := range entries {
		ks[i] = keyed{keyOf(e), e}
	}
	sort.SliceStable(ks, func(i, j int) bool { return ks[i].k.less(ks[j].k) })
	for i := range ks {
		entries[i] = ks[i].e
	}
}

// Bytes returns the canonical lock text.
func (l *Lock) Bytes() []byte {
	var b bytes.Buffer
	cats := make([]string, 0, 3)
	for _, c := range canonicalObserved(l.Observed) {
		cats = append(cats, string(c))
	}
	fmt.Fprintf(&b, "pin-lock %d observed=%s\n", CurrentVersion, strings.Join(cats, ","))
	entries := slices.Clone(l.Entries)
	SortEntries(entries)
	for _, e := range entries {
		b.WriteString(Line(e))
		b.WriteByte('\n')
	}
	return b.Bytes()
}

func (l *Lock) reindex() {
	l.idx = make(map[string][]compiled, len(l.Entries))
	for i, e := range l.Entries {
		if c, err := compileEntry(e); err == nil {
			c.n = i
			k := matchKey(e)
			l.idx[k] = append(l.idx[k], c)
		}
	}
}

// Covers reports whether an entry of the lock allows e. Invalid entries are
// never covered.
func (l *Lock) Covers(e Entry) bool {
	c, err := compileEntry(e)
	if err != nil {
		return false
	}
	for _, x := range l.idx[matchKey(e)] {
		if x.covers(c) {
			return true
		}
	}
	return false
}

// Mark is Covers that visits every entry: it sets hit[i] for each entry i
// that allows e.
func (l *Lock) Mark(e Entry, hit []bool) bool {
	c, err := compileEntry(e)
	if err != nil {
		return false
	}
	covered := false
	for _, x := range l.idx[matchKey(e)] {
		if x.covers(c) {
			hit[x.n], covered = true, true
		}
	}
	return covered
}

// SameSubject reports whether a and b do the same action on the same target
// and destination, as written in the lock.
func SameSubject(a, b Entry) bool {
	ta, da := encTargets(a)
	tb, db := encTargets(b)
	return a.Action == b.Action && ta == tb && da == db
}

// Add appends e unless an entry already covers it or e is invalid.
func (l *Lock) Add(e Entry) bool {
	c, err := compileEntry(e)
	if err != nil || l.Covers(e) {
		return false
	}
	e.Sensitive = Sensitive(e)
	c.n = len(l.Entries)
	l.Entries = append(l.Entries, e)
	if l.idx == nil {
		l.idx = map[string][]compiled{}
	}
	k := matchKey(e)
	l.idx[k] = append(l.idx[k], c)
	return true
}

// Stale returns the entries of packages that are no longer installed.
func (l *Lock) Stale(installed func(pkg string) bool) []Entry {
	var out []Entry
	for _, e := range l.Entries {
		if e.Package != Unattributed && !installed(e.Package) {
			out = append(out, e)
		}
	}
	return out
}

// Prune removes and returns the stale entries.
func (l *Lock) Prune(installed func(pkg string) bool) []Entry {
	var keep, gone []Entry
	for _, e := range l.Entries {
		if e.Package != Unattributed && !installed(e.Package) {
			gone = append(gone, e)
			continue
		}
		keep = append(keep, e)
	}
	l.Entries = keep
	l.reindex()
	return gone
}

// oldestVersion is the first lock version pin still reads.
const oldestVersion = 1

func parseHeader(line string) (*Lock, error) {
	f := strings.Split(line, " ")
	if len(f) != 3 || f[0] != "pin-lock" {
		return nil, errors.New("missing or malformed header: upgrade pin")
	}
	if f[1] == "" || strings.Trim(f[1], "0123456789") != "" {
		return nil, errors.New("malformed version: upgrade pin")
	}
	v, _ := strconv.Atoi(f[1])
	if v < oldestVersion || v > CurrentVersion || strings.HasPrefix(f[1], "0") {
		return nil, fmt.Errorf("unsupported lock version %s: upgrade pin", f[1])
	}
	list, ok := strings.CutPrefix(f[2], "observed=")
	if !ok {
		return nil, errors.New("header lacks observed=")
	}
	var obs []event.Category
	seen := map[event.Category]bool{}
	for s := range strings.SplitSeq(list, ",") {
		c := event.Category(s)
		if _, known := categoryRank[c]; !known || seen[c] {
			return nil, fmt.Errorf("invalid observed category %q", s)
		}
		seen[c] = true
		obs = append(obs, c)
	}
	l := New(obs)
	l.Version = v
	return l, nil
}

var conflictMarkers = []string{"<<<<<<<", "=======", ">>>>>>>", "|||||||"}

func parseEntry(line string, version int) (Entry, compiled, bool, error) {
	var e Entry
	var c compiled
	if strings.HasPrefix(line, "#") {
		return e, c, false, errors.New("full-line comments are invalid")
	}
	for _, m := range conflictMarkers {
		if strings.HasPrefix(line, m) {
			return e, c, false, errors.New("unresolved merge conflict")
		}
	}
	body := line
	if i := strings.IndexByte(line, '#'); i >= 0 {
		if i == 0 || line[i-1] != ' ' || i+2 >= len(line) || line[i+1] != ' ' {
			return e, c, false, errors.New("malformed comment")
		}
		body, e.Comment = line[:i-1], line[i+2:]
	}
	body, marked := strings.CutPrefix(body, "! ")
	f := strings.Split(body, " ")
	if len(f) < 6 {
		return e, c, false, errors.New("wrong field count")
	}
	e.Action = event.Action(f[2])
	if !isAction(e.Action) {
		return e, c, false, fmt.Errorf("unknown action %q", f[2])
	}
	want := 6
	if e.Action == event.Move {
		want = 7
	}
	if len(f) != want {
		return e, c, false, errors.New("wrong field count")
	}
	if f[want-2] != "by" {
		return e, c, false, errors.New(`expected "by"`)
	}
	var err error
	if e.Package, err = decValue(f[0]); err != nil {
		return e, c, false, fmt.Errorf("package: %w", err)
	}
	if e.Phase, err = decValue(f[1]); err != nil {
		return e, c, false, fmt.Errorf("phase: %w", err)
	}
	decode := decTarget
	if e.Action == event.Connect {
		decode = func(s string) (string, error) { return s, nil }
	}
	target := f[3]
	switch {
	case e.Action == event.Start && version < 2:
		e.Subcommand = AnySubcommand
	case e.Action == event.Start:
		var hasSub bool
		if target, e.Subcommand, hasSub = strings.Cut(target, ":"); hasSub && e.Subcommand == "" {
			return e, c, false, errors.New("empty subcommand")
		}
		decode = decProgram
	}
	if e.Target, err = decode(target); err != nil {
		return e, c, false, fmt.Errorf("target: %w", err)
	}
	if e.Action == event.Move {
		if e.Dest, err = decode(f[4]); err != nil {
			return e, c, false, fmt.Errorf("destination: %w", err)
		}
	}
	for tok := range strings.SplitSeq(f[want-1], ">") {
		m, err := decValue(tok)
		if err != nil {
			return e, c, false, fmt.Errorf("chain: %w", err)
		}
		e.Chain = append(e.Chain, m)
	}
	if c, err = compileEntry(e); err != nil {
		return e, c, false, err
	}
	return e, c, marked, nil
}

// Parse reads a lock strictly. Any defect rejects the whole lock.
func Parse(r io.Reader) (*Lock, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), maxLine+2)
	var l *Lock
	var parsed []parsedEntry
	comments := map[string]string{}
	n := 0
	fail := func(err error) (*Lock, error) { return nil, fmt.Errorf("line %d: %w", n, err) }
	for sc.Scan() {
		n++
		line := sc.Text()
		if len(line) > maxLine {
			return fail(errors.New("line exceeds 64 KiB"))
		}
		if n == 1 {
			var err error
			if l, err = parseHeader(line); err != nil {
				return fail(err)
			}
			continue
		}
		if line == "" {
			continue
		}
		e, c, marked, err := parseEntry(line, l.Version)
		if err != nil {
			return fail(err)
		}
		if e.Sensitive = sensitiveCompiled(e.Action, c); e.Sensitive && !marked {
			return fail(errors.New("sensitive entry lacks the ! marking"))
		}
		k := keyOf(e)
		canon := k.canonical(e.Action)
		if prev, dup := comments[canon]; dup {
			if prev != e.Comment {
				return fail(errors.New("duplicate entry with a different comment"))
			}
			continue
		}
		comments[canon] = e.Comment
		parsed = append(parsed, parsedEntry{e, c, k})
	}
	if err := sc.Err(); err != nil {
		n++
		if errors.Is(err, bufio.ErrTooLong) {
			return fail(errors.New("line exceeds 64 KiB"))
		}
		return fail(err)
	}
	if l == nil {
		n = 1
		return fail(errors.New("missing header: upgrade pin"))
	}
	sort.SliceStable(parsed, func(i, j int) bool { return parsed[i].k.less(parsed[j].k) })
	l.idx = make(map[string][]compiled, len(parsed))
	for _, p := range parsed {
		p.c.n = len(l.Entries)
		l.Entries = append(l.Entries, p.e)
		m := joinMatchKey(p.k.pkg, p.k.phase, p.e.Action, p.k.chain)
		l.idx[m] = append(l.idx[m], p.c)
	}
	return l, nil
}

type parsedEntry struct {
	e Entry
	c compiled
	k sortKey
}
