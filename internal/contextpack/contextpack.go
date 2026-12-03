// Package contextpack packs context material into a bounded token budget
// across three fidelity tiers — Index, Summary and Raw.
//
// A child agent (or a side channel) cannot always be handed the whole
// conversation it came from: the parent's context may run into hundreds of
// thousands of characters while the child's window is a fraction of that.
// Rather than silently overflowing, the caller offers each piece of material
// in three tiers and lets this package decide which tier the budget can
// actually afford.
//
// The ladder degrades as a whole: Raw first, then Summary, then Index. That
// makes the outcome predictable — a report always says "this pack is at
// Summary fidelity" rather than a mix nobody can reason about.
//
// Tiers are derived deterministically from the raw material: no model call,
// no randomness, same input always yields the same pack.
package contextpack

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrBudget reports that even the lowest fidelity tier does not fit.
var ErrBudget = errors.New("context pack: material does not fit even at index fidelity")

// Layer names one fidelity tier, from highest to lowest.
type Layer int

const (
	// LayerRaw is the verbatim material.
	LayerRaw Layer = 0
	// LayerSummary keeps a head and a tail of the material with an explicit
	// elision marker naming how much was dropped.
	LayerSummary Layer = 1
	// LayerIndex is an outline only: leading lines / headings plus a count of
	// what they stand for. Enough to know what exists, not to work from it.
	LayerIndex Layer = 2
)

// String returns the human name of a tier.
func (l Layer) String() string {
	switch l {
	case LayerRaw:
		return "raw"
	case LayerSummary:
		return "summary"
	case LayerIndex:
		return "index"
	default:
		return "unknown"
	}
}

// Source is one piece of context material offered in all three tiers.
type Source struct {
	// ID identifies the source in reports; empty means "unnamed".
	ID string
	// Index is the outline tier (smallest).
	Index string
	// Summary is the middle tier.
	Summary string
	// Raw is the verbatim material (largest).
	Raw string
	// Priority orders sources when the budget cannot hold everything:
	// higher priority is kept first. Ties fall back to ID.
	Priority int
}

// TextAt returns the text of one tier, or "" when that tier is unavailable.
func (s Source) TextAt(l Layer) string {
	switch l {
	case LayerRaw:
		return s.Raw
	case LayerSummary:
		return s.Summary
	case LayerIndex:
		return s.Index
	}
	return ""
}

// Options controls a pack.
type Options struct {
	// BudgetTokens bounds the assembled pack (0 = DefaultBudgetTokens).
	BudgetTokens int
	// StartLayer is the tier to try first (0 = LayerRaw, the default).
	StartLayer Layer
	// MinLayer is the floor of the degradation ladder. Left at LayerRaw it is
	// treated as "not set" and the ladder runs the full way down to Index.
	MinLayer Layer
	// NoDegrade pins the pack at StartLayer instead of degrading.
	NoDegrade bool
}

// DefaultBudgetTokens is used when a caller leaves the budget unset. It is
// deliberately conservative: a child agent needs room for its own goal,
// tools and output on top of inherited context.
const DefaultBudgetTokens = 8192

// Report is the outcome of a pack: which tier each source was kept at, what
// the budget was and what had to be dropped.
type Report struct {
	// Layer is the floor of the pack: the lowest fidelity any kept source
	// settled at. LayerRaw means everything was kept verbatim.
	Layer Layer
	// BudgetTokens is the budget the pack was made against.
	BudgetTokens int
	// Tokens is the estimated size of the assembled pack.
	Tokens int
	// Included lists the kept sources with the tier each was taken from,
	// in packing order.
	Included []Packed
	// Dropped lists sources no tier could express within the budget.
	Dropped []Dropped
}

// Packed is one kept source and the text actually used for it.
type Packed struct {
	Source Source
	Layer  Layer
	Text   string
	Tokens int
}

// Dropped is one source the budget could not hold.
type Dropped struct {
	Source Source
	Reason string
}

// PackedTokens estimates the block cost of a source's text, using the same
// byte heuristic the rest of the codebase uses for prompt sizing: roughly
// three bytes per token plus a per-block framing cost.
func PackedTokens(text string) int {
	if text == "" {
		return 0
	}
	return (len(text)+2)/3 + 8
}

// normalize fills defaults and rejects nonsense.
func normalize(o Options) Options {
	if o.BudgetTokens <= 0 {
		o.BudgetTokens = DefaultBudgetTokens
	}
	if o.NoDegrade {
		// Pinning: the ladder collapses onto the start tier.
		o.MinLayer = o.StartLayer
		if o.MinLayer > LayerIndex {
			o.MinLayer = LayerIndex
		}
		return o
	}
	if o.MinLayer <= LayerRaw {
		// LayerRaw is the richest tier, so "MinLayer = LayerRaw" means the
		// caller never set a floor: run the ladder the full way down.
		o.MinLayer = LayerIndex
	}
	if o.StartLayer > o.MinLayer {
		// A start richer than the floor would never degrade: clamp it.
		o.StartLayer = o.MinLayer
	}
	return o
}

// Plan packs sources within budget, degrading fidelity one tier at a time
// until the whole set fits.
func Plan(sources []Source, opts Options) (Report, error) {
	o := normalize(opts)
	order := orderByPriority(sources)

	tokens := 0
	var included []Packed
	var dropped []Dropped
	floor := o.StartLayer
	for _, s := range order {
		// Each source degrades independently: keep whatever fidelity the
		// remaining budget can afford, from the richest tier down to the floor.
		placed := false
		for layer := o.StartLayer; layer <= o.MinLayer; layer++ {
			text := s.TextAt(layer)
			if text == "" {
				continue
			}
			n := PackedTokens(text)
			if tokens+n > o.BudgetTokens {
				continue
			}
			included = append(included, Packed{Source: s, Layer: layer, Text: text, Tokens: n})
			tokens += n
			if layer > floor {
				floor = layer
			}
			placed = true
			break
		}
		if !placed {
			dropped = append(dropped, Dropped{Source: s, Reason: "no tier fits the remaining budget"})
		}
	}
	if len(included) == 0 {
		return Report{Layer: floor, BudgetTokens: o.BudgetTokens, Dropped: dropped},
			fmt.Errorf("%w: budget %d tokens, %d source(s)", ErrBudget, o.BudgetTokens, len(order))
	}
	return Report{
		Layer:        floor,
		BudgetTokens: o.BudgetTokens,
		Tokens:       tokens,
		Included:     included,
		Dropped:      dropped,
	}, nil
}

// orderByPriority sorts for deterministic packing: priority descending, then
// ID so identical priorities still pack the same way every run.
func orderByPriority(sources []Source) []Source {
	out := make([]Source, len(sources))
	copy(out, sources)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Render assembles a report into one block of text, one labelled section per
// kept source. A source kept at reduced fidelity is marked as such, so a
// reader knows it is not looking at the whole material.
func (r Report) Render() string {
	if len(r.Included) == 0 {
		return ""
	}
	var b strings.Builder
	for i, p := range r.Included {
		if i > 0 {
			b.WriteString("\n\n")
		}
		head := p.Source.ID
		if head == "" {
			head = fmt.Sprintf("source-%d", i)
		}
		note := ""
		switch p.Layer {
		case LayerSummary:
			note = "（摘要级上下文：材料中段被截断，非全文）"
		case LayerIndex:
			note = "（索引级上下文：仅条目大纲，材料正文不可用）"
		}
		fmt.Fprintf(&b, "## [%s · %s]%s\n%s", head, p.Layer, note, p.Text)
	}
	return b.String()
}
