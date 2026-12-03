package contextpack

import (
	"fmt"
	"strings"
)

// Derive builds all three tiers of a source from one flat block of material.
//
// This is the practical path: the parent hands the child one long string
// (a tool result, a file, a transcript), not three curated versions. Rather
// than calling a model to summarise, the tiers are derived by cutting —
// cheap, deterministic and honest about what they are.
//
// Summary keeps the head and the tail, because for a transcript the opening
// states the goal and the ending states the outcome; the middle is what a
// bounded reader can least afford to lose the edges of. Index keeps only the
// first lines, each cut to a short width, so a child can still see what the
// material is about without reading it.
func Derive(id, raw string) Source {
	text := strings.TrimSpace(raw)
	return Source{
		ID:      id,
		Raw:     text,
		Summary: summaryTier(text),
		Index:   indexTier(text),
	}
}

// SummarySplitRatio is the share of the material the summary tier keeps from
// the head; the remainder is taken from the tail.
const SummarySplitRatio = 3

// IndexLines bounds how many lines an index tier lists.
const IndexLines = 40

// indexLineWidth bounds the width of one index line.
const indexLineWidth = 120

// summaryTier keeps a head and a tail of the material with an explicit note
// naming what was dropped. Short material is returned whole — there is
// nothing to elide.
func summaryTier(text string) string {
	if text == "" {
		return ""
	}
	total := len(text)
	// Below the split threshold elision would cost more than it saves.
	if total <= 8*indexLineWidth {
		return text
	}
	headLen := total / SummarySplitRatio
	tailLen := total / (SummarySplitRatio * 2)
	head := text[:headLen]
	tail := text[total-tailLen:]
	// Cut at line boundaries so the halves do not start mid-word.
	if i := strings.IndexByte(head[len(head)-indexLineWidth:], '\n'); i >= 0 {
		head = head[:len(head)-indexLineWidth+i]
	}
	if i := strings.IndexByte(tail[:indexLineWidth], '\n'); i >= 0 {
		tail = tail[i+1:]
	}
	dropped := total - len(head) - len(tail)
	return head + "\n[…此处省略 " + fmt.Sprintf("%d", dropped) + " 字符的中段内容，以上为摘要级上下文…]\n" + tail
}

// indexTier reduces the material to its leading lines, each cut to a short
// width, plus a footer stating how much more exists.
func indexTier(text string) string {
	if text == "" {
		return ""
	}
	lines := strings.Split(text, "\n")
	total := len(lines)
	kept := lines
	if total > IndexLines {
		kept = lines[:IndexLines]
	}
	var b strings.Builder
	for i, line := range kept {
		w := strings.TrimSpace(line)
		if len(w) > indexLineWidth {
			w = w[:indexLineWidth] + "…"
		}
		fmt.Fprintf(&b, "%d. %s\n", i+1, w)
	}
	if total > IndexLines {
		fmt.Fprintf(&b, "（共 %d 行，仅列出前 %d 行）\n", total, IndexLines)
	}
	return strings.TrimRight(b.String(), "\n")
}
