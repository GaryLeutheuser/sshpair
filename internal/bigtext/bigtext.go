// Package bigtext draws digits five rows tall, so a code on screen is easy to
// read from across the room, or for an agent to read with peek.
package bigtext

import "strings"

var glyphs = map[rune][5]string{
	'0': {"█████", "█   █", "█   █", "█   █", "█████"},
	'1': {"  █  ", " ██  ", "  █  ", "  █  ", " ███ "},
	'2': {"█████", "    █", "█████", "█    ", "█████"},
	'3': {"█████", "    █", " ████", "    █", "█████"},
	'4': {"█   █", "█   █", "█████", "    █", "    █"},
	'5': {"█████", "█    ", "█████", "    █", "█████"},
	'6': {"█████", "█    ", "█████", "█   █", "█████"},
	'7': {"█████", "    █", "   █ ", "  █  ", "  █  "},
	'8': {"█████", "█   █", "█████", "█   █", "█████"},
	'9': {"█████", "█   █", "█████", "    █", "█████"},
	' ': {"   ", "   ", "   ", "   ", "   "},
}

// Render returns s drawn in block digits; unknown characters are skipped.
func Render(s string) string {
	var rows [5]strings.Builder
	for _, r := range s {
		g, ok := glyphs[r]
		if !ok {
			continue
		}
		for i := range rows {
			rows[i].WriteString(g[i])
			rows[i].WriteString("  ")
		}
	}
	var out strings.Builder
	for i := range rows {
		out.WriteString("    ")
		out.WriteString(strings.TrimRight(rows[i].String(), " "))
		out.WriteByte('\n')
	}
	return out.String()
}
