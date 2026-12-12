package xdwarf

// LineRange is a half-open address range [Start, End) that a line table
// attributes to one source position.
type LineRange struct {
	Start, End uint64
	File       uint64 // Index into the unit's file table, as [Row.File].
	Line       uint32
	Column     uint32
}

// Ranges is an [iter.Seq] iterator over the unit's line table as address
// ranges rather than points. The line table records a position at each row's
// address, and that position holds until the next row of the same sequence; an
// end_sequence row closes the range before it. A row sharing its address with
// the next one covers no bytes and is left out, as is the last row of a sequence
// that never ends.
//
// Ranges come in table order: ascending within a sequence, but sequences may
// interleave in address. A walk that ends early leaves its reason in
// [LineUnit.Err], as [LineUnit.Rows] does.
func (u *LineUnit) Ranges(yield func(LineRange) bool) {
	var pending LineRange
	havePending := false
	for r := range u.Rows {
		if havePending && r.Address > pending.Start {
			pending.End = r.Address
			if !yield(pending) {
				return
			}
		}
		havePending = !r.EndSequence
		if havePending {
			pending = LineRange{Start: r.Address, File: r.File, Line: r.Line, Column: r.Column}
		}
	}
}

// CleanPathBytes is [CleanPath] done in place: p is rewritten to its shortest
// equivalent path by the rules of [path.Clean] and the result is a prefix of p,
// so a path appended into an arena is cleaned without a copy or an allocation.
// An empty p stays empty.
func CleanPathBytes(p []byte) []byte {
	if len(p) == 0 {
		return p
	}
	// path.Clean's algorithm, writing at w behind reading at r. The output is
	// never longer than the input it was cleaned from, so a write never lands on
	// a byte still to be read.
	n := len(p)
	rooted := p[0] == '/'
	r, w, dotdot := 0, 0, 0
	if rooted {
		r, w, dotdot = 1, 1, 1
	}
	for r < n {
		switch {
		case p[r] == '/':
			r++ // Empty element.
		case p[r] == '.' && (r+1 == n || p[r+1] == '/'):
			r++ // "." element.
		case p[r] == '.' && p[r+1] == '.' && (r+2 == n || p[r+2] == '/'):
			r += 2 // ".." element: drop the last element, or keep the ".." if there is none.
			switch {
			case w > dotdot:
				w--
				for w > dotdot && p[w] != '/' {
					w--
				}
			case !rooted:
				if w > 0 {
					p[w] = '/'
					w++
				}
				p[w], p[w+1] = '.', '.'
				w += 2
				dotdot = w
			}
		default:
			if rooted && w != 1 || !rooted && w != 0 {
				p[w] = '/'
				w++
			}
			for ; r < n && p[r] != '/'; r++ {
				p[w] = p[r]
				w++
			}
		}
	}
	if w == 0 {
		p[0] = '.'
		w = 1
	}
	return p[:w]
}
