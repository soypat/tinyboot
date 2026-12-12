// Package xld reads GNU ld linker scripts for what a size report needs from
// them: the MEMORY regions an image is linked into, and the symbol values their
// ORIGIN and LENGTH expressions are written in terms of.
//
//	var s xld.Script
//	s.Reset(nil)
//	s.Defsym("__flash_size=2048K") // As the link's --defsym flags give it.
//	s.Parse(script)                // Then each s.Include(i), opened by the caller.
//	s.Resolve()
//	for i := range s.NumRegions() {
//		r := s.Region(i) // s.RegionName(i), r.Origin, r.Length, r.Attr
//	}
//
// It follows the style of the other build packages: a [Lexer] over a
// [lexorg.Window] that never holds more than its window of the source, a
// [Script] whose tables are reused across scripts, names kept in one arena, and
// expressions evaluated on demand from where the parser recorded them rather
// than built into trees. SECTIONS and the commands that do not bear on memory
// regions are passed over by balanced delimiters, unread.
//
// [lexorg.Window]: https://pkg.go.dev/github.com/soypat/lexorg#Window
package xld
