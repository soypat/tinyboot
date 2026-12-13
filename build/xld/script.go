package xld

import (
	"io"
	"math"
	"strings"

	"github.com/soypat/tinyboot/build"
)

// MaxSources bounds the scripts one [Script] reads: the top script and the
// scripts it INCLUDEs. GNU ld caps INCLUDE nesting at a similar depth.
const MaxSources = 16

// srcDefsym is the source index of an expression given to [Script.Defsym].
const srcDefsym = 0xff

// Attr is a set of MEMORY region attributes.
type Attr uint8

const (
	AttrR Attr = 1 << iota // r: read-only sections
	AttrW                  // w: read/write sections
	AttrX                  // x: executable sections
	AttrA                  // a: allocatable sections
	AttrI                  // i or l: initialized sections
)

// AppendString appends the set's letters in the canonical order "rwxai".
func (a Attr) AppendString(dst []byte) []byte {
	const letters = "rwxai"
	for i := range len(letters) {
		if a&(1<<i) != 0 {
			dst = append(dst, letters[i])
		}
	}
	return dst
}

func attrOf(c byte) (Attr, bool) {
	switch c | 0x20 {
	case 'r':
		return AttrR, true
	case 'w':
		return AttrW, true
	case 'x':
		return AttrX, true
	case 'a':
		return AttrA, true
	case 'i', 'l':
		return AttrI, true
	}
	return 0, false
}

// Region is one entry of a MEMORY command. Origin and Length are valid after
// [Script.Resolve] succeeds.
type Region struct {
	Origin, Length uint64
	// Attr holds the attributes the region accepts and NotAttr those negated by
	// '!': "(rx!w)" sets Attr to r|x and NotAttr to w.
	Attr, NotAttr Attr
}

// End returns the address one past the region's last byte.
func (r Region) End() uint64 { return r.Origin + r.Length }

// Contains reports whether addr lies within the region.
func (r Region) Contains(addr uint64) bool { return addr >= r.Origin && addr-r.Origin < r.Length }

// span locates a name in a Script's arena.
type span struct{ off, n uint32 }

// exprRef locates a recorded expression: a source and the offset of its first
// token there.
type exprRef struct {
	src uint8
	off Pos
}

type evalState uint8

const (
	stateUnevaluated evalState = iota
	stateEvaluating
	stateDone
	stateFailed
)

// lazy is an expression evaluated on first demand and remembered after.
type lazy struct {
	expr  exprRef
	state evalState
	v     uint64
	err   error
}

type regionInfo struct {
	name           span
	origin, length lazy
}

// symbol is one top-level assignment, or a --defsym. A name may be assigned
// more than once; each assignment is its own symbol and seq orders them.
type symbol struct {
	name    span
	op      Token // TokAssign or a compound assignment such as TokAddAssign.
	provide bool  // PROVIDE: stands only where no plain assignment does.
	seq     uint32
	val     lazy
}

// Script reads the parts of a GNU ld linker script a size report needs: the
// MEMORY regions and the top-level symbol assignments their expressions may
// refer to. SECTIONS and the other commands are passed over unread.
//
// Parsing records where each expression lies rather than evaluating it, and
// evaluation happens on demand, so a script may refer to symbols defined after
// the point of use and DEFINED(x) ? x : 0 evaluates as ld does. A reference
// within the n-th assignment sees the assignments before it; a region
// expression and [Script.Symbol] see them all. The readers given to
// [Script.Parse] must therefore outlive [Script.Resolve] and [Script.Symbol].
//
// A Script is reusable: [Script.Reset] forgets one script and keeps the tables,
// so reading the same kind of script again allocates nothing. Evaluation
// recurses on the goroutine stack, never the heap, to a fixed depth.
//
// INCLUDE is reported rather than followed: after Parse, [Script.Include] names
// each script to Parse next, which keeps file access with the caller.
type Script struct {
	lex     Lexer
	win     []byte
	srcs    [MaxSources]io.ReaderAt
	nsrc    int
	defsrc  strings.Reader // Backs Defsym, reset per call.
	regions []Region
	rinfo   []regionInfo
	syms    []symbol
	incl    []span
	names   []byte // Arena holding every name above.
	seq     uint32 // Next symbol's seq.

	// Parser state: the current token, which source the lexer reads, the
	// nesting depth of the expression being read and the assignments it sees.
	tok      Token
	start    Pos
	lit      []byte
	src      uint8
	depth    int
	seqLimit uint32
}

// Reset forgets the script read so far, keeping the tables and buffers for the
// next one. A non-nil win replaces the window sources are read through.
func (s *Script) Reset(win []byte) {
	if win != nil {
		s.win = win
	}
	clear(s.srcs[:s.nsrc]) // Release the readers.
	s.nsrc = 0
	s.regions = s.regions[:0]
	s.rinfo = s.rinfo[:0]
	s.syms = s.syms[:0]
	s.incl = s.incl[:0]
	s.names = s.names[:0]
	s.seq = 0
	s.lex.ReuseLiteralBuffer = true
}

// Defsym defines a symbol as ld's --defsym does: arg is "name=expression", as
// in "__flash_size=2048K". The expression is evaluated now and may refer to
// symbols defined before it.
func (s *Script) Defsym(arg string) error {
	s.defsrc.Reset(arg)
	s.lex.DropBuffered() // The reader is the same, its bytes are not.
	s.lex.ReuseLiteralBuffer = true
	s.depth = 0
	if err := s.seek(srcDefsym, 0); err != nil {
		return err
	}
	if s.tok != TokIdent {
		return s.unexpected("expected symbol name")
	}
	name := s.addName(s.lit)
	s.next()
	if s.tok != TokAssign {
		return s.unexpected("expected '='")
	}
	s.next()
	ref := exprRef{src: srcDefsym, off: s.start}
	if _, err := s.expr(false); err != nil {
		return err
	}
	if s.tok != TokEOF {
		return s.unexpected("expected end of definition")
	}
	s.syms = append(s.syms, symbol{name: name, op: TokAssign, seq: s.seq, val: lazy{expr: ref}})
	s.seq++
	_, err := s.symbolValue(len(s.syms) - 1)
	return err
}

// Parse reads the script in r, which must start at offset 0, adding its
// regions, assignments and includes to those already read.
func (s *Script) Parse(r io.ReaderAt) error {
	if r == nil {
		return errNilReader
	} else if s.nsrc >= MaxSources {
		return build.ErrTooManySources
	}
	s.lex.ReuseLiteralBuffer = true
	s.srcs[s.nsrc] = r
	src := uint8(s.nsrc)
	s.nsrc++
	s.depth = 0
	if err := s.seek(src, 0); err != nil {
		return err
	}
	for {
		var err error
		switch tok := s.tok; tok {
		case TokEOF:
			return nil
		case TokSemi:
			s.next()
		case TokMEMORY:
			err = s.parseMemory()
		case TokINCLUDE:
			s.next()
			if s.tok != TokString && s.tok != TokIdent {
				return s.unexpected("expected script name")
			}
			s.incl = append(s.incl, s.addName(s.lit))
			s.next()
		case TokPROVIDE, TokPROVIDE_HIDDEN, TokHIDDEN:
			s.next()
			if err = s.expect(TokLParen, "expected '('"); err != nil {
				return err
			}
			if s.tok != TokIdent {
				return s.unexpected("expected symbol name")
			}
			if err = s.parseAssignment(tok != TokHIDDEN, true); err != nil {
				return err
			}
			err = s.expect(TokRParen, "expected ')'")
		case TokIdent:
			err = s.parseAssignment(false, false)
		default:
			if !tok.IsKeyword() {
				return s.unexpected("expected a command or an assignment")
			}
			// SECTIONS and commands such as ENTRY(sym) or ASSERT(expr, msg):
			// nothing in them bears on memory regions.
			s.next()
			if s.tok == TokLParen || s.tok == TokLBrace {
				err = s.skipBalanced()
			}
		}
		if err != nil {
			return err
		}
	}
}

// parseAssignment reads a statement starting with an identifier: an
// assignment, which is recorded, or a command such as OUTPUT_ARCH(arm) or
// PHDRS { ... }, which is passed over. A wrapped assignment is the argument of
// PROVIDE, PROVIDE_HIDDEN or HIDDEN: it must be one, and ends at the ')' the
// caller reads rather than at a ';'.
func (s *Script) parseAssignment(provide, wrapped bool) error {
	mark := len(s.names)
	name := s.addName(s.lit)
	dot := len(s.lit) == 1 && s.lit[0] == '.'
	s.next()
	if !s.tok.isAssign() {
		s.names = s.names[:mark]
		if wrapped {
			return s.unexpected("expected an assignment")
		}
		if s.tok == TokLParen || s.tok == TokLBrace {
			return s.skipBalanced()
		}
		return nil // A command without arguments, such as FORCE_COMMON_ALLOCATION.
	}
	op := s.tok
	s.next()
	ref := exprRef{src: s.src, off: s.start}
	if _, err := s.expr(false); err != nil {
		return err
	}
	if dot {
		// The location counter only means something within SECTIONS.
		s.names = s.names[:mark]
	} else {
		s.syms = append(s.syms, symbol{name: name, op: op, provide: provide, seq: s.seq, val: lazy{expr: ref}})
		s.seq++
	}
	if !wrapped && s.tok != TokSemi {
		return s.unexpected("expected ';'")
	}
	return nil
}

// parseMemory reads a MEMORY command:
//
//	MEMORY { name [(attr)] : ORIGIN = expr, LENGTH = expr ... }
func (s *Script) parseMemory() error {
	s.next()
	if err := s.expect(TokLBrace, "expected '{' after MEMORY"); err != nil {
		return err
	}
	for s.tok != TokRBrace {
		switch s.tok {
		case TokComma, TokSemi:
			s.next()
			continue
		case TokIdent:
		default:
			return s.unexpected("expected memory region name")
		}
		if s.regionIndex(s.lit) >= 0 {
			return &SyntaxError{Off: s.start, Err: build.ErrDuplicateRegion}
		}
		var info regionInfo
		var reg Region
		info.name = s.addName(s.lit)
		s.next()
		if s.tok == TokLParen {
			s.next()
			negate := false
			for s.tok != TokRParen {
				switch s.tok {
				case TokNot:
					negate = true
				case TokIdent:
					for _, c := range s.lit {
						a, ok := attrOf(c)
						if !ok {
							return &SyntaxError{Off: s.start, Err: build.ErrBadMemoryAttr}
						}
						if negate {
							reg.NotAttr |= a
						} else {
							reg.Attr |= a
						}
					}
				default:
					return s.unexpected("expected memory region attributes")
				}
				s.next()
			}
			s.next()
		}
		if err := s.expect(TokColon, "expected ':' after memory region name"); err != nil {
			return err
		}
		var err error
		if info.origin.expr, err = s.regionField(TokORIGIN, "org", "o"); err != nil {
			return err
		}
		if s.tok == TokComma {
			s.next()
		}
		if info.length.expr, err = s.regionField(TokLENGTH, "len", "l"); err != nil {
			return err
		}
		s.regions = append(s.regions, reg)
		s.rinfo = append(s.rinfo, info)
	}
	s.next()
	return nil
}

// regionField reads "ORIGIN = expr" or "LENGTH = expr", either spelled out or
// by one of its abbreviations, and returns where the expression lies.
func (s *Script) regionField(kw Token, abbrev1, abbrev2 string) (exprRef, error) {
	if s.tok != kw && !(s.tok == TokIdent && (string(s.lit) == abbrev1 || string(s.lit) == abbrev2)) {
		return exprRef{}, s.unexpected("expected " + kw.String())
	}
	s.next()
	if err := s.expect(TokAssign, "expected '='"); err != nil {
		return exprRef{}, err
	}
	ref := exprRef{src: s.src, off: s.start}
	_, err := s.expr(false)
	return ref, err
}

// skipBalanced passes over a parenthesized or braced group, the current token
// being its opener, and whatever it nests.
func (s *Script) skipBalanced() error {
	start := s.start
	depth := 0
	for {
		switch s.tok {
		case TokLParen, TokLBrace:
			depth++
		case TokRParen, TokRBrace:
			depth--
		case TokEOF:
			return &SyntaxError{Off: start, Msg: "unbalanced group"}
		case TokIllegal:
			return s.lexErr()
		}
		s.next()
		if depth == 0 {
			return nil
		}
	}
}

// NumIncludes returns the number of INCLUDE commands read so far, including
// those of included scripts already parsed.
func (s *Script) NumIncludes() int { return len(s.incl) }

// Include returns the script name the i-th INCLUDE command gave, valid until
// [Script.Reset]. Parsing the script it names may add further includes.
func (s *Script) Include(i int) []byte { return s.bytes(s.incl[i]) }

// Resolve evaluates the origin and length of every region. It stops at the
// first expression that cannot be evaluated, which it reports as an
// [*EvalError].
func (s *Script) Resolve() error {
	s.depth = 0
	for i := range s.regions {
		o, err := s.regionValue(i, false)
		if err != nil {
			return err
		}
		l, err := s.regionValue(i, true)
		if err != nil {
			return err
		}
		s.regions[i].Origin, s.regions[i].Length = o, l
	}
	return nil
}

// NumRegions returns the number of MEMORY regions read.
func (s *Script) NumRegions() int { return len(s.regions) }

// Region returns the i-th MEMORY region, in the order the script defines them.
func (s *Script) Region(i int) Region { return s.regions[i] }

// RegionName returns the name of the i-th region, valid until [Script.Reset].
func (s *Script) RegionName(i int) []byte { return s.bytes(s.rinfo[i].name) }

// RegionIndex returns the index of the region named name, or -1.
func (s *Script) RegionIndex(name []byte) int { return s.regionIndex(name) }

// Symbol evaluates the last assignment to the symbol named name.
func (s *Script) Symbol(name string) (uint64, error) {
	i := -1
	for j := range s.syms {
		if string(s.bytes(s.syms[j].name)) == name && (!s.syms[j].provide || i < 0 || s.syms[i].provide) {
			i = j
		}
	}
	if i < 0 {
		return 0, build.ErrUndefinedSymbol
	}
	s.depth = 0
	return s.symbolValue(i)
}

func (s *Script) regionIndex(name []byte) int {
	for i := range s.rinfo {
		if string(s.bytes(s.rinfo[i].name)) == string(name) {
			return i
		}
	}
	return -1
}

// lookup returns the assignment a reference to name sees from an expression
// of seq limit: the last one before it, else, as ld's repeated passes resolve a
// forward reference, the last one anywhere. -1 if there is none.
func (s *Script) lookup(name []byte, limit uint32) int {
	if i := s.lookupBefore(name, limit); i >= 0 {
		return i
	}
	return s.lookupBefore(name, noLimit)
}

// lookupBefore returns the last assignment to name before seq limit: a plain
// one if there is any, else a PROVIDE. -1 if there is none. This is what
// DEFINED tests, and what a compound assignment updates.
func (s *Script) lookupBefore(name []byte, limit uint32) int {
	found, provided := -1, -1
	for i := range s.syms {
		sym := &s.syms[i]
		if sym.seq >= limit || string(s.bytes(sym.name)) != string(name) {
			continue
		}
		if sym.provide {
			provided = i
		} else {
			found = i
		}
	}
	if found < 0 {
		return provided
	}
	return found
}

func (s *Script) addName(b []byte) span {
	sp := span{off: uint32(len(s.names)), n: uint32(len(b))}
	s.names = append(s.names, b...)
	return sp
}

func (s *Script) bytes(sp span) []byte { return s.names[sp.off : sp.off+sp.n : sp.off+sp.n] }

func (s *Script) reader(src uint8) io.ReaderAt {
	if src == srcDefsym {
		return &s.defsrc
	}
	return s.srcs[src]
}

// next reads the next token into the parser state.
func (s *Script) next() { s.tok, s.start, s.lit = s.lex.NextToken() }

// seek moves the parser to the token at off in source src.
func (s *Script) seek(src uint8, off Pos) error {
	s.src = src
	if err := s.lex.Reset(s.reader(src), int64(off), s.win); err != nil {
		return err
	}
	s.next()
	return nil
}

func (s *Script) expect(tok Token, msg string) error {
	if s.tok != tok {
		return s.unexpected(msg)
	}
	s.next()
	return nil
}

// unexpected reports the current token as out of place, or the lexer's error
// if lexing it failed.
func (s *Script) unexpected(msg string) error {
	if s.tok == TokIllegal {
		return s.lexErr()
	}
	return &SyntaxError{Off: s.start, Msg: msg}
}

func (s *Script) lexErr() error {
	if err := s.lex.Err(); err != nil {
		return err
	}
	return &SyntaxError{Off: s.start, Msg: "illegal token"}
}

// noLimit is the seq limit of an expression that sees every assignment.
const noLimit = math.MaxUint32
