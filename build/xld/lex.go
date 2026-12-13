package xld

import (
	"errors"
	"io"
	"strconv"

	"github.com/soypat/lexorg"
	"github.com/soypat/tinyboot/build"
)

// defaultWindowSize is the window a Lexer reads through when given none. A
// linker script is a few kilobytes, so one fill usually holds all of it.
const defaultWindowSize = 4096

const defaultLitBuflen = 128

var (
	errNilReader      = errors.New("xld: nil reader")
	errNegativeOffset = errors.New("xld: negative offset")
	errMemoryLimit    = errors.New("xld: literal exceeds MaxLiteral")
)

// Lexer tokenizes a GNU ld linker script. Script syntax is defined over single
// bytes, so no UTF-8 decoding happens at the token layer. The lexer reads from
// an [io.ReaderAt] through a [lexorg.Window] and can be Reset to any absolute
// offset, which is how a [Script] goes back to an expression it recorded to
// evaluate it.
//
// It is modeled on github.com/soypat/piudf's piulex.Lexer.
type Lexer struct {
	w       lexorg.Window
	pos     int64 // Absolute offset of ch.
	ch      byte  // Current byte, a copy: window refills do not invalidate it.
	chvalid bool  // ch holds a byte read from the source.
	idbuf   []byte
	err     error

	// ReuseLiteralBuffer makes NextToken reuse the literal buffer between
	// calls: returned literals are only valid until the next NextToken. This
	// bounds lexer memory to the largest single literal.
	ReuseLiteralBuffer bool
	// MaxLiteral bounds the byte length of a single literal. Exceeding it fails
	// the token. <=0 means unlimited.
	MaxLiteral int
}

// Pos returns the absolute byte offset of the current byte.
func (l *Lexer) Pos() Pos { return Pos(l.pos) }

// Err returns the lexer error, or nil if the input merely ended.
func (l *Lexer) Err() error {
	if l.err != nil {
		return l.err
	}
	if err := l.w.Err(); err != io.EOF {
		return err
	}
	return nil
}

// IsDone reports whether the lexer has no current byte, because the input
// ended or a read failed.
func (l *Lexer) IsDone() bool { return !l.chvalid }

// Reset points the lexer at absolute offset off of r, reading through buf. A
// nil buf keeps the buffer of a previous Reset, or has the lexer allocate a
// default-sized one on first use. Bytes buffered by an earlier Reset over the
// same r and buf are reused, so a jump landing inside the window costs no read.
// See [lexorg.Window.Reset] for the requirement on r's dynamic type.
func (l *Lexer) Reset(r io.ReaderAt, off int64, buf []byte) error {
	if r == nil {
		return errNilReader
	} else if off < 0 {
		return errNegativeOffset
	}
	if buf == nil && l.w.BufferCapacity() == 0 {
		buf = make([]byte, defaultWindowSize)
	}
	l.w.Reset(r, buf)
	l.err = nil
	l.pos = off
	l.ch, l.chvalid = l.w.ByteAt(off)
	return l.Err()
}

// DropBuffered discards the source bytes the lexer holds, so the next token
// re-reads them. It is needed only for a reader that serves different bytes at
// the same offset over time; see [lexorg.Window.Drop].
func (l *Lexer) DropBuffered() { l.w.Drop() }

func (l *Lexer) advance() {
	l.pos++
	l.ch, l.chvalid = l.w.ByteAt(l.pos)
}

// peekIs reports whether the byte after the current one is c.
func (l *Lexer) peekIs(c byte) bool {
	b, ok := l.w.ByteAt(l.pos + 1)
	return ok && b == c
}

// SkipWhitespace moves past whitespace and comments: /* */ blocks as ld has
// them, and the // and # line comments lld also accepts, which scripts written
// for it use.
func (l *Lexer) SkipWhitespace() {
	for l.chvalid {
		switch {
		case isWhitespace(l.ch):
			l.advance()
		case l.ch == '#' || l.ch == '/' && l.peekIs('/'):
			for l.chvalid && l.ch != '\n' {
				l.advance()
			}
		case l.ch == '/' && l.peekIs('*'):
			start := l.Pos()
			l.advance()
			l.advance()
			for l.chvalid && !(l.ch == '*' && l.peekIs('/')) {
				l.advance()
			}
			if !l.chvalid {
				l.errAt(start, "unterminated comment")
				return
			}
			l.advance()
			l.advance()
		default:
			return
		}
	}
}

// NextToken returns the next token, its starting byte offset, and its literal
// value: the text of an identifier or number, the contents of a string, the
// byte of a TokPunct. Returns TokEOF at end of input and TokIllegal on errors;
// call Err for the failure cause.
func (l *Lexer) NextToken() (tok Token, start Pos, literal []byte) {
	l.SkipWhitespace() // Skip early, not after tokenizing: more intuitive lexer behavior.
	start = l.Pos()
	if l.err != nil {
		return TokIllegal, start, nil
	}
	if !l.chvalid {
		if l.Err() != nil {
			return TokIllegal, start, nil
		}
		return TokEOF, start, nil
	}
	ok := true
	ch := l.ch
	switch {
	case isIdentStart(ch):
		literal, ok = l.readWhile(isIdentChar)
		tok = Lookup(literal)
	case isDigit(ch):
		// Radix and scale suffixes and hex digits all continue a number;
		// ParseNumber sorts out which is which.
		literal, ok = l.readWhile(isAlnum)
		tok = TokNumber
	case ch == '"':
		literal, ok = l.readString()
		tok = TokString
	default:
		return l.readPunct(), start, nil
	}
	if !ok {
		return TokIllegal, start, literal
	}
	return tok, start, literal
}

// readPunct lexes an operator or delimiter, longest match first.
func (l *Lexer) readPunct() Token {
	ch := l.ch
	l.advance()
	// next consumes the current byte if it is c, reporting whether it did.
	next := func(c byte) bool {
		if l.chvalid && l.ch == c {
			l.advance()
			return true
		}
		return false
	}
	switch ch {
	case '{':
		return TokLBrace
	case '}':
		return TokRBrace
	case '(':
		return TokLParen
	case ')':
		return TokRParen
	case ':':
		return TokColon
	case ';':
		return TokSemi
	case ',':
		return TokComma
	case '?':
		return TokQuestion
	case '~':
		return TokTilde
	case '^':
		return TokXor
	case '%':
		return TokPercent
	case '=':
		if next('=') {
			return TokEq
		}
		return TokAssign
	case '!':
		if next('=') {
			return TokNe
		}
		return TokNot
	case '+':
		if next('=') {
			return TokAddAssign
		}
		return TokPlus
	case '-':
		if next('=') {
			return TokSubAssign
		}
		return TokMinus
	case '*':
		if next('=') {
			return TokMulAssign
		}
		return TokStar
	case '/':
		if next('=') {
			return TokDivAssign
		}
		return TokSlash
	case '&':
		if next('&') {
			return TokLAnd
		} else if next('=') {
			return TokAndAssign
		}
		return TokAnd
	case '|':
		if next('|') {
			return TokLOr
		} else if next('=') {
			return TokOrAssign
		}
		return TokOr
	case '<':
		if next('<') {
			if next('=') {
				return TokShlAssign
			}
			return TokShl
		} else if next('=') {
			return TokLe
		}
		return TokLt
	case '>':
		if next('>') {
			if next('=') {
				return TokShrAssign
			}
			return TokShr
		} else if next('=') {
			return TokGe
		}
		return TokGt
	}
	return TokPunct
}

// readWhile lexes the run of bytes accepted by class.
func (l *Lexer) readWhile(class func(byte) bool) (lit []byte, ok bool) {
	start := l.bufstart()
	for l.chvalid && class(l.ch) {
		if !l.appendLit(start, l.ch) {
			return l.idbuf[start:], false
		}
		l.advance()
	}
	return l.idbuf[start:], true
}

// readString lexes a "quoted" string. ld strings have no escapes.
func (l *Lexer) readString() (lit []byte, ok bool) {
	start := l.bufstart()
	strStart := l.Pos()
	l.advance() // consume '"'
	for l.chvalid && l.ch != '"' {
		if !l.appendLit(start, l.ch) {
			return l.idbuf[start:], false
		}
		l.advance()
	}
	if !l.chvalid {
		l.errAt(strStart, "unterminated string")
		return l.idbuf[start:], false
	}
	l.advance() // consume '"'
	return l.idbuf[start:], true
}

// appendLit appends b to the literal being built, honoring MaxLiteral.
func (l *Lexer) appendLit(litStart int, b byte) bool {
	if l.MaxLiteral > 0 && len(l.idbuf)-litStart >= l.MaxLiteral {
		if l.err == nil {
			l.err = errMemoryLimit
		}
		return false
	}
	l.idbuf = append(l.idbuf, b)
	return true
}

func (l *Lexer) bufstart() int {
	if l.ReuseLiteralBuffer {
		l.idbuf = l.idbuf[:0]
		return 0
	}
	free := cap(l.idbuf) - len(l.idbuf)
	if l.idbuf == nil || cap(l.idbuf) >= defaultLitBuflen && free < 32 {
		l.idbuf = make([]byte, 0, defaultLitBuflen) // Make sure to not grow needlessly on appends.
	}
	return len(l.idbuf)
}

func (l *Lexer) errAt(pos Pos, msg string) {
	if l.err == nil {
		l.err = &SyntaxError{Off: pos, Msg: msg}
	}
}

func isWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

func isDigit(b byte) bool  { return '0' <= b && b <= '9' }
func isLetter(b byte) bool { return 'a' <= b|0x20 && b|0x20 <= 'z' }
func isAlnum(b byte) bool  { return isLetter(b) || isDigit(b) }

// isIdentStart reports bytes that begin a symbol, section or region name in
// expression context. '.' alone is the location counter.
func isIdentStart(b byte) bool { return isLetter(b) || b == '_' || b == '.' || b == '$' }
func isIdentChar(b byte) bool  { return isIdentStart(b) || isDigit(b) }

// ParseNumber decodes an ld integer constant: decimal; hexadecimal with a 0x
// prefix or an h suffix; octal with a leading 0 or an o suffix; binary with a b
// suffix; decimal with a d suffix. A K or M suffix scales by 1024 or 1024*1024.
func ParseNumber(lit []byte) (uint64, error) {
	if len(lit) == 0 {
		return 0, build.ErrBadNumber
	}
	scale := uint64(1)
	switch lit[len(lit)-1] {
	case 'K', 'k':
		scale, lit = 1<<10, lit[:len(lit)-1]
	case 'M', 'm':
		scale, lit = 1<<20, lit[:len(lit)-1]
	}
	base := uint64(10)
	switch {
	case len(lit) > 2 && lit[0] == '0' && lit[1]|0x20 == 'x':
		base, lit = 16, lit[2:]
	case len(lit) > 1:
		switch lit[len(lit)-1] | 0x20 {
		case 'h':
			base, lit = 16, lit[:len(lit)-1]
		case 'o':
			base, lit = 8, lit[:len(lit)-1]
		case 'b':
			base, lit = 2, lit[:len(lit)-1]
		case 'd':
			base, lit = 10, lit[:len(lit)-1]
		default:
			if lit[0] == '0' {
				base = 8
			}
		}
	}
	if len(lit) == 0 {
		return 0, build.ErrBadNumber
	}
	var v uint64
	for _, c := range lit {
		var d uint64
		switch {
		case isDigit(c):
			d = uint64(c - '0')
		case 'a' <= c|0x20 && c|0x20 <= 'f':
			d = uint64(c|0x20-'a') + 10
		default:
			return 0, build.ErrBadNumber
		}
		if d >= base {
			return 0, build.ErrBadNumber
		}
		if v > (1<<64-1-d)/base {
			return 0, build.ErrNumberOverflow
		}
		v = v*base + d
	}
	if v > (1<<64-1)/scale {
		return 0, build.ErrNumberOverflow
	}
	return v * scale, nil
}

// Pos is an absolute byte offset into a linker script.
type Pos int64

// String returns the offset formatted as "@0x<hex>".
func (pos Pos) String() string {
	var buf [3 + 16]byte
	return string(pos.AppendString(buf[:0]))
}

// AppendString appends the offset formatted as "@0x<hex>".
func (pos Pos) AppendString(dst []byte) []byte {
	dst = append(dst, "@0x"...)
	return strconv.AppendInt(dst, int64(pos), 16)
}

// ToLineCol converts the offset to a 1-indexed line and column for
// diagnostics, reading the source through aux; see [lexorg.ToLineCol].
func (pos Pos) ToLineCol(r io.ReaderAt, aux []byte) (line, col, lineLength int, err error) {
	return lexorg.ToLineCol(r, int64(pos), aux)
}

// SyntaxError describes a script that does not parse, at an exact byte offset
// of the source being parsed.
type SyntaxError struct {
	Off Pos
	Msg string
	Err error // Underlying error, if any: a build error such as [build.ErrBadNumber].
}

func (e *SyntaxError) Error() string {
	msg := e.Msg
	if msg == "" && e.Err != nil {
		msg = e.Err.Error()
	}
	return "xld: syntax error " + e.Off.String() + ": " + msg
}

func (e *SyntaxError) Unwrap() error { return e.Err }
