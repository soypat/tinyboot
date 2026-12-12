package xld

import (
	"github.com/soypat/tinyboot/build"
)

// maxDepth bounds expression nesting and the nesting of symbols evaluated on
// demand, together, so no script can exhaust the goroutine stack.
const maxDepth = 64

// EvalError reports an expression that parsed but could not be evaluated: it
// names an undefined symbol or region, depends on itself, divides by zero, or
// needs a value only the link knows, such as SIZEOF(.text).
type EvalError struct {
	// Src is the source the failing expression lies in, numbered in the order
	// sources were given to [Script.Parse]; -1 for a [Script.Defsym].
	Src int
	Off Pos
	// Name is the symbol or region at fault, when there is one.
	Name string
	Err  error // A build error such as [build.ErrUndefinedSymbol].
}

func (e *EvalError) Error() string {
	msg := "xld: "
	if e.Name != "" {
		msg += e.Name + ": "
	}
	return msg + e.Err.Error() + " " + e.Off.String()
}

func (e *EvalError) Unwrap() error { return e.Err }

func (s *Script) evalErr(off Pos, name []byte, err error) error {
	src := int(s.src)
	if s.src == srcDefsym {
		src = -1
	}
	return &EvalError{Src: src, Off: off, Name: string(name), Err: err}
}

func (s *Script) enter() error {
	s.depth++
	if s.depth > maxDepth {
		return s.evalErr(s.start, nil, build.ErrExprTooDeep)
	}
	return nil
}

func (s *Script) leave() { s.depth-- }

// expr reads an expression starting at the current token, leaving the parser on
// the first token past it. With eval unset it only checks the syntax, which is
// how expressions are passed over when parsing and in untaken branches.
func (s *Script) expr(eval bool) (uint64, error) {
	if err := s.enter(); err != nil {
		return 0, err
	}
	cond, err := s.binary(eval, precLOr)
	if err != nil || s.tok != TokQuestion {
		s.leave()
		return cond, err
	}
	s.next()
	a, err := s.expr(eval && cond != 0)
	if err != nil {
		return 0, err
	}
	if err := s.expect(TokColon, "expected ':' in conditional"); err != nil {
		return 0, err
	}
	b, err := s.expr(eval && cond == 0)
	if err != nil {
		return 0, err
	}
	s.leave()
	if cond != 0 {
		return a, nil
	}
	return b, nil
}

// Binary operator precedences, loosest first, as in C.
const (
	precLOr = 1 + iota
	precLAnd
	precOr
	precXor
	precAnd
	precEq
	precRel
	precShift
	precAdd
	precMul
)

func precedence(tok Token) int {
	switch tok {
	case TokLOr:
		return precLOr
	case TokLAnd:
		return precLAnd
	case TokOr:
		return precOr
	case TokXor:
		return precXor
	case TokAnd:
		return precAnd
	case TokEq, TokNe:
		return precEq
	case TokLt, TokGt, TokLe, TokGe:
		return precRel
	case TokShl, TokShr:
		return precShift
	case TokPlus, TokMinus:
		return precAdd
	case TokStar, TokSlash, TokPercent:
		return precMul
	}
	return 0
}

// binary reads operators of precedence minPrec and tighter by precedence
// climbing. The right side of && and || is evaluated only if it decides the
// result.
func (s *Script) binary(eval bool, minPrec int) (uint64, error) {
	lhs, err := s.unary(eval)
	if err != nil {
		return 0, err
	}
	for {
		op, opPos := s.tok, s.start
		prec := precedence(op)
		if prec < minPrec || prec == 0 {
			return lhs, nil
		}
		s.next()
		evalRHS := eval && !(op == TokLAnd && lhs == 0) && !(op == TokLOr && lhs != 0)
		rhs, err := s.binary(evalRHS, prec+1)
		if err != nil {
			return 0, err
		}
		if eval {
			if lhs, err = apply(op, lhs, rhs); err != nil {
				return 0, s.evalErr(opPos, nil, err)
			}
		}
	}
}

func apply(op Token, a, b uint64) (uint64, error) {
	switch op {
	case TokLOr, TokLAnd:
		if op == TokLOr {
			return truth(a != 0 || b != 0), nil
		}
		return truth(a != 0 && b != 0), nil
	case TokOr, TokOrAssign:
		return a | b, nil
	case TokXor:
		return a ^ b, nil
	case TokAnd, TokAndAssign:
		return a & b, nil
	case TokEq:
		return truth(a == b), nil
	case TokNe:
		return truth(a != b), nil
	case TokLt:
		return truth(a < b), nil
	case TokGt:
		return truth(a > b), nil
	case TokLe:
		return truth(a <= b), nil
	case TokGe:
		return truth(a >= b), nil
	case TokShl, TokShlAssign:
		return a << (b & 63), nil
	case TokShr, TokShrAssign:
		return a >> (b & 63), nil
	case TokPlus, TokAddAssign:
		return a + b, nil
	case TokMinus, TokSubAssign:
		return a - b, nil
	case TokStar, TokMulAssign:
		return a * b, nil
	case TokSlash, TokDivAssign, TokPercent:
		if b == 0 {
			return 0, build.ErrDivideByZero
		} else if op == TokPercent {
			return a % b, nil
		}
		return a / b, nil
	case TokAssign:
		return b, nil
	}
	panic("xld: unhandled operator " + op.String())
}

func truth(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

func (s *Script) unary(eval bool) (uint64, error) {
	op := s.tok
	switch op {
	case TokMinus, TokPlus, TokTilde, TokNot:
	default:
		return s.primary(eval)
	}
	if err := s.enter(); err != nil {
		return 0, err
	}
	s.next()
	v, err := s.unary(eval)
	if err != nil {
		return 0, err
	}
	s.leave()
	switch op {
	case TokMinus:
		v = -v
	case TokTilde:
		v = ^v
	case TokNot:
		v = truth(v == 0)
	}
	return v, nil
}

func (s *Script) primary(eval bool) (uint64, error) {
	start := s.start
	switch tok := s.tok; tok {
	case TokNumber:
		v, err := ParseNumber(s.lit)
		if err != nil {
			return 0, &SyntaxError{Off: start, Err: err}
		}
		s.next()
		return v, nil

	case TokLParen:
		s.next()
		v, err := s.expr(eval)
		if err != nil {
			return 0, err
		}
		return v, s.expect(TokRParen, "expected ')'")

	case TokIdent:
		if len(s.lit) == 1 && s.lit[0] == '.' {
			s.next()
			return 0, s.unresolved(eval, start, nil)
		}
		// Settle what the name refers to while its literal is still valid:
		// a function call, or a symbol.
		s.lex.SkipWhitespace()
		call := s.lex.chvalid && s.lex.ch == '('
		i := -1
		if eval && !call {
			if i = s.lookup(s.lit, s.seqLimit); i < 0 {
				return 0, s.evalErr(start, s.lit, build.ErrUndefinedSymbol)
			}
		}
		s.next()
		if call {
			// A function this package does not evaluate, such as
			// SEGMENT_START or CONSTANT.
			if err := s.skipBalanced(); err != nil {
				return 0, err
			}
			return 0, s.unresolved(eval, start, nil)
		}
		if !eval {
			return 0, nil
		}
		return s.nested(func() (uint64, error) { return s.symbolValue(i) })

	case TokORIGIN, TokLENGTH:
		s.next()
		if err := s.expect(TokLParen, "expected '('"); err != nil {
			return 0, err
		}
		if s.tok != TokIdent {
			return 0, s.unexpected("expected memory region name")
		}
		i := s.regionIndex(s.lit)
		if eval && i < 0 {
			return 0, s.evalErr(s.start, s.lit, build.ErrRegionNotFound)
		}
		s.next()
		if err := s.expect(TokRParen, "expected ')'"); err != nil || !eval {
			return 0, err
		}
		return s.nested(func() (uint64, error) { return s.regionValue(i, tok == TokLENGTH) })

	case TokDEFINED:
		s.next()
		if err := s.expect(TokLParen, "expected '('"); err != nil {
			return 0, err
		}
		if s.tok != TokIdent {
			return 0, s.unexpected("expected symbol name")
		}
		defined := s.lookupBefore(s.lit, s.seqLimit) >= 0
		s.next()
		return truth(defined), s.expect(TokRParen, "expected ')'")

	case TokABSOLUTE, TokMIN, TokMAX, TokALIGN:
		s.next()
		if err := s.expect(TokLParen, "expected '('"); err != nil {
			return 0, err
		}
		a, err := s.expr(eval)
		if err != nil {
			return 0, err
		}
		if tok == TokABSOLUTE || tok == TokALIGN && s.tok == TokRParen {
			if err := s.expect(TokRParen, "expected ')'"); err != nil {
				return 0, err
			}
			if tok == TokALIGN {
				return 0, s.unresolved(eval, start, nil) // ALIGN(n) aligns '.'.
			}
			return a, nil
		}
		if err := s.expect(TokComma, "expected ','"); err != nil {
			return 0, err
		}
		b, err := s.expr(eval)
		if err != nil {
			return 0, err
		}
		if err := s.expect(TokRParen, "expected ')'"); err != nil {
			return 0, err
		}
		switch tok {
		case TokMIN:
			return min(a, b), nil
		case TokMAX:
			return max(a, b), nil
		}
		return (a + b - 1) &^ (b - 1), nil // ALIGN(exp, align), align a power of two.

	case TokADDR, TokLOADADDR, TokSIZEOF:
		s.next()
		if s.tok != TokLParen {
			return 0, s.unexpected("expected '('")
		}
		if err := s.skipBalanced(); err != nil {
			return 0, err
		}
		return 0, s.unresolved(eval, start, nil)
	}
	return 0, s.unexpected("expected expression")
}

// unresolved fails an evaluation needing a value only the link knows, and lets
// a syntax check through.
func (s *Script) unresolved(eval bool, off Pos, name []byte) error {
	if !eval {
		return nil
	}
	return s.evalErr(off, name, build.ErrUnresolvedExpr)
}

// nested runs an evaluation that moves the lexer elsewhere, then puts the
// parser back on the current token. The window usually still holds it, so
// coming back costs no read.
func (s *Script) nested(eval func() (uint64, error)) (uint64, error) {
	src, at := s.src, s.start
	v, err := eval()
	if err != nil {
		return 0, err
	}
	return v, s.seek(src, at)
}

// symbolValue evaluates the i-th assignment, once.
func (s *Script) symbolValue(i int) (uint64, error) {
	sym := &s.syms[i]
	switch sym.val.state {
	case stateDone:
		return sym.val.v, nil
	case stateFailed:
		return 0, sym.val.err
	case stateEvaluating:
		return 0, s.evalErr(sym.val.expr.off, s.bytes(sym.name), build.ErrSymbolCycle)
	}
	sym.val.state = stateEvaluating
	limit := s.seqLimit
	s.seqLimit = sym.seq
	v, err := s.evalAt(sym.val.expr)
	if err == nil && sym.op != TokAssign {
		// A compound assignment updates the value the name had before it.
		prev := s.lookupBefore(s.bytes(sym.name), sym.seq)
		if prev < 0 {
			err = s.evalErr(sym.val.expr.off, s.bytes(sym.name), build.ErrUndefinedSymbol)
		} else {
			var old uint64
			if old, err = s.symbolValue(prev); err == nil {
				v, err = apply(sym.op, old, v)
			}
		}
	}
	s.seqLimit = limit
	sym = &s.syms[i]
	if err != nil {
		sym.val.state, sym.val.err = stateFailed, err
		return 0, err
	}
	sym.val.state, sym.val.v = stateDone, v
	return v, nil
}

// regionValue evaluates the i-th region's origin or length, once.
func (s *Script) regionValue(i int, length bool) (uint64, error) {
	val := &s.rinfo[i].origin
	if length {
		val = &s.rinfo[i].length
	}
	switch val.state {
	case stateDone:
		return val.v, nil
	case stateFailed:
		return 0, val.err
	case stateEvaluating:
		return 0, s.evalErr(val.expr.off, s.bytes(s.rinfo[i].name), build.ErrSymbolCycle)
	}
	val.state = stateEvaluating
	limit := s.seqLimit
	s.seqLimit = noLimit
	v, err := s.evalAt(val.expr)
	s.seqLimit = limit
	if err != nil {
		val.state, val.err = stateFailed, err
		return 0, err
	}
	val.state, val.v = stateDone, v
	return v, nil
}

// evalAt evaluates the expression recorded at ref.
func (s *Script) evalAt(ref exprRef) (uint64, error) {
	if err := s.enter(); err != nil {
		return 0, err
	}
	if err := s.seek(ref.src, ref.off); err != nil {
		return 0, err
	}
	v, err := s.expr(true)
	if err != nil {
		return 0, err
	}
	s.leave()
	return v, nil
}
