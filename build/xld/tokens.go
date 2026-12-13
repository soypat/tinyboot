package xld

import "fmt"

//go:generate stringer -linecomment -type=Token -output=stringers.go

// Token is a lexical token of GNU ld linker script syntax, as lexed in
// expression context: the context MEMORY entries and symbol assignments are
// written in.
type Token uint8

const (
	TokUndefined Token = iota // undefined
	TokIllegal                // illegal
	TokEOF                    // EOF

	// Literal-carrying tokens.
	TokIdent  // <identifier>
	TokNumber // <number>
	TokString // <string>
	// TokPunct is any byte no other token begins with, carried as its literal.
	// The parser rejects it where it reads, and passes over it in the commands
	// it skips, whose file-name globs use bytes such as '[' freely.
	TokPunct // <punctuation>

	// Delimiters.
	TokLBrace   // {
	TokRBrace   // }
	TokLParen   // (
	TokRParen   // )
	TokColon    // :
	TokSemi     // ;
	TokComma    // ,
	TokQuestion // ?

	// Assignment operators.
	TokAssign    // =
	TokAddAssign // +=
	TokSubAssign // -=
	TokMulAssign // *=
	TokDivAssign // /=
	TokShlAssign // <<=
	TokShrAssign // >>=
	TokAndAssign // &=
	TokOrAssign  // |=

	// Expression operators.
	TokPlus    // +
	TokMinus   // -
	TokStar    // *
	TokSlash   // /
	TokPercent // %
	TokShl     // <<
	TokShr     // >>
	TokAnd     // &
	TokOr      // |
	TokXor     // ^
	TokTilde   // ~
	TokNot     // !
	TokLAnd    // &&
	TokLOr     // ||
	TokEq      // ==
	TokNe      // !=
	TokLt      // <
	TokGt      // >
	TokLe      // <=
	TokGe      // >=

	// Add keywords between keywordBeg and keywordEnd. Their linecomment text is
	// the exact keyword as generated into stringers.go.
	keywordBeg
	TokMEMORY         // MEMORY
	TokSECTIONS       // SECTIONS
	TokINCLUDE        // INCLUDE
	TokORIGIN         // ORIGIN
	TokLENGTH         // LENGTH
	TokPROVIDE        // PROVIDE
	TokPROVIDE_HIDDEN // PROVIDE_HIDDEN
	TokHIDDEN         // HIDDEN
	TokDEFINED        // DEFINED
	TokABSOLUTE       // ABSOLUTE
	TokMIN            // MIN
	TokMAX            // MAX
	TokALIGN          // ALIGN
	TokADDR           // ADDR
	TokLOADADDR       // LOADADDR
	TokSIZEOF         // SIZEOF
	TokENTRY          // ENTRY
	TokASSERT         // ASSERT
	keywordEnd
)

// IsKeyword reports whether tok is one of the keywords [Lookup] recognizes.
func (tok Token) IsKeyword() bool { return tok > keywordBeg && tok < keywordEnd }

// isAssign reports whether tok assigns to a symbol.
func (tok Token) isAssign() bool { return tok >= TokAssign && tok <= TokOrAssign }

var keywordMap [1 << 5]Token

// kwhash is a perfect hash function for the keywords between keywordBeg and
// keywordEnd. It assumes len(s) >= 3, as every keyword is. Coefficients were
// found by exhaustive search: h = (6*len + s[0] + 5*s[1] + 2*s[len-1]) & 31.
func kwhash[S string | []byte](s S) uint {
	n := len(s)
	return (6*uint(n) + uint(s[0]) + 5*uint(s[1]) + 2*uint(s[n-1])) & uint(len(keywordMap)-1)
}

func init() {
	for tok := keywordBeg + 1; tok < keywordEnd; tok++ {
		h := kwhash(tok.String())
		if keywordMap[h] != 0 {
			panic(fmt.Sprintf("imperfect hash at %#x: %s collides with %s", h, keywordMap[h].String(), tok.String()))
		}
		keywordMap[h] = tok
	}
}

// Lookup maps an identifier to its keyword token, or TokIdent if lit is not a
// keyword. Keywords are case-sensitive, as in ld. It does not allocate.
func Lookup(lit []byte) Token {
	if len(lit) < 3 {
		return TokIdent
	}
	tok := keywordMap[kwhash(lit)]
	if tok != 0 && string(lit) == tok.String() {
		return tok
	}
	return TokIdent
}
