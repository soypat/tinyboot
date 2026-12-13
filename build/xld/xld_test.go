package xld

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/soypat/tinyboot/build"
)

func TestLexer(t *testing.T) {
	src := `MEMORY { RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 256k } /* c */ _x = a<<=b>>=c<=d>=e&&f||g!=h==i;
	"targets/arm.ld" . .text $x [ +=-=*=/=&=|= %^~!? <> &|`
	want := []struct {
		tok Token
		lit string
	}{
		{TokMEMORY, "MEMORY"}, {TokLBrace, ""}, {TokIdent, "RAM"}, {TokLParen, ""}, {TokIdent, "rwx"},
		{TokRParen, ""}, {TokColon, ""}, {TokORIGIN, "ORIGIN"}, {TokAssign, ""}, {TokNumber, "0x20000000"},
		{TokComma, ""}, {TokLENGTH, "LENGTH"}, {TokAssign, ""}, {TokNumber, "256k"}, {TokRBrace, ""},
		{TokIdent, "_x"}, {TokAssign, ""}, {TokIdent, "a"}, {TokShlAssign, ""}, {TokIdent, "b"},
		{TokShrAssign, ""}, {TokIdent, "c"}, {TokLe, ""}, {TokIdent, "d"}, {TokGe, ""}, {TokIdent, "e"},
		{TokLAnd, ""}, {TokIdent, "f"}, {TokLOr, ""}, {TokIdent, "g"}, {TokNe, ""}, {TokIdent, "h"},
		{TokEq, ""}, {TokIdent, "i"}, {TokSemi, ""},
		{TokString, "targets/arm.ld"}, {TokIdent, "."}, {TokIdent, ".text"}, {TokIdent, "$x"}, {TokPunct, ""},
		{TokAddAssign, ""}, {TokSubAssign, ""}, {TokMulAssign, ""}, {TokDivAssign, ""}, {TokAndAssign, ""},
		{TokOrAssign, ""}, {TokPercent, ""}, {TokXor, ""}, {TokTilde, ""}, {TokNot, ""}, {TokQuestion, ""},
		{TokLt, ""}, {TokGt, ""}, {TokAnd, ""}, {TokOr, ""}, {TokEOF, ""},
	}
	var l Lexer
	if err := l.Reset(strings.NewReader(src), 0, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	for i, w := range want {
		tok, start, lit := l.NextToken()
		if tok != w.tok || string(lit) != w.lit && w.tok != TokPunct {
			t.Fatalf("token %d at %v: got %v %q, want %v %q", i, start, tok, lit, w.tok, w.lit)
		}
	}
	if err := l.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestLexerErrors(t *testing.T) {
	for _, src := range []string{`a /* unterminated`, `"unterminated`} {
		var l Lexer
		l.Reset(strings.NewReader(src), 0, nil)
		var tok Token
		for tok != TokEOF && tok != TokIllegal {
			tok, _, _ = l.NextToken()
		}
		var se *SyntaxError
		if tok != TokIllegal || !errors.As(l.Err(), &se) {
			t.Errorf("%q: ended with %v, err %v", src, tok, l.Err())
		}
	}
}

func TestLookup(t *testing.T) {
	for tok := keywordBeg + 1; tok < keywordEnd; tok++ {
		if got := Lookup([]byte(tok.String())); got != tok {
			t.Errorf("Lookup(%q) = %v", tok.String(), got)
		}
	}
	for _, s := range []string{"", "a", "ab", "memory", "MEMORY_", "ORIGINS", "LENGHT", "RAM"} {
		if got := Lookup([]byte(s)); got != TokIdent {
			t.Errorf("Lookup(%q) = %v, want identifier", s, got)
		}
	}
}

func TestParseNumber(t *testing.T) {
	for _, c := range []struct {
		lit  string
		want uint64
		err  error
	}{
		{"0", 0, nil}, {"256", 256, nil}, {"0x10", 16, nil}, {"0X1F", 31, nil}, {"017", 15, nil},
		{"2K", 2048, nil}, {"256k", 256 << 10, nil}, {"1M", 1 << 20, nil}, {"2048K", 2 << 20, nil},
		{"0x10K", 16 << 10, nil}, {"10h", 16, nil}, {"17o", 15, nil}, {"101b", 5, nil}, {"0x1b", 27, nil},
		{"09d", 9, nil}, {"0xffffffffffffffff", 1<<64 - 1, nil},
		{"0x", 0, build.ErrBadNumber}, {"08", 0, build.ErrBadNumber}, {"12z", 0, build.ErrBadNumber},
		{"K", 0, build.ErrBadNumber}, {"0x10000000000000000", 0, build.ErrNumberOverflow},
		{"0x40000000000000K", 0, build.ErrNumberOverflow},
	} {
		got, err := ParseNumber([]byte(c.lit))
		if got != c.want || err != c.err {
			t.Errorf("ParseNumber(%q) = %d, %v; want %d, %v", c.lit, got, err, c.want, c.err)
		}
	}
}

func TestExpressions(t *testing.T) {
	for _, c := range []struct {
		expr string
		want uint64
	}{
		{"1 + 2 * 3", 7}, {"(1 + 2) * 3", 9}, {"10 - 4 - 3", 3}, {"100 / 10 / 5", 2}, {"7 % 4", 3},
		{"1 << 4 | 1", 17}, {"0xF0 & 0x3C ^ 0x0F", 0x3F}, {"-1", 1<<64 - 1}, {"~0 >> 60", 15},
		{"!0 + !5", 1}, {"3 < 4", 1}, {"4 <= 3", 0}, {"2 == 2 && 3 != 4", 1}, {"0 || 0", 0},
		{"1 ? 2 : 3", 2}, {"0 ? 2 : 1 ? 4 : 5", 4}, {"MIN(3, 9) + MAX(3, 9)", 12},
		{"ALIGN(0x1001, 0x1000)", 0x2000}, {"ABSOLUTE(42)", 42}, {"256K - 4K", 252 << 10},
		{"0x10000000 + 256", 0x10000100},
		// Untaken branches are only parsed, so they may refer to anything.
		{"0 && undefined_sym", 0}, {"1 || 1 / 0", 1}, {"1 ? 5 : SIZEOF(.text)", 5},
		{"DEFINED(nothing) ? nothing : 7", 7},
	} {
		var s Script
		s.Reset(nil)
		if err := s.Defsym("x=" + c.expr); err != nil {
			t.Errorf("%s: %v", c.expr, err)
			continue
		}
		if got, err := s.Symbol("x"); got != c.want || err != nil {
			t.Errorf("%s = %d, %v; want %d", c.expr, got, err, c.want)
		}
	}
}

func TestExpressionErrors(t *testing.T) {
	for _, c := range []struct {
		script string
		want   error
	}{
		{"x = 1 / 0;", build.ErrDivideByZero},
		{"x = y; y = x;", build.ErrSymbolCycle},
		{"x = undefined;", build.ErrUndefinedSymbol},
		{"x = SIZEOF(.text);", build.ErrUnresolvedExpr},
		{"x = ALIGN(4);", build.ErrUnresolvedExpr},
		{"x = . + 4;", build.ErrUnresolvedExpr},
		{"x = SEGMENT_START(\"text\", 0);", build.ErrUnresolvedExpr},
		{"x = ORIGIN(NOPE);", build.ErrRegionNotFound},
		{"x = " + strings.Repeat("(", 100) + "1" + strings.Repeat(")", 100) + ";", build.ErrExprTooDeep},
		{"x += 1;", build.ErrUndefinedSymbol},
	} {
		var s Script
		s.Reset(nil)
		// Nesting is bounded when parsing too, so a script may fail early.
		err := s.Parse(strings.NewReader(c.script))
		if err == nil {
			_, err = s.Symbol("x")
		}
		var ee *EvalError
		if !errors.Is(err, c.want) || !errors.As(err, &ee) {
			t.Errorf("%s: got %v, want %v", c.script, err, c.want)
		}
	}
}

func TestSyntaxErrors(t *testing.T) {
	for _, c := range []struct {
		script string
		off    Pos
		want   error
	}{
		{"MEMORY { RAM : ORIGIN = 0, LENGTH = 1 RAM : ORIGIN = 1, LENGTH = 1 }", 38, build.ErrDuplicateRegion},
		{"MEMORY { RAM (rq) : ORIGIN = 0, LENGTH = 1 }", 14, build.ErrBadMemoryAttr},
		{"MEMORY { RAM : ORIGIN = 0x, LENGTH = 1 }", 24, build.ErrBadNumber},
		{"MEMORY { RAM : START = 0, LENGTH = 1 }", 15, nil},
		{"x = 1", 5, nil},
		{"x = ;", 4, nil},
		{"SECTIONS { .text : { *(.text) }", 9, nil},
		{"PROVIDE(x)", 9, nil},
		{"MEMORY { RAM : ORIGIN = 0, LENGTH = 1 ", 38, nil},
		{"[", 0, nil},
	} {
		var s Script
		s.Reset(nil)
		err := s.Parse(strings.NewReader(c.script))
		var se *SyntaxError
		if !errors.As(err, &se) || se.Off != c.off || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%q: got %v, want syntax error at %d (%v)", c.script, err, c.off, c.want)
		}
	}
}

// parseFixture parses a script from testdata with defsyms, following its
// includes the way TinyGo's -L flag resolves them: "targets/x.ld" is a file
// next to the script.
func parseFixture(t testing.TB, s *Script, name string, defsyms ...string) {
	t.Helper()
	s.Reset(nil)
	for _, d := range defsyms {
		if err := s.Defsym(d); err != nil {
			t.Fatal(d, err)
		}
	}
	open := func(name string) *bytes.Reader {
		data, err := os.ReadFile(filepath.Join("testdata", filepath.Base(name)))
		if err != nil {
			t.Fatal(err)
		}
		return bytes.NewReader(data)
	}
	if err := s.Parse(open(name)); err != nil {
		t.Fatal(name, err)
	}
	for i := 0; i < s.NumIncludes(); i++ {
		if err := s.Parse(open(string(s.Include(i)))); err != nil {
			t.Fatal(string(s.Include(i)), err)
		}
	}
	if err := s.Resolve(); err != nil {
		t.Fatal(name, err)
	}
}

func TestScripts(t *testing.T) {
	type region struct {
		name           string
		origin, length uint64
		attr           string
	}
	for _, c := range []struct {
		script   string
		defsyms  []string
		regions  []region
		includes int
		symbols  map[string]uint64
	}{
		{"rp2040.ld", []string{"__flash_size=2048K"}, []region{
			{"BOOT2_TEXT", 0x10000000, 256, "rx"},
			{"FLASH_TEXT", 0x10000100, 2<<20 - 256, "rx"},
			{"RAM", 0x20000000, 256 << 10, "rwx"},
		}, 1, map[string]uint64{"_stack_size": 2048, "_heap_end": 0x20040000, "__flash_data_end": 0x10200000}},
		{"nrf52840-s140v7.ld", nil, []region{
			{"FLASH_TEXT", 0x27000, 1<<20 - 0x27000, "rw"},
			{"RAM", 0x200039c0, 256<<10 - 0x39c0, "rwx"},
		}, 1, map[string]uint64{"_stack_size": 4096, "__softdevice_stack": 0, "__app_ram_base": 0x200039c0}},
		{"nrf52840-s140v7.ld", []string{"__softdevice_stack=0x400"}, []region{
			{"FLASH_TEXT", 0x27000, 1<<20 - 0x27000, "rw"},
			{"RAM", 0x200039c0, 256<<10 - 0x39c0, "rwx"},
		}, 1, map[string]uint64{"_stack_size": 4096 + 0x400, "__softdevice_stack": 0x400}},
		{"nrf52.ld", nil, []region{
			{"FLASH_TEXT", 0, 512 << 10, "rw"},
			{"RAM", 0x20000000, 64 << 10, "rwx"},
		}, 1, nil},
		{"avrtiny.ld", []string{"__flash_size=1K", "__mapped_flash_start=0x4000", "__ram_start=0x40", "__ram_size=32"}, []region{
			{"FLASH_TEXT", 0, 1024, "x"},
			{"FLASH_DATA", 0x4000, 1024, "r"},
			{"RAM", 0x40, 32, "rwx"},
		}, 0, nil},
		{"esp32.ld", nil, []region{
			{"DRAM", 0x3FFB0000, 192 << 10, "rw"},
			{"DRAM1", 0x3FFF0000, 64 << 10, "rw"},
			{"IRAM", 0x40080000, 128 << 10, "x"},
			{"DROM", 0x3F400000, 4 << 20, "r"},
			{"IROM", 0x400D0000, 4 << 20, "rx"},
		}, 0, nil},
		{"esp32c3.ld", nil, []region{
			{"DRAM", 0x3FC80000, 0x4E710, "rw"},
			{"IRAM", 0x40380000, 0x4E710, "x"},
			{"DROM", 0x3C000000, 8 << 20, "r"},
			{"IROM", 0x42000000, 8 << 20, "rx"},
		}, 0, map[string]uint64{"_heap_end": 0x3FC80000 + 0x4E710, "Cache_MMU_Init": 0x4000055c}},
	} {
		var s Script
		parseFixture(t, &s, c.script, c.defsyms...)
		if s.NumRegions() != len(c.regions) {
			t.Errorf("%s: %d regions, want %d", c.script, s.NumRegions(), len(c.regions))
			continue
		}
		for i, w := range c.regions {
			r := s.Region(i)
			got := region{string(s.RegionName(i)), r.Origin, r.Length, string(r.Attr.AppendString(nil))}
			if got != w {
				t.Errorf("%s: region %d is %+v, want %+v", c.script, i, got, w)
			}
			if r.NotAttr != 0 || !r.Contains(r.Origin) || r.Contains(r.End()) {
				t.Errorf("%s: region %d bounds or negated attributes wrong: %+v", c.script, i, r)
			}
			if s.RegionIndex([]byte(w.name)) != i {
				t.Errorf("%s: RegionIndex(%s) != %d", c.script, w.name, i)
			}
		}
		if s.NumIncludes() != c.includes {
			t.Errorf("%s: %d includes, want %d", c.script, s.NumIncludes(), c.includes)
		}
		for name, want := range c.symbols {
			if got, err := s.Symbol(name); got != want || err != nil {
				t.Errorf("%s: %s = %#x, %v; want %#x", c.script, name, got, err, want)
			}
		}
	}
}

func TestMissingDefsym(t *testing.T) {
	var s Script
	s.Reset(nil)
	data, err := os.ReadFile("testdata/rp2040.ld")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Parse(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	err = s.Resolve()
	var ee *EvalError
	if !errors.As(err, &ee) || ee.Name != "__flash_size" || ee.Src != 0 || !errors.Is(err, build.ErrUndefinedSymbol) {
		t.Fatalf("got %v, want __flash_size undefined", err)
	}
	if line, _, _, err := ee.Off.ToLineCol(bytes.NewReader(data), make([]byte, 64)); err != nil || line != 5 {
		t.Errorf("reported at line %d (%v), want 5", line, err)
	}
}

func TestNegatedAttr(t *testing.T) {
	var s Script
	s.Reset(nil)
	if err := s.Parse(strings.NewReader("MEMORY { ROM (rx!w) : org = 0, len = 4K ram (!R X): o = 1M, l = 1K }")); err != nil {
		t.Fatal(err)
	}
	if err := s.Resolve(); err != nil {
		t.Fatal(err)
	}
	if r := s.Region(0); r.Attr != AttrR|AttrX || r.NotAttr != AttrW || r.Length != 4096 {
		t.Errorf("ROM: %+v", r)
	}
	if r := s.Region(1); r.Attr != 0 || r.NotAttr != AttrR|AttrX || r.Origin != 1<<20 {
		t.Errorf("ram: %+v", r)
	}
}

// TestAllocs checks a reused Script reads a script again without allocating.
func TestAllocs(t *testing.T) {
	data, err := os.ReadFile("testdata/esp32c3.ld")
	if err != nil {
		t.Fatal(err)
	}
	var s Script
	var r bytes.Reader
	run := func() {
		s.Reset(nil)
		if err := s.Defsym("__flash_size=2048K"); err != nil {
			t.Fatal(err)
		}
		r.Reset(data)
		if err := s.Parse(&r); err != nil {
			t.Fatal(err)
		}
		if err := s.Resolve(); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Symbol("_heap_end"); err != nil {
			t.Fatal(err)
		}
	}
	run()
	if n := testing.AllocsPerRun(20, run); n != 0 {
		t.Errorf("%v allocations reading a script again", n)
	}
}

func FuzzScript(f *testing.F) {
	entries, _ := os.ReadDir("testdata")
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join("testdata", e.Name()))
		if err == nil {
			f.Add(data)
		}
	}
	f.Add([]byte("x = DEFINED(x) ? x : 0; y = x + ORIGIN(R); MEMORY { R : o = y, l = 1 }"))
	f.Add([]byte("a = b; b = a; # c\n// d\nMEMORY { R : o = a, l = 1 }"))
	var s Script
	var r bytes.Reader
	f.Fuzz(func(t *testing.T, data []byte) {
		s.Reset(nil)
		r.Reset(data)
		if s.Parse(&r) != nil {
			return
		}
		if s.Resolve() == nil {
			for i := 0; i < s.NumRegions(); i++ {
				_ = s.RegionName(i)
			}
		}
		for i := range s.syms {
			s.Symbol(string(s.bytes(s.syms[i].name)))
		}
	})
}
