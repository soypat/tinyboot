package xdwarf_test

import (
	"math/rand"
	"path"
	"testing"

	"github.com/soypat/tinyboot/build/xdwarf"
)

// TestRanges checks Ranges against ranges built from Rows by hand: each row
// holds until the next, and end_sequence closes the range before it.
func TestRanges(t *testing.T) {
	for _, name := range fixtures {
		sec, size := loadSections(t, name)
		var u xdwarf.LineUnit
		aux := make([]byte, defaultAux)
		var total int
		for off := int64(0); off < size; {
			next, err := xdwarf.DecodeLineUnit(&u, sec, off, size, aux)
			if err != nil {
				t.Fatal(name, err)
			}
			var want []xdwarf.LineRange
			var prev xdwarf.Row
			havePrev := false
			for r := range u.Rows {
				if havePrev && r.Address > prev.Address {
					want = append(want, xdwarf.LineRange{
						Start: prev.Address, End: r.Address,
						File: prev.File, Line: prev.Line, Column: prev.Column,
					})
				}
				prev, havePrev = r, !r.EndSequence
			}
			i := 0
			for got := range u.Ranges {
				if i >= len(want) {
					t.Fatalf("%s: unit at %d: more ranges than rows describe", name, off)
				}
				if got != want[i] {
					t.Fatalf("%s: unit at %d: range %d is %+v, want %+v", name, off, i, got, want[i])
				}
				if got.End <= got.Start {
					t.Fatalf("%s: empty range %+v", name, got)
				}
				i++
			}
			if err := u.Err(); err != nil {
				t.Fatal(name, err)
			}
			if i != len(want) {
				t.Fatalf("%s: unit at %d: %d ranges, want %d", name, off, i, len(want))
			}
			total += i
			off = next
		}
		if total == 0 {
			t.Errorf("%s: no ranges", name)
		}
	}
}

func TestRangesStop(t *testing.T) {
	sec, size := loadSections(t, "../../testdata/helloc.elf")
	var u xdwarf.LineUnit
	if _, err := xdwarf.DecodeLineUnit(&u, sec, 0, size, make([]byte, defaultAux)); err != nil {
		t.Fatal(err)
	}
	n := 0
	for range u.Ranges {
		n++
		if n == 2 {
			break
		}
	}
	if n != 2 || u.Err() != nil {
		t.Fatalf("stopped after %d ranges, err %v", n, u.Err())
	}
}

func TestCleanPathBytes(t *testing.T) {
	cases := []string{
		"", ".", "..", "/", "//", "a", "a/", "/a/", "./a", "a/.", "a/..", "a/../..",
		"../a", "../../a/b/..", "/../a", "/a/b/../../..", "a//b///c", "/a/./b/./c/",
		"abc/def/../ghi", "src/../src/./x.go", "/usr/lib/go/src/runtime/../fmt/print.go",
		"...", "a/.../b", ".a/..b/.c", "./../.",
	}
	for _, c := range cases {
		checkClean(t, c)
	}
	// Random paths over the bytes that matter to the algorithm.
	rng := rand.New(rand.NewSource(1))
	alphabet := []byte("/./.a")
	buf := make([]byte, 0, 16)
	for i := 0; i < 20000; i++ {
		buf = buf[:0]
		for n := rng.Intn(16); n > 0; n-- {
			buf = append(buf, alphabet[rng.Intn(len(alphabet))])
		}
		checkClean(t, string(buf))
	}
}

func checkClean(t *testing.T, p string) {
	t.Helper()
	want := ""
	if p != "" {
		want = path.Clean(p)
	}
	b := []byte(p)
	got := xdwarf.CleanPathBytes(b)
	if string(got) != want {
		t.Fatalf("CleanPathBytes(%q) = %q, want %q", p, got, want)
	}
	if len(got) > 0 && &got[0] != &b[0] {
		t.Fatalf("CleanPathBytes(%q) does not alias its input", p)
	}
}

func TestCleanPathBytesAllocs(t *testing.T) {
	p := []byte("/a/b/../c/./d//e/..")
	scratch := make([]byte, len(p))
	if n := testing.AllocsPerRun(100, func() {
		copy(scratch, p)
		xdwarf.CleanPathBytes(scratch)
	}); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}
