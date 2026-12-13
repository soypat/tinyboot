package uf2

import (
	"math"
	"strconv"
	"testing"
)

// TestStartBlockOverflow checks the header fields that hold the payload size
// and block count refuse a payload too large for 32 bits. Only a 64-bit int
// can be that large; a 32-bit one has nothing to refuse.
func TestStartBlockOverflow(t *testing.T) {
	var f Formatter
	block, err := f.startBlock(1000, 0x10000000)
	if err != nil || block.SizeOrFamilyID != 1000 || block.NumBlocks != 4 || block.PayloadSize != 256 {
		t.Fatalf("1000 bytes: %+v, %v", block, err)
	}
	if strconv.IntSize < 64 {
		t.Skip("an int cannot exceed math.MaxUint32")
	}
	// Variables, not constants, so this compiles where int is 32 bits.
	var size int64 = math.MaxUint32
	size++
	if _, err := f.startBlock(int(size), 0); err != errFamilyIDOverflow {
		t.Errorf("%d bytes without a family ID: %v, want %v", size, err, errFamilyIDOverflow)
	}

	// A family ID takes the size field, leaving only the block count to fill.
	f = Formatter{}
	if err := f.SetFamilyID("0xe48bff56"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.startBlock(int(size), 0); err != nil {
		t.Errorf("%d bytes with a family ID: %v", size, err)
	}
	size = (math.MaxUint32 + 1) * 256
	if _, err := f.startBlock(int(size), 0); err != errNumBlocksOverflow {
		t.Errorf("%d bytes, %d blocks: %v, want %v", size, size/256, err, errNumBlocksOverflow)
	}
}
