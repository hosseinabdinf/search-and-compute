package rtb_ciphers

import (
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
)

func TestBitSetSetToStringAndToULong(t *testing.T) {
	tests := []struct {
		name       string
		size       int
		value      int
		wantString string
		wantULong  uint64
	}{
		{name: "zero", size: 8, value: 0, wantString: "00000000", wantULong: 0},
		{name: "single bit", size: 8, value: 1, wantString: "10000000", wantULong: 1},
		{name: "multiple bits", size: 8, value: 5, wantString: "10100000", wantULong: 5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bits := NewBitSet(tt.size)
			bits.Set(tt.value)

			if got := bits.ToString(); got != tt.wantString {
				t.Fatalf("ToString() = %q, want %q", got, tt.wantString)
			}

			if got := bits.ToULong(); got != tt.wantULong {
				t.Fatalf("ToULong() = %d, want %d", got, tt.wantULong)
			}
		})
	}
}

func TestBitSetCopyIsIndependent(t *testing.T) {
	original := NewBitSet(8)
	original.Set(5)

	copy := original.Copy()
	copy.Set(2)

	if got, want := original.ToString(), "10100000"; got != want {
		t.Fatalf("original after copy mutation = %q, want %q", got, want)
	}
	if got, want := copy.ToString(), "01000000"; got != want {
		t.Fatalf("copy after mutation = %q, want %q", got, want)
	}
}

func TestXor(t *testing.T) {
	left := NewBitSet(8)
	left.Set(0b1010)
	right := NewBitSet(8)
	right.Set(0b1100)

	got := Xor(left, right)
	if got.ToULong() != 0b0110 {
		t.Fatalf("Xor() = %b, want %b", got.ToULong(), 0b0110)
	}
}

func TestVectorRotations(t *testing.T) {
	values := make([]rlwe.Ciphertext, 5)
	vector := make([]*rlwe.Ciphertext, len(values))
	for i := range values {
		vector[i] = &values[i]
	}

	left := append([]*rlwe.Ciphertext(nil), vector...)
	vectorLeftRotationInplace(left, 2)
	assertCiphertextPointerOrder(t, left, vector, []int{2, 3, 4, 0, 1})

	right := append([]*rlwe.Ciphertext(nil), vector...)
	vectorRightRotationInplace(right, 2)
	assertCiphertextPointerOrder(t, right, vector, []int{3, 4, 0, 1, 2})
}

func assertCiphertextPointerOrder(t *testing.T, got, original []*rlwe.Ciphertext, want []int) {
	t.Helper()
	for i := range want {
		if got[i] != original[want[i]] {
			t.Fatalf("index %d points to original index %d", i, want[i])
		}
	}
}

func TestRankOfMatrixDoesNotMutateInput(t *testing.T) {
	matrix := [][]bool{
		{true, false, true},
		{true, true, false},
		{false, true, true},
	}
	original := make([][]bool, len(matrix))
	for i := range matrix {
		original[i] = append([]bool(nil), matrix[i]...)
	}

	_ = rankOfMatrix(matrix)

	for i := range matrix {
		for j := range matrix[i] {
			if matrix[i][j] != original[i][j] {
				t.Fatalf("matrix[%d][%d] mutated", i, j)
			}
		}
	}
}

func TestGenerateRandomVectorLength(t *testing.T) {
	if got := len(generateRandomVector(17)); got != 17 {
		t.Fatalf("generateRandomVector length = %d, want 17", got)
	}
}

func TestGenerateRandomMatrixShape(t *testing.T) {
	matrix := generateRandomMatrix(3, 5)
	if len(matrix) != 3 {
		t.Fatalf("matrix rows = %d, want 3", len(matrix))
	}
	for i := range matrix {
		if len(matrix[i]) != 5 {
			t.Fatalf("matrix row %d cols = %d, want 5", i, len(matrix[i]))
		}
	}
}

func BenchmarkBitSetXor(b *testing.B) {
	left := NewBitSet(128)
	left.Set(0xff)
	right := NewBitSet(128)
	right.Set(0x0f)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Xor(left, right)
	}
}
