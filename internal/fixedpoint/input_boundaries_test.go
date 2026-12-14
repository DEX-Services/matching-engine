package fixedpoint

import (
	"math"
	"testing"
)

// These are exchange input boundaries: malformed input must not become an
// order price, and values beyond the int64-backed range must not wrap.
func TestFromStringInputBoundaries(t *testing.T) {
	tests := []struct {
		input string
		want  Fixed
		valid bool
	}{
		{"0.00000001", 1, true},
		{"-0.00000001", -1, true},
		{"92233720368.54775807", Fixed(math.MaxInt64), true},
		{"92233720368.54775808", 0, false},
		{"-92233720368.54775809", 0, false},
		{"-92233720368.54775808", Fixed(math.MinInt64), true},
		{"", 0, false},
		{"+", 0, false},
		{"-", 0, false},
		{".", 0, false},
		{"1.2.3", 0, false},
		{"1.-1", 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			got, err := FromString(tc.input)
			if tc.valid && (err != nil || got != tc.want) {
				t.Fatalf("FromString(%q) = %d, %v; want %d", tc.input, got, err, tc.want)
			}
			if tc.valid && tc.input == "-92233720368.54775808" && got.String() != tc.input {
				t.Fatalf("minimum value formatted as %q", got.String())
			}
			if !tc.valid && err == nil {
				t.Fatalf("FromString(%q) accepted invalid or overflowing input as %d", tc.input, got)
			}
		})
	}
}
