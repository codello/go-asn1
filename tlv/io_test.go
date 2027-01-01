package tlv

import (
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

func TestBufferedReader_Read(t *testing.T) {
	t.Parallel()
	input := strings.Repeat("abc", 1024)
	for _, limit := range []int{-1, 0, 1, 64, 1024, 2000} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			t.Parallel()
			r := new(bufferedReader)
			r.Reset(strings.NewReader(input))
			r.SetLimit(limit)
			if err := iotest.TestReader(r, []byte(input)); err != nil {
				t.Errorf("Read() error = %v", err)
			}
		})
	}
}
