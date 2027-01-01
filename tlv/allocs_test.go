//go:build !race

package tlv_test

import (
	"bufio"
	"bytes"
	"io"
	"testing"

	"codello.dev/asn1/tlv"
)

//nolint:paralleltest // testing.AllocsPerRun measures global heap allocations and cannot run in parallel.
func TestAllocs(t *testing.T) {
	if testing.CoverMode() != "" {
		t.Skip("allocation assertions skipped with coverage enabled")
	}

	data := sequenceData(2000) // larger than the internal buffers
	br := bytes.NewReader(data)
	d := tlv.NewDecoder(br)
	elems, err := readElements(d)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	out.Grow(len(data))
	e := tlv.NewEncoder(&out)

	buf := make([]byte, 0, len(data))
	decode := map[string]func() error{
		"ReadHeader": func() error {
			for {
				_, r, err := d.ReadHeader()
				if err == io.EOF {
					return nil
				} else if err != nil {
					return err
				}
				if r != nil {
					if buf, err = r.AppendTo(buf[:0]); err != nil {
						return err
					}
				}
			}
		},
		"ReadRawValue": func() error {
			_, r, err := d.ReadRawValue()
			if err != nil {
				return err
			}
			buf, err = r.AppendTo(buf[:0])
			return err
		},
		"Skip": func() error {
			if _, _, err := d.ReadHeader(); err != nil {
				return err
			}
			return d.Skip()
		},
		"Copy": func() error {
			out.Reset()
			e.Reset(&out)
			return tlv.Copy(e, d)
		},
	}
	for name, r := range map[string]io.Reader{
		"Seeker":         br,
		"Buffered":       onlyReader{br},
		"BufferedSeeker": readerSeeker{br, br},
		"Bufio":          bufio.NewReader(br),
	} {
		for op, f := range decode {
			t.Run(op+"/"+name, func(t *testing.T) {
				if n := testing.AllocsPerRun(100, func() {
					br.Reset(data)
					d.Reset(r)
					if err := f(); err != nil {
						t.Fatal(err)
					}
				}); n != 0 {
					t.Errorf("allocs = %v, want 0", n)
				}
			})
		}
	}

	for name, w := range map[string]io.Writer{
		"ByteWriter": &out,
		"Buffered":   onlyWriter{&out},
	} {
		t.Run("WriteHeader/"+name, func(t *testing.T) {
			if n := testing.AllocsPerRun(100, func() {
				out.Reset()
				e.Reset(w)
				if err := writeElements(e, elems); err != nil {
					t.Fatal(err)
				}
			}); n != 0 {
				t.Errorf("allocs = %v, want 0", n)
			}
		})
	}
}
