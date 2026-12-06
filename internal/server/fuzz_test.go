package server

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func FuzzContentDisposition(f *testing.F) {
	for _, s := range []string{"a.iso", "", "café", `a"b`, "<script>", "x\u202ey", "a\r\nb", "a\x00b", "\xff\xfe", `\`, "%41"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		checkDispositionSafe(t, name, ContentDisposition(name))
	})
}

const fuzzMaxRanges = 8

// fuzzSize is the length of the content ServeContent serves in the fuzzer.
const fuzzSize = 1000

// serveParts runs http.ServeContent over fuzzSize bytes and returns the
// Content-Range first/last of every part it would send. Every 206 must be
// well formed: each Content-Range exactly "bytes first-last/1000" with
// first <= last < 1000 and a body (or part) of last-first+1 bytes.
func serveParts(t testing.TB, h string) (parts [][2]int64) {
	t.Helper()
	req := httptest.NewRequest("GET", "/f", nil)
	req.Header.Set("Range", h)
	rec := httptest.NewRecorder()
	http.ServeContent(rec, req, "f.bin", time.Unix(1, 0), bytes.NewReader(bytes.Repeat([]byte("A"), fuzzSize)))
	if rec.Code != http.StatusPartialContent {
		return nil
	}
	mt, params, err := mime.ParseMediaType(rec.Header().Get("Content-Type"))
	if err != nil || mt != "multipart/byteranges" {
		return [][2]int64{checkContentRange(t, h, rec.Header().Get("Content-Range"), rec.Body.Len())}
	}
	mr := multipart.NewReader(rec.Body, params["boundary"])
	for {
		p, err := mr.NextPart()
		if err != nil {
			return parts
		}
		b, err := io.ReadAll(p)
		if err != nil {
			t.Fatalf("read part: %v", err)
		}
		parts = append(parts, checkContentRange(t, h, p.Header.Get("Content-Range"), len(b)))
	}
}

// checkContentRange fails unless cr is a well-formed satisfiable range of
// fuzzSize bytes matching a body of n bytes.
func checkContentRange(t testing.TB, h, cr string, n int) [2]int64 {
	t.Helper()
	var first, last, size int64
	if _, err := fmt.Sscanf(cr, "bytes %d-%d/%d", &first, &last, &size); err != nil ||
		cr != fmt.Sprintf("bytes %d-%d/%d", first, last, size) ||
		size != fuzzSize || first < 0 || first > last || last >= size || int64(n) != last-first+1 {
		t.Fatalf("accepted header %.80q yields malformed Content-Range %q with %d body bytes", h, cr, n)
	}
	return [2]int64{first, last}
}

var seedRanges = []string{
	"", "bytes=0-99", "bytes=0-99,50-60", "bytes=-5", "bytes=1-", "items=1", ",,,", "bytes=", "bytes=,",
	"bytes=0-1,,2-3", "bytes=0-99,200-299", "bytes=0-99,100-199", "bytes=0-99,-500", "bytes=0-99,200-",
	"bytes=0-0,,0-0,,0-0", "bytes=0-0,0-0,5000-1", "bytes=0-99,xyz,50-60",
	many("0 -0", 150), many("+0-+0", 150), many("0-\t0", 150), many("0-0", 120) + ",99999-x",
	many("0-0", 9), "bytes=0 - 9, 20 - 29",
	"bytes=-0", "bytes=+0-+9", "bytes=-+5", "bytes=0-1,\r3-4",
	"bytes=0-0,-1",
}

// FuzzRangesAcceptable is differential: whenever the guard accepts a
// header, http.ServeContent must not emit more than fuzzMaxRanges parts,
// the parts must be sorted and non-overlapping, and every 206 must carry
// a well-formed, satisfiable Content-Range (serveParts).
func FuzzRangesAcceptable(f *testing.F) {
	for _, s := range seedRanges {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, h string) {
		if !RangesAcceptable(h, fuzzMaxRanges) {
			return
		}
		parts := serveParts(t, h)
		if len(parts) > fuzzMaxRanges {
			t.Fatalf("accepted header yields %d parts: %.80q", len(parts), h)
		}
		for i := 1; i < len(parts); i++ {
			if parts[i][0] <= parts[i-1][1] {
				t.Fatalf("accepted header yields overlapping/unsorted parts %v: %.80q", parts, h)
			}
		}
	})
}

func TestRangesAcceptableSeedsDifferential(t *testing.T) {
	for _, h := range seedRanges {
		if !RangesAcceptable(h, fuzzMaxRanges) {
			continue
		}
		parts := serveParts(t, h)
		if len(parts) > fuzzMaxRanges {
			t.Errorf("%d parts for %.60q", len(parts), h)
		}
		for i := 1; i < len(parts); i++ {
			if parts[i][0] <= parts[i-1][1] {
				t.Errorf("overlap %v for %.60q", parts, h)
			}
		}
	}
}
