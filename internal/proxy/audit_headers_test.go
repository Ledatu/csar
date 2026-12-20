package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ledatu/csar-core/audit/summary"
)

func TestPrivateAuditHeadersAndLateTrailersNeverForwarded(t *testing.T) {
	for _, announced := range []bool{false, true} {
		t.Run(map[bool]string{true: "announced", false: "late"}[announced], func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := io.ReadAll(r.Body); err != nil {
					t.Error(err)
				}
				for _, h := range []string{summary.Header, retiredAuditHeader, "X-CSAR-Dispatch"} {
					if r.Header.Get(h) != "" || r.Trailer.Get(h) != "" {
						t.Error("caller private header/trailer forwarded")
					}
					w.Header().Set(h, "not-dispatched")
					if announced {
						w.Header().Add("Trailer", h)
					}
				}
				w.Header().Add("Trailer", "Public-Checksum")
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"ok":true}`)
				for _, h := range []string{summary.Header, retiredAuditHeader, "X-CSAR-Dispatch"} {
					if announced {
						w.Header().Set(h, "not-dispatched")
					} else {
						w.Header().Set(http.TrailerPrefix+h, "not-dispatched")
					}
				}
				w.Header().Set("Public-Checksum", "retained")
			}))
			defer upstream.Close()
			p, err := New(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			gateway := httptest.NewServer(p)
			defer gateway.Close()
			req, err := http.NewRequest("POST", gateway.URL, io.NopCloser(strings.NewReader("body")))
			if err != nil {
				t.Fatal(err)
			}
			req.Trailer = http.Header{}
			for _, h := range []string{summary.Header, retiredAuditHeader, "X-CSAR-Dispatch"} {
				req.Header.Set(h, "not-dispatched")
				req.Trailer.Set(h, "not-dispatched")
			}
			resp, err := gateway.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range []string{summary.Header, retiredAuditHeader, "X-CSAR-Dispatch"} {
				if resp.Header.Get(h) != "" || resp.Trailer.Get(h) != "" {
					t.Fatal("private header/trailer leaked")
				}
			}
			if string(body) != `{"ok":true}` || resp.Trailer.Get("Public-Checksum") != "retained" {
				t.Fatal("response or public trailer changed")
			}
		})
	}
}
