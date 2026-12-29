package proxy

import (
	"io"
	"net/http"
	"strings"

	"github.com/ledatu/csar-core/apierror"
	"github.com/ledatu/csar-core/audit/summary"
	"github.com/ledatu/csar/internal/requestquota"
)

// Keep private audit metadata and router-only dispatch proof out of
// forwarded responses, request headers and late HTTP trailers.
func reservedProxyHeader(name string) bool {
	return strings.EqualFold(name, requestquota.ObservationHeader) || strings.EqualFold(name, summary.Header) || strings.EqualFold(name, retiredAuditHeader) || strings.EqualFold(name, apierror.DispatchHeader)
}
func stripReservedHeaders(headers http.Header) {
	for name := range headers {
		if reservedProxyHeader(strings.TrimPrefix(name, http.TrailerPrefix)) {
			delete(headers, name)
		}
	}
	var names []string
	for _, line := range headers.Values("Trailer") {
		for _, name := range strings.Split(line, ",") {
			name = strings.TrimSpace(name)
			if name != "" && !reservedProxyHeader(name) {
				names = append(names, name)
			}
		}
	}
	headers.Del("Trailer")
	if len(names) > 0 {
		headers.Set("Trailer", strings.Join(names, ", "))
	}
}

// HTTP trailers are populated after ModifyResponse/Director. Filter them again
// at end of body, before the transport/proxy serializes the final trailer map.
type auditTrailerBody struct {
	io.ReadCloser
	strip func()
}

func (b *auditTrailerBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.strip()
	}
	return n, err
}
func (b *auditTrailerBody) Close() error {
	err := b.ReadCloser.Close()
	b.strip()
	return err
}
