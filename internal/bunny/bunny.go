package bunny

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/challenge/dns01"
	legobunny "github.com/go-acme/lego/v5/providers/dns/bunny"
	"github.com/nrdcg/bunny-go"
	"golang.org/x/net/publicsuffix"
)

type Record struct {
	zones       *bunny.DNSZoneService
	zoneID      int64
	id          *int64
	name, value string
}

func PropagationTiming() (time.Duration, time.Duration) {
	config := legobunny.NewDefaultConfig()
	return config.PropagationTimeout, config.PollingInterval
}

func Present(ctx context.Context, apiKey, fqdn, value string, ttl int) (*Record, error) {
	if strings.TrimSpace(apiKey) == "" {
		return nil, fmt.Errorf("bunny: credentials missing")
	}
	config := legobunny.NewDefaultConfig()
	if ttl == 0 {
		ttl = config.TTL
	}
	if ttl < 60 || ttl > math.MaxInt32 {
		return nil, fmt.Errorf("bunny: invalid TTL (%d), expected 60 to %d", ttl, math.MaxInt32)
	}

	zones := bunny.NewClient(apiKey, bunny.WithHTTPClient(config.HTTPClient)).DNSZone
	zoneID, name, err := resolveZone(ctx, zones, fqdn)
	if err != nil {
		return nil, err
	}
	record, err := zones.AddDNSRecord(ctx, zoneID, &bunny.AddOrUpdateDNSRecordOptions{
		Type:  new(bunny.DNSRecordTypeTXT),
		Name:  &name,
		Value: &value,
		TTL:   new(int32(ttl)),
	})
	if err != nil {
		return nil, fmt.Errorf("bunny: failed to add TXT record for %s: %w", fqdn, err)
	}
	return &Record{zones: zones, zoneID: zoneID, id: record.ID, name: name, value: value}, nil
}

func (r *Record) CleanUp(ctx context.Context) error {
	// Some responses omit the new ID. Only match the exact challenge in its original zone.
	if r.id == nil {
		zone, err := r.zones.Get(ctx, r.zoneID)
		if err != nil {
			return fmt.Errorf("bunny: failed to get zone %d: %w", r.zoneID, err)
		}
		for _, record := range zone.Records {
			if record.Type != nil && *record.Type == bunny.DNSRecordTypeTXT &&
				record.Name != nil && *record.Name == r.name && record.Value != nil && *record.Value == r.value {
				r.id = record.ID
				break
			}
		}
		if r.id == nil {
			return fmt.Errorf("bunny: could not find TXT record ID for %s in zone %d", r.name, r.zoneID)
		}
	}
	if err := r.zones.DeleteDNSRecord(ctx, r.zoneID, *r.id); err != nil {
		var httpErr *bunny.HTTPError
		if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusNotFound {
			return fmt.Errorf("bunny: failed to delete TXT record %d: %w", *r.id, err)
		}
	}
	return nil
}

// Scoped keys cannot list all zones. Resolve the most specific accessible zone first.
func resolveZone(ctx context.Context, zones *bunny.DNSZoneService, fqdn string) (int64, string, error) {
	fqdn = strings.ToLower(dns01.UnFqdn(fqdn))
	suffix, _ := publicsuffix.PublicSuffix(fqdn)
	var forbidden error
	for candidate := range dns01.UnFqdnDomainsSeq(fqdn) {
		if candidate == suffix {
			break
		}
		zone, err := zones.Resolve(ctx, candidate)
		if err == nil {
			if zone.ID == nil {
				return 0, "", fmt.Errorf("bunny: missing zone ID for %s", candidate)
			}
			name := dns01.UnFqdn(strings.TrimSuffix(fqdn, candidate))
			return *zone.ID, name, nil
		}
		var httpErr *bunny.HTTPError
		if errors.As(err, &httpErr) {
			switch httpErr.StatusCode {
			case http.StatusForbidden:
				forbidden = err
				continue
			case http.StatusNotFound:
				continue
			}
		}
		return 0, "", fmt.Errorf("bunny: failed to resolve zone %s: %w", candidate, err)
	}
	if forbidden != nil {
		return 0, "", fmt.Errorf("bunny: failed to resolve zone for %s: %w", fqdn, forbidden)
	}
	return 0, "", fmt.Errorf("bunny: could not find zone for %s", fqdn)
}
