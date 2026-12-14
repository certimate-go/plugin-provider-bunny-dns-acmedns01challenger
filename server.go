package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/certimate-go/certimate/pkg/plugin"
	"github.com/certimate-go/plugin-provider-bunny-dns-acmedns01challenger/internal/bunny"
)

type accessConfig struct {
	ApiKey string `json:"apiKey"`
}

type server struct {
	mu      sync.Mutex
	records map[string]*bunny.Record
}

type dnsSettings struct {
	RecordName  string `json:"recordName"`
	RecordValue string `json:"recordValue"`
	TTL         int    `json:"ttl"`
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	timeout, interval := bunny.PropagationTiming()
	return json.Marshal(map[string]int64{
		"propagation_timeout_seconds":          int64(max(timeout, 0) / time.Second),
		"propagation_polling_interval_seconds": int64(max(interval, 0) / time.Second),
	})
}

func (s *server) Process(ctx context.Context, req *plugin.Request, _ *slog.Logger) (*plugin.Result, error) {
	if req.ExecutionID == "" || req.Dns == nil {
		return nil, fmt.Errorf("missing DNS challenge or execution ID")
	}
	var access accessConfig
	if err := json.Unmarshal([]byte(req.AccessConfigJSON), &access); err != nil {
		return nil, fmt.Errorf("invalid DNS access configuration: %w", err)
	}
	var settings dnsSettings
	if err := json.Unmarshal([]byte(req.ExtendedConfigJSON), &settings); err != nil {
		return nil, fmt.Errorf("invalid DNS challenge configuration: %w", err)
	}
	if labels, valid := dns.IsDomainName(settings.RecordName); !valid || labels < 2 || !dns.IsFqdn(settings.RecordName) {
		return nil, fmt.Errorf("missing or invalid prepared DNS challenge name")
	}
	hash := sha256.Sum256([]byte(req.Dns.KeyAuth))
	if settings.RecordValue != base64.RawURLEncoding.EncodeToString(hash[:]) {
		return nil, fmt.Errorf("invalid prepared DNS challenge value")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records[req.ExecutionID] != nil {
		return nil, fmt.Errorf("DNS challenge execution already exists")
	}
	record, err := bunny.Present(ctx, access.ApiKey, settings.RecordName, settings.RecordValue, settings.TTL)
	if err != nil {
		return nil, err
	}
	if s.records == nil {
		s.records = make(map[string]*bunny.Record)
	}
	s.records[req.ExecutionID] = record
	return &plugin.Result{Dns: &plugin.DnsResult{}}, nil
}

func (s *server) PostProcess(ctx context.Context, req *plugin.Request, _ *slog.Logger) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.records[req.ExecutionID]
	if record == nil {
		return nil
	}
	if err := record.CleanUp(ctx); err != nil {
		return err
	}
	delete(s.records, req.ExecutionID)
	return nil
}
