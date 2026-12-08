package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/plugin"

	"github.com/certimate-go/plugin-provider-bunny-dns-acmedns01challenger/internal/accesscheck"
)

func (*server) CheckAccess(ctx context.Context, req *plugin.AccessCheckRequest, _ *slog.Logger) (*plugin.AccessCheckResult, error) {
	var config map[string]any
	if err := json.Unmarshal([]byte(req.AccessConfigJSON), &config); err != nil {
		return &plugin.AccessCheckResult{Status: plugin.AccessCheckStatusFailed, ReasonCode: core.ErrAccessCheckConfigInvalid.Error()}, nil
	}
	result, err := accesscheck.New().Check(ctx, config)
	if errors.Is(err, core.ErrAccessCheckConfigInvalid) {
		return &plugin.AccessCheckResult{Status: plugin.AccessCheckStatusFailed, ReasonCode: core.ErrAccessCheckConfigInvalid.Error()}, nil
	}
	if err != nil {
		return nil, err
	}
	items := make([]plugin.AccessCheckItem, 0, len(result.Items))
	for _, item := range result.Items {
		items = append(items, plugin.AccessCheckItem{ID: item.Id, Status: item.Status})
	}
	return &plugin.AccessCheckResult{Status: result.Status, ReasonCode: result.ReasonCode, Items: items, Diagnostics: result.Diagnostics}, nil
}
