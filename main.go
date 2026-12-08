package main

import (
	"context"
	"embed"

	githubplugin "github.com/hashicorp/go-plugin"

	"github.com/certimate-go/certimate/pkg/plugin"
)

//go:embed schema
var schemaFS embed.FS

const providerType = "bunny-dns"

func main() {
	githubplugin.Serve(&githubplugin.ServeConfig{
		HandshakeConfig: plugin.HandshakeConfig,
		Plugins: plugin.PluginSet{
			plugin.PluginName: &plugin.GRPCPlugin{Impl: &server{}},
		},
		GRPCServer: githubplugin.DefaultGRPCServer,
	})
}

func (*server) GetMetadata(context.Context) (*plugin.Metadata, error) {
	return &plugin.Metadata{
		ProviderType:         providerType,
		AccessProviderType:   "bunny",
		ProtocolVersion:      plugin.ProtocolVersion,
		Capability:           plugin.CapabilityDns,
		DisplayNameKey:       "plugin." + providerType + ".name",
		AccessDisplayNameKey: "plugin." + providerType + ".access.name",
	}, nil
}

func (*server) GetConfigSchema(context.Context) (*plugin.ConfigSchema, error) {
	access, err := plugin.LoadAccessSchema(schemaFS)
	if err != nil {
		return nil, err
	}
	config, err := plugin.LoadProviderSchema(schemaFS)
	if err != nil {
		return nil, err
	}
	i18n, err := plugin.LoadI18n(schemaFS)
	if err != nil {
		return nil, err
	}
	return &plugin.ConfigSchema{
		AccessSchemaJSON:   access,
		ProviderSchemaJSON: config,
		I18n:               i18n,
	}, nil
}
