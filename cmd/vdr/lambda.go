package main

import (
	"context"
	"io"
	"strings"

	"github.com/stackArmor/trivy-plugin-vdr/internal/config"
	"github.com/stackArmor/trivy-plugin-vdr/internal/lambda"
	"github.com/stackArmor/trivy-plugin-vdr/internal/log"
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
	"github.com/stackArmor/trivy-plugin-vdr/internal/registry"
)

func runLambda(ctx context.Context, cfg config.Config, logger *log.Logger, stdout io.Writer) error {
	if len(cfg.Regions) == 0 {
		logger.Info("collecting Lambda inventory from enabled AWS regions")
	} else {
		logger.Info("collecting Lambda inventory from regions %v", cfg.Regions)
	}
	collected, err := lambda.Collect(ctx, lambda.Options{
		Regions: cfg.Regions, Profile: cfg.AWSProfile, RoleARN: cfg.AWSRoleARN, SkipExposure: cfg.SkipExposure,
	})
	if err != nil {
		return err
	}
	inventory := collected.Inventory
	if name := strings.TrimSpace(cfg.ContextName); name != "" {
		inventory.ContextName = name
	}
	logger.Info("inventory: %d Lambda function versions, %d unique images, %d non-image versions ignored",
		len(inventory.Resources), len(inventory.Images), collected.Ignored)
	warnings := inventory.Warnings
	for _, warning := range warnings {
		logger.Warn("%s", warning)
	}
	for _, note := range collected.ExposureNotes {
		logger.Info("Lambda reachability discovery incomplete: %s", note)
	}
	for _, note := range collected.TagNotes {
		logger.Info("Lambda tags unavailable: %s", note)
	}
	var exposures map[model.ResourceRef]model.Exposure
	if !cfg.SkipExposure {
		exposures = lambda.AnalyzeExposure(inventory, collected.ObservedExposure)
	}
	if cfg.ReachabilityOnly || len(inventory.Images) == 0 {
		if cfg.ReachabilityOnly {
			logger.Info("reachability-only mode: skipping registry authentication and Trivy image scans")
		}
		err = reportInventory(ctx, cfg, logger, stdout, inventory, nil, warnings, exposures, nil, nil)
	} else {
		var auth registry.Result
		if !cfg.SkipRegistryAuth {
			auth, err = registry.Build(ctx, inventoryImageRefs(inventory), nil, registry.Options{
				EnableECR:  !cfg.NoECRAuth,
				AWSRoleARN: cfg.AWSRoleARN,
				AWSProfile: cfg.AWSProfile,
			}, logger)
			if err != nil {
				return err
			}
			defer auth.Cleanup()
			for _, warning := range auth.Warnings {
				warnings = append(warnings, "registry auth: "+warning)
				logger.Warn("registry auth: %s", warning)
			}
			logger.Info("registry auth: configured credentials for %d registries", auth.Registries)
		}
		err = scanAndReport(ctx, cfg, logger, stdout, inventory, warnings, auth.Dir, auth.Credentials, exposures)
	}
	if err == nil && collected.Incomplete {
		logger.Error("completed with incomplete Lambda inventory; see warnings in the report")
		return errCompletedWithFailures
	}
	return err
}
