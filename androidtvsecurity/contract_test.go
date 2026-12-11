// Copyright 2026 ARTEX contributors.
// SPDX-License-Identifier: AGPL-3.0-or-later
package androidtvsecurity

import "testing"

func TestLabProfileRequiresRegisteredAllowListedLabTarget(t *testing.T) {
	profile := LabProfile{ID: "lab", Environment: EnvironmentLab, AllowDestructive: true}
	profile.Targets = []Target{{ID: "tv-01", Registered: true, AllowListed: true, Environment: EnvironmentLab}}
	if err := ValidateProfile(profile); err != nil {
		t.Fatalf("valid lab profile rejected: %v", err)
	}

	profile.Targets[0].Environment = EnvironmentProduction
	if err := ValidateProfile(profile); err == nil {
		t.Fatal("production target must be rejected")
	}
}

func TestDestructiveCapabilityNeedsExplicitApprovalAndRecovery(t *testing.T) {
	profile := validProfile()
	profile.Capabilities = []Capability{{ID: CapabilityFirmware, Risk: RiskCritical, Reversible: false, Enabled: true}}
	if err := ValidateProfile(profile); err == nil {
		t.Fatal("critical irreversible capability without controls must be rejected")
	}
	profile.DestructiveApproval = true
	profile.SecondConfirmation = true
	profile.StopConditions = []string{"temperature threshold"}
	profile.RecoveryPlan = "restore snapshot"
	profile.BackupCheck = true
	profile.RateBudget = 1
	if err := ValidateProfile(profile); err != nil {
		t.Fatalf("fully gated destructive capability rejected: %v", err)
	}
}

func TestUnsupportedExecutionIsExplicitlyUnavailable(t *testing.T) {
	adapter := StubDeviceAdapter{}
	if _, err := adapter.Connect(DeviceRef{ID: "tv-01"}); err != ErrExecutionUnavailable {
		t.Fatalf("expected unavailable execution, got %v", err)
	}
}

func validProfile() LabProfile {
	return LabProfile{ID: "lab", Environment: EnvironmentLab, Targets: []Target{{ID: "tv-01", Registered: true, AllowListed: true, Environment: EnvironmentLab}}}
}
