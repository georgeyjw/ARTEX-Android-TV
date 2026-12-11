// Copyright 2026 ARTEX contributors.
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Phase-one Android TV security contracts. This package deliberately contains
// no ADB, shell, network, scanning, exploitation, or destructive execution.
package androidtvsecurity

import "errors"

type Mode string
const (
	ModeBlackBox Mode = "authorized_black_box"
	ModeStructured Mode = "structured_cases"
	ModeRequirements Mode = "requirements_knowledge"
)

type Environment string
const (
	EnvironmentLab Environment = "lab"
	EnvironmentProduction Environment = "production"
	EnvironmentUnknown Environment = "unknown"
	EnvironmentShared Environment = "shared"
)

type Risk string
const (
	RiskLow Risk = "low"
	RiskMedium Risk = "medium"
	RiskHigh Risk = "high"
	RiskCritical Risk = "critical"
)

type CapabilityID string
const (
	CapabilityAPKReverse CapabilityID = "apk_reverse"
	CapabilityFirmware CapabilityID = "firmware_reverse"
	CapabilityPrivilege CapabilityID = "privilege_escalation"
	CapabilityFlash CapabilityID = "firmware_flash"
	CapabilityBootloader CapabilityID = "bootloader_unlock"
	CapabilityFactoryReset CapabilityID = "factory_reset"
	CapabilityAutonomousExplore CapabilityID = "autonomous_exploration"
)

type Target struct { ID string; Registered, AllowListed bool; Environment Environment }
type Capability struct { ID CapabilityID; Risk Risk; Reversible, Enabled bool }
type LabProfile struct {
	ID string
	Environment Environment
	Targets []Target
	Capabilities []Capability
	DestructiveApproval, SecondConfirmation, BackupCheck bool
	StopConditions []string
	RecoveryPlan string
	RateBudget int
}

var ErrExecutionUnavailable = errors.New("execution unavailable in phase one")

func ValidateProfile(p LabProfile) error {
	if p.ID == "" || p.Environment != EnvironmentLab || len(p.Targets) == 0 { return errors.New("lab profile requires lab environment and targets") }
	for _, target := range p.Targets {
		if target.ID == "" || !target.Registered || !target.AllowListed || target.Environment != EnvironmentLab { return errors.New("target must be registered, allow-listed, and lab") }
	}
	for _, capability := range p.Capabilities {
		if !capability.Enabled { continue }
		if capability.ID == CapabilityAutonomousExplore { return errors.New("autonomous exploration requires explicit task policy, not profile alone") }
		if capability.Risk == RiskHigh || capability.Risk == RiskCritical || !capability.Reversible {
			if !p.DestructiveApproval || !p.SecondConfirmation || !p.BackupCheck || len(p.StopConditions) == 0 || p.RecoveryPlan == "" || p.RateBudget <= 0 { return errors.New("high-risk or irreversible capability lacks safety gates") }
		}
	}
	return nil
}

type DeviceRef struct { ID string }
type DeviceAdapter interface { Connect(DeviceRef) (DeviceSession, error) }
type DeviceSession interface { Close() error }
type StubDeviceAdapter struct{}
func (StubDeviceAdapter) Connect(DeviceRef) (DeviceSession, error) { return nil, ErrExecutionUnavailable }

type EvidenceSink interface { Append(Evidence) error }
type Evidence struct { RunID, Kind, Hash, Source string; Metadata map[string]string }
type ReportSink interface { Publish(Report) error }
type Report struct { RunID, Status string; FindingIDs []string }
type KnowledgeRef struct { ID, Version, SourceURI, Hash string }

