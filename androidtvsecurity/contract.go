// Copyright 2026 ARTEX contributors.
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Phase-one Android TV security contracts. This package deliberately contains
// no ADB, shell, network, scanning, exploitation, or destructive execution.
package androidtvsecurity

import (
	"errors"
	"time"
)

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

type Target struct {
	ID                      string
	Registered, AllowListed bool
	Environment             Environment
}
type Capability struct {
	ID                  CapabilityID
	Risk                Risk
	Reversible, Enabled bool
}
type CapabilityAuthorization struct {
	CapabilityID                                                CapabilityID
	Subject, Scope, TaskID, TargetID, AuditRef                  string
	ExpiresAt                                                   time.Time
	DestructiveApproval, SecondConfirmation, BackupCheck bool
	StopConditions                                               []string
	RecoveryPlan                                                 string
	RateBudget                                                   int
	ExplicitTaskGrant                                            bool
	OperationPolicy                                              string
}
type LabProfile struct {
	ID             string
	TaskID         string
	Environment    Environment
	Targets        []Target
	Capabilities   []Capability
	Authorizations []CapabilityAuthorization
	Knowledge      []KnowledgeRef
}

var ErrExecutionUnavailable = errors.New("execution unavailable in phase one")

func ValidateProfile(p LabProfile) error {
	if p.ID == "" || p.TaskID == "" || p.Environment != EnvironmentLab || len(p.Targets) == 0 {
		return errors.New("lab profile requires task, lab environment, and targets")
	}
	for _, target := range p.Targets {
		if target.ID == "" || !target.Registered || !target.AllowListed || target.Environment != EnvironmentLab {
			return errors.New("target must be registered, allow-listed, and lab")
		}
	}
	for _, ref := range p.Knowledge {
		if ref.ID == "" || ref.Version == "" || ref.SourceURI == "" || ref.Hash == "" || !ref.ReadAuthorized {
			return errors.New("knowledge reference is incomplete or unauthorized")
		}
	}
	for _, capability := range p.Capabilities {
		if !knownCapability(capability.ID) {
			return errors.New("unknown capability")
		}
		if !knownRisk(capability.Risk) {
			return errors.New("unknown risk")
		}
		expectedRisk, expectedReversible := capabilityPolicy(capability.ID)
		if capability.Risk != expectedRisk || capability.Reversible != expectedReversible {
			return errors.New("capability risk or reversibility does not match policy")
		}
		if !capability.Enabled {
			continue
		}
		auth, ok := authorizationFor(p.Authorizations, capability.ID)
		if !ok || auth.Subject == "" || auth.Scope == "" || auth.TaskID != p.TaskID || auth.TargetID == "" || auth.AuditRef == "" || auth.ExpiresAt.IsZero() || !auth.ExpiresAt.After(time.Now()) {
			return errors.New("capability authorization missing, mismatched, or expired")
		}
		if !targetInScope(p.Targets, auth.TargetID) {
			return errors.New("authorization target is outside profile")
		}
		if capability.ID == CapabilityAutonomousExplore && (!auth.ExplicitTaskGrant || auth.OperationPolicy == "") {
			return errors.New("autonomous exploration requires explicit task policy")
		}
		if capability.Risk == RiskHigh || capability.Risk == RiskCritical || !capability.Reversible {
			if !auth.DestructiveApproval || !auth.SecondConfirmation || !auth.BackupCheck || len(auth.StopConditions) == 0 || auth.RecoveryPlan == "" || auth.RateBudget <= 0 {
				return errors.New("high-risk or irreversible capability lacks safety gates")
			}
		}
	}
	return nil
}

func knownCapability(id CapabilityID) bool {
	switch id {
	case CapabilityAPKReverse, CapabilityFirmware, CapabilityPrivilege, CapabilityFlash, CapabilityBootloader, CapabilityFactoryReset, CapabilityAutonomousExplore:
		return true
	}
	return false
}
func knownRisk(r Risk) bool {
	switch r {
	case RiskLow, RiskMedium, RiskHigh, RiskCritical:
		return true
	}
	return false
}
func capabilityPolicy(id CapabilityID) (Risk, bool) {
	switch id {
	case CapabilityAPKReverse, CapabilityFirmware:
		return RiskMedium, true
	case CapabilityPrivilege:
		return RiskHigh, false
	case CapabilityFlash, CapabilityBootloader, CapabilityFactoryReset:
		return RiskCritical, false
	case CapabilityAutonomousExplore:
		return RiskHigh, true
	}
	return "", false
}
func authorizationFor(auths []CapabilityAuthorization, id CapabilityID) (CapabilityAuthorization, bool) {
	var matched CapabilityAuthorization
	count := 0
	for _, auth := range auths {
		if auth.CapabilityID == id {
			matched = auth
			count++
		}
	}
	return matched, count == 1
}
func targetInScope(targets []Target, id string) bool {
	for _, target := range targets {
		if target.ID == id {
			return true
		}
	}
	return false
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
type KnowledgeRef struct {
	ID, Version, SourceURI, Hash string
	ReadAuthorized               bool
	UntrustedContent             string
}
