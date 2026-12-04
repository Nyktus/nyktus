// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package trigger answers the requests of honeytokens from the internet and
// records them as events, and records the reports of sensors.
//
// Whoever requests a URL of the trigger may be the attacker, so the response
// must not tell them anything: it depends only on the form of the request, never
// on whether the value belongs to a honeytoken, whether that honeytoken is
// enabled, or whether recording the request failed. The only exception is the
// redirect target that the operator configured for a honeytoken.
//
// The trigger never reads the inventory. It depends on Recorder, which resolves
// the trigger values of one request and records it in one step, and on
// Reporter, which does the same for the secret of a honeypot.
package trigger

import (
	"context"
	"net/netip"
	"time"
)

// Request is what the trigger records about a request of a trigger value.
type Request struct {
	// Values are the strings of the request that have the form of a trigger
	// value, in the order in which they were found. The first that belongs to a
	// honeytoken records the request.
	Values []string
	Method string
	// ClientIP is the address of the client, or the zero Addr if it is unknown.
	ClientIP netip.Addr
	// Headers of the request. Whoever sends the request chooses them, so they
	// are untrusted: they describe what the client claims to be.
	UserAgent      string
	Referer        string
	AcceptLanguage string
	// Body is the start of the body of a POST request, empty for every other
	// method. It is untrusted like the headers, and may hold personal data.
	Body string
	// ReceivedAt is when the request arrived, if it is recorded later, such as by
	// the collector for an edge; the event keeps that time, from how long the
	// request waited. The zero time stands for the time of writing, which the
	// trigger uses because it records while it answers.
	ReceivedAt time.Time
}

// Outcome says what became of a request.
type Outcome string

// Outcomes of a request of a trigger value.
const (
	// OutcomeUnknown means that the value belongs to no honeytoken.
	OutcomeUnknown Outcome = "unknown"
	// OutcomeDisabled means that the honeytoken is disabled, so the request was
	// not recorded.
	OutcomeDisabled Outcome = "disabled"
	// OutcomeRecorded means that the request was recorded as an event, together
	// with the job that processes it.
	OutcomeRecorded Outcome = "recorded"
	// OutcomeLimited means that the honeytoken reached its limit of events per
	// minute, so the request was not recorded.
	OutcomeLimited Outcome = "limited"
	// OutcomeQueued means that an edge, which has no database, holds the
	// request for the collector; whether the value is known is not decided yet.
	OutcomeQueued Outcome = "queued"
	// OutcomeDropped means that an edge had no room to hold the request, so it
	// will not be recorded.
	OutcomeDropped Outcome = "dropped"
)

// Result is what the trigger learns about a requested value: enough to answer
// the request and to log it, nothing more.
type Result struct {
	Outcome Outcome
	// HoneytokenID identifies the honeytoken of the value, unless the value is
	// unknown.
	HoneytokenID string
	// RedirectURL is the redirect target configured for the honeytoken, or empty
	// for the default target.
	RedirectURL string
}

// ReportOutcome says what became of a report of a sensor.
type ReportOutcome string

// Outcomes of a report. A heartbeat is recorded, unknown or invalid.
const (
	// ReportUnknown means that the secret belongs to no honeypot.
	ReportUnknown ReportOutcome = "unknown"
	// ReportDisabled means that the honeypot is disabled, so the session was
	// not recorded.
	ReportDisabled ReportOutcome = "disabled"
	// ReportRecorded means that a session was recorded as an event with the
	// job that processes it, or that a heartbeat was accepted.
	ReportRecorded ReportOutcome = "recorded"
	// ReportLimited means that the honeypot reached its limit of events per
	// minute, so the session was not recorded.
	ReportLimited ReportOutcome = "limited"
	// ReportDuplicate means that the session had been recorded before.
	ReportDuplicate ReportOutcome = "duplicate"
	// ReportInvalid means that the report does not fit the honeypot, such as a
	// directory query to a honeypot that is not a directory.
	ReportInvalid ReportOutcome = "invalid"
	// ReportQueued means that an edge holds the report for the collector.
	ReportQueued ReportOutcome = "queued"
	// ReportDropped means that an edge had no room to hold the report.
	ReportDropped ReportOutcome = "dropped"
)

// ReportResult is what the trigger learns about a report: enough to log it.
type ReportResult struct {
	Outcome ReportOutcome
	// HoneypotID and Service identify the honeypot of the secret, unless the
	// secret is unknown.
	HoneypotID string
	Service    string
}

// Reporter records the reports of sensors. Like Recorder it resolves one
// secret, by its hash, and records in one step, so that the trigger can neither
// look up a secret without leaving a record nor learn more about a honeypot
// than its log needs.
type Reporter interface {
	RecordSession(ctx context.Context, secretHash []byte, s Session) (ReportResult, error)
	RecordHeartbeat(ctx context.Context, secretHash []byte, h Heartbeat) (ReportResult, error)
}

// Recorder resolves the first trigger value of a request that belongs to a
// honeytoken and records the request in one step, so that the trigger can
// neither look up a value without leaving an event nor learn more about a
// honeytoken than its answer needs.
type Recorder interface {
	Record(ctx context.Context, r Request) (Result, error)
}
