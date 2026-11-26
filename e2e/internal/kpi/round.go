// Package kpi holds the measurements shared by the E2E suite and its reports.
package kpi

// RoundCost aggregates reported work and subsequent bidirectional data
// checks for sessions that reached the same round and variant in a cell.
type RoundCost struct {
	Reached          int `json:"reached"`
	ReportedWrites   int `json:"reported_writes"`
	MaxSockets       int `json:"max_round_sockets_per_side"`
	CarrierSuccesses int `json:"carrier_successes"`
}
