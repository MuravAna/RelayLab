package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"slices"
	"time"
)

type event struct {
	TimeMS   float64 `json:"ms"`
	Cycle    int     `json:"cycle"`
	Client   string  `json:"client"`
	Action   string  `json:"action"`
	Result   string  `json:"result"`
	Detail   string  `json:"detail,omitempty"`
	Lifetime uint32  `json:"lifetime_s,omitempty"`
}

type report struct {
	Version             string    `json:"version"`
	Commit              string    `json:"commit"`
	Profile             string    `json:"profile"`
	Server              string    `json:"server"`
	PayloadSize         int       `json:"payload_size_bytes"`
	Stop                string    `json:"stop"`
	CyclesStarted       int       `json:"cycles_started"`
	CyclesSuccess       int       `json:"cycles_success"`
	CyclesFailed        int       `json:"cycles_failed"`
	CyclesCancelled     int       `json:"cycles_cancelled"`
	Allocated           int       `json:"allocated_total"`
	Deleted             int       `json:"deleted_confirmed"`
	UnverifiedAllocates int       `json:"unverified_allocate_outcomes"`
	UnverifiedAbsent    int       `json:"unverified_allocations_absent"`
	Unconfirmed         int       `json:"cleanup_unconfirmed"`
	ActivePeak          int       `json:"active_peak"`
	Invalid             int       `json:"invalid_datagrams"`
	EchoSent            int       `json:"echo_sent"`
	EchoVerified        int       `json:"echo_verified"`
	EchoTimeout         int       `json:"echo_timeout"`
	EchoMismatch        int       `json:"echo_mismatch"`
	EchoDuplicate       int       `json:"echo_duplicate"`
	EchoCancelled       int       `json:"echo_cancelled"`
	EchoErrors          int       `json:"echo_errors"`
	BytesSent           int       `json:"payload_bytes_sent"`
	BytesVerified       int       `json:"payload_bytes_verified"`
	VerifiedRate        float64   `json:"verified_rate"`
	Latencies           []float64 `json:"echo_latency_ms"`
	LatencyN            int       `json:"latency_n"`
	P50                 *float64  `json:"p50_ms"`
	P95                 *float64  `json:"p95_ms"`
	Datagrams           int       `json:"client_sent_datagrams"`
	CleanupDatagrams    int       `json:"cleanup_datagrams"`
	RemainingConfirmed  int       `json:"confirmed_allocations_without_delete_ack"`
	SendWindow          float64   `json:"send_window_s"`
	Observation         float64   `json:"observation_s"`
	Rate                float64   `json:"udp_rate_datagrams_s"`
	Goodput             float64   `json:"verified_goodput_bytes_s"`
	Events              []event   `json:"events"`
	started             time.Time
}

func (r *report) add(cycle int, client, action, result, detail string, life uint32) {
	ms := float64(time.Since(r.started).Microseconds()) / 1000
	r.Events = append(r.Events, event{ms, cycle, client, action, result, detail, life})
}

func (r *report) save(path string) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(r); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

func (r *report) finish(l *limiter) {
	r.Observation = time.Since(r.started).Seconds()
	r.Datagrams, r.CleanupDatagrams = l.total, l.cleanup
	r.RemainingConfirmed = r.Allocated - r.Deleted
	if l.total > 0 {
		r.SendWindow = l.last.Sub(l.first).Seconds() + l.interval.Seconds()
		r.Rate = float64(l.total) / r.SendWindow
	}
	if r.EchoSent > 0 {
		r.VerifiedRate = float64(r.EchoVerified) / float64(r.EchoSent)
	}
	r.Goodput = float64(r.BytesVerified) / r.Observation
	r.LatencyN = len(r.Latencies)
	if r.LatencyN > 0 {
		sorted := slices.Clone(r.Latencies)
		slices.Sort(sorted)
		r.P50 = percentile(sorted, 0.50)
		r.P95 = percentile(sorted, 0.95)
	}
}

func percentile(sorted []float64, q float64) *float64 {
	value := sorted[int(math.Ceil(q*float64(len(sorted))))-1]
	return &value
}

func (r *report) summary() {
	fmt.Printf("%s: cycles %d/%d, echo %d/%d (timeouts %d, mismatches %d), deleted %d/%d, cleanup unconfirmed %d, rate %.2f datagrams/s, stop %s\n",
		r.Profile, r.CyclesSuccess, r.CyclesStarted, r.EchoVerified, r.EchoSent, r.EchoTimeout,
		r.EchoMismatch, r.Deleted, r.Allocated, r.Unconfirmed, r.Rate, r.Stop)
}
