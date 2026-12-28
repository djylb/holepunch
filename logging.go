package holepunch

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
)

// milestones are the progress stages logged at Info; the others are logged
// at Debug.
func milestone(stage protocol.EventName) bool {
	switch stage {
	case stageSummaryReceived, stageGoReceived, stageRoundEnd, stageConfirmed, stageHandoverDone:
		return true
	}
	return false
}

// logEnabled reports whether Options.Env.Logger would record level. The
// handler is the caller's code: it runs inside a recover boundary.
//
//holepunch:callback
func (rt *runtime) logEnabled(level slog.Level) (on bool) {
	if rt.opts.Env.Logger == nil {
		return false
	}
	if life.Safe("log", func() { on = rt.opts.Env.Logger.Enabled(rt.callerCtx, level) }) != nil {
		rt.cnt.callbackPanics.Add(1)
	}
	return on
}

// log records one message on Options.Env.Logger with the session's id and role
// once punch_start was read. Nothing it logs carries the token, the route
// or transport data. The handler runs inline on a library goroutine, inside
// a recover boundary; a panic in it is counted like a callback's.
//
//holepunch:callback
func (rt *runtime) log(level slog.Level, msg string, args ...any) {
	if !rt.logEnabled(level) {
		return
	}
	if sid, _ := rt.ctl.session(); sid != "" {
		args = append(args, "session_id", sid, "role", string(rt.role))
	}
	if life.Safe("log", func() { rt.opts.Env.Logger.Log(rt.callerCtx, level, msg, args...) }) != nil {
		rt.cnt.callbackPanics.Add(1)
	}
}

// logPhase is phaseTracker.onMove: the session's phase transitions, at
// Debug.
//
//holepunch:callback
func (rt *runtime) logPhase(from, to Phase, event protocol.EventName) {
	rt.log(slog.LevelDebug, "holepunch: phase", "from", string(from), "to", string(to), "event", event)
}

// logProgress logs one progress event: the milestones at Info, the rest at
// Debug.
//
//holepunch:callback
func (rt *runtime) logProgress(ev progressEvent) {
	level := slog.LevelDebug
	if milestone(ev.stage) {
		level = slog.LevelInfo
	}
	if !rt.logEnabled(level) {
		return
	}
	args := []any{"stage", ev.stage, "status", string(ev.status)}
	if ev.round > 0 {
		args = append(args, "round", int(ev.round))
	}
	if ev.family != "" {
		args = append(args, "family", string(ev.family))
	}
	if ev.detail != "" {
		args = append(args, "detail", ev.detail)
	}
	if ev.remote.IsValid() {
		args = append(args, "remote", ev.remote.String())
	}
	rt.log(level, "holepunch: progress", args...)
}

// logRoundPlan logs this side's plan of a round at Debug: per family its
// role, send delay and stages (kind@ms, low-TTL hop, repeats and targets or
// ports), the evidence for what the side sent when.
//
//holepunch:callback
func (rt *runtime) logRoundPlan(rp protocol.RoundPlan, delay time.Duration) {
	if !rt.logEnabled(slog.LevelDebug) {
		return
	}
	args := []any{"round", int(rp.Round), "variant", rp.Variant, "go_delay", delay}
	for _, side := range rp.Sides {
		var b []byte
		b = fmt.Appendf(b, "%s delay=%dms", side.Role, side.SendDelayMs)
		for _, st := range side.Stages {
			b = fmt.Appendf(b, " %s@%d", st.Kind, st.AtMs)
			if st.TTL > 0 {
				b = fmt.Appendf(b, "/ttl%d", st.TTL)
			}
			switch {
			case len(st.Targets) > 0:
				b = fmt.Appendf(b, "x%d%v", max(st.Repeats, 1), st.Targets)
			case st.Span > 0:
				b = fmt.Appendf(b, "[%v:%d span %d]", st.IP, st.Anchor, st.Span)
			case st.Count > 0:
				b = fmt.Appendf(b, "[%v count %d]", st.IP, st.Count)
			}
		}
		args = append(args, string(side.Family), string(b))
	}
	rt.log(slog.LevelDebug, "holepunch: round plan", args...)
}

// logFailure keeps expected probe failures during retries out of Warn.
//
//holepunch:callback
func (rt *runtime) logFailure(e *Error) {
	args := []any{"reason", string(e.Reason), "phase", string(e.Phase)}
	if e.Detail != "" {
		args = append(args, "detail", e.Detail)
	}
	if e.Round > 0 {
		args = append(args, "round", e.Round)
	}
	if e.AbortedBy != "" {
		args = append(args, "aborted_by", string(e.AbortedBy))
	}
	if e.Advice != "" {
		args = append(args, "advice", string(e.Advice))
	}
	if e.RetryAfter > 0 {
		args = append(args, "retry_after", e.RetryAfter)
	}
	if e.Err != nil {
		args = append(args, "err", e.Err.Error())
	}
	level := slog.LevelWarn
	if rt.opts.Mode == protocol.ModeBackground || e.Reason == protocol.ReasonProbeTimeout || e.Reason == protocol.ReasonUDPBlocked {
		level = slog.LevelDebug
	}
	rt.log(level, "holepunch: session failed", args...)
}

// logDone logs a Punch that connected: the primary path at Info.
//
//holepunch:callback
func (rt *runtime) logDone(s *Session) {
	r := s.result
	rt.log(slog.LevelInfo, "holepunch: session done", "family", string(r.Path.Family), "kind", string(r.Path.Kind),
		"local", r.Path.LocalAddr.String(), "remote", r.Path.RemoteAddr.String(), "rtt", r.Path.RTT,
		"extra_paths", len(r.ExtraPaths), "rounds", r.Rounds, "variant", r.Variant, "total", r.Timing.Total)
}

// logStart logs the accepted punch_start.
//
//holepunch:callback
func (rt *runtime) logStart(m protocol.PunchStart) {
	level := slog.LevelInfo
	if m.Mode == protocol.ModeBackground {
		level = slog.LevelDebug
	}
	rt.log(level, "holepunch: session started", "observers", len(m.Probe.Observers), "stun", len(m.Probe.STUN),
		"mode", string(m.Mode))
}
