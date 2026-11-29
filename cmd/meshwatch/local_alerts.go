package main

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"meshwatch/internal/notify"
	"meshwatch/internal/probes"
)

const (
	defaultLocalAlertCooldown = 3 * time.Minute
	localAlertSendTimeout     = 25 * time.Second
)

// localAlertDispatcher dispatches outbound notifications (ntfy / photon_imessage)
// when local monitoring probes transition into failure or recover, with per-probe
// per-state cooldown protection against flapping oscillation.
type localAlertDispatcher struct {
	nodeName  string
	pubKeyHex string
	notifier  notify.Notifier
	logger    *slog.Logger
	cooldown  time.Duration
	now       func() time.Time

	mu       sync.Mutex
	lastSent map[string]time.Time
}

func newLocalAlertDispatcher(
	nodeName string,
	pubKeyHex string,
	notifier notify.Notifier,
	logger *slog.Logger,
	cooldown time.Duration,
) *localAlertDispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	return &localAlertDispatcher{
		nodeName:  nodeName,
		pubKeyHex: pubKeyHex,
		notifier:  notifier,
		logger:    logger,
		cooldown:  cooldown,
		now:       time.Now,
		lastSent:  make(map[string]time.Time),
	}
}

func (d *localAlertDispatcher) HandleStateChange(
	ctx context.Context,
	prev probes.ProbeResult,
	existed bool,
	curr probes.ProbeResult,
) {
	if d == nil || d.notifier == nil {
		return
	}

	var (
		state  notify.AlertState
		reason string
	)
	switch {
	case !curr.OK && (!existed || prev.OK):
		state = notify.StateDown
		reason = "local_probe_failed:" + curr.ID
	case curr.OK && existed && !prev.OK:
		state = notify.StateResolved
		reason = "local_probe_recovered:" + curr.ID
	default:
		return
	}

	nowFn := d.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	key := curr.ID + "|" + string(state)

	d.mu.Lock()
	if d.cooldown > 0 {
		if prevSent, ok := d.lastSent[key]; ok && now.Sub(prevSent) < d.cooldown {
			d.mu.Unlock()
			d.logger.Debug("suppressing flapping local probe alert within cooldown",
				"probe_id", curr.ID,
				"state", state,
				"cooldown", d.cooldown,
			)
			return
		}
	}
	d.lastSent[key] = now
	d.mu.Unlock()

	summary := curr.Summary
	if summary == "" {
		if state == notify.StateDown {
			summary = "Local probe check failed"
		} else {
			summary = "Local probe check OK"
		}
	}

	bucket := (now.Unix() / 60) * 60
	incidentID := fmt.Sprintf("local:%s:%s:%d", d.pubKeyHex, curr.ID, bucket)
	if state == notify.StateResolved {
		incidentID = fmt.Sprintf("local-resolved:%s:%s:%d", d.pubKeyHex, curr.ID, bucket)
	}

	alert := notify.Alert{
		IncidentID:   incidentID,
		State:        state,
		NodeName:     d.nodeName,
		TargetPubKey: d.pubKeyHex,
		ProbeID:      curr.ID,
		Reason:       reason,
		Summary:      summary,
		Timestamp:    now,
		ReportedBy:   d.nodeName,
	}

	sendCtx, cancel := context.WithTimeout(ctx, localAlertSendTimeout)
	defer cancel()

	if err := d.notifier.Send(sendCtx, alert); err != nil {
		d.mu.Lock()
		if recorded, ok := d.lastSent[key]; ok && recorded.Equal(now) {
			delete(d.lastSent, key)
		}
		d.mu.Unlock()
		d.logger.Error("failed to send local probe alert",
			"probe_id", curr.ID,
			"state", state,
			"incident_id", incidentID,
			"err", err,
		)
		return
	}

	d.logger.Info("local probe alert sent",
		"probe_id", curr.ID,
		"state", state,
		"incident_id", incidentID,
		"summary", summary,
	)
}
