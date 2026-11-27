package client

import (
	"strings"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/standalone/proto"
)

// Channel carries an authorized request and its dedicated, authenticated
// signal. Info's request ID correlates transport reports with the broker.
type Channel struct {
	Signal holepunch.Signal

	info   proto.SessionInfo
	report func(proto.Transport) error
}

// Info returns an independent snapshot of the server's description.
func (c *Channel) Info() proto.SessionInfo { return c.info.Clone() }

// ReportTransport tells the server, over the host's registration link,
// the transport evidence observed on the punched path. It is
// telemetry: a failed report changes nothing about the session. Sessions
// opened with Open have no link to report on (ErrNoLink).
func (c *Channel) ReportTransport(state proto.TransportState, detail string) error {
	if c.report == nil {
		return ErrNoLink
	}
	if len(detail) > proto.MaxTextLen {
		detail = strings.ToValidUTF8(detail[:proto.MaxTextLen], "")
	}
	return c.report(proto.Transport{SessionID: c.info.SessionID, State: state, Detail: detail})
}
