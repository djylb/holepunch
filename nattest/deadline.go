package nattest

import (
	"errors"
	"time"

	"github.com/djylb/holepunch/internal/deadline"
	"github.com/djylb/holepunch/internal/life"
)

// setDeadline contains panics from the simulated network's clock.
func (n *Network) setDeadline(d *deadline.Signal, t time.Time) error {
	return life.Safe("deadline.set", func() { d.Set(n.clock, t) })
}

func stopDeadlines(rd, wd *deadline.Signal) error {
	return errors.Join(life.Safe("deadline.stop", rd.Stop), life.Safe("deadline.stop", wd.Stop))
}
