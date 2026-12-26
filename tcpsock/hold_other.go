//go:build !linux && !darwin

package tcpsock

import (
	"context"
	"net"
)

func (*binding) hold() error { return nil }

func (b *binding) listen(ctx context.Context) (net.Listener, error) {
	return b.listenTCP(ctx)
}
