package stun

// DefaultServers returns public STUN servers, as host:port: operators on
// several continents and networks, so that a client anywhere reaches some
// of them — the first ones are global anycast services, then servers
// reachable from mainland China, where the global ones may be blocked, and
// servers in Europe, Africa and North America. A client that asks several
// at once and takes the first answer loses nothing to one that is blocked
// or far away. Each call returns a new slice.
//
// For holepunch, natprobe.ResolveSTUN turns them into the addresses of
// protocol.ProbeSpec.STUN.
func DefaultServers() []string {
	return []string{
		"stun.cloudflare.com:3478",      // global anycast
		"stun.miwifi.com:3478",          // mainland China
		"stun.l.google.com:19302",       // global
		"stun.hitv.com:3478",            // mainland China
		"stun.nextcloud.com:3478",       // Europe
		"stun.syrex.co.za:3478",         // South Africa
		"stun.fbsbx.com:3478",           // global
		"stun.voip.blackberry.com:3478", // North America
		"stun1.l.google.com:19302",      // global
		"stun.t-online.de:3478",         // Europe
	}
}

// DefaultTCPServers returns public servers, as host:port, that answer STUN
// over TCP and leave the connection open for further queries: the first two
// for as long as they were watched (150 s), the others until about 60 s
// after the last query. A server of DefaultServers need not be here: most of
// them do not answer over TCP or hang up after a few seconds. Each call
// returns a new slice.
//
// The list was checked on 2026-12-22 from one host over IPv4 with a single
// Binding Request to each server on a new TCP connection: a Binding Success
// Response with the request's transaction ID and a mapped address had to
// come back. The connection was then left idle until the server closed it.
// The operators promise nothing: expect servers to disappear, name several
// and prefer one of your own (ServerConfig.ServeTCP).
func DefaultTCPServers() []string {
	return []string{
		"turn.cloudflare.com:3478",
		"turn.cloud-rtc.com:80",
		"global.turn.twilio.com:3478",
		"fwa.lifesizecloud.com:3478",
		"stun.hot-chilli.net:3478",
		"stun.antisip.com:3478",
		"stun.radiojar.com:3478",
	}
}
