// Package controlwire carries holepunch control frames over a reliable,
// encrypted and authenticated signal.
//
// # Frames
//
// A frame is an 8-byte header — 'h' 'p', major version 1, type, payload
// length as a big-endian uint32 — followed by the payload (a JSON object,
// decoded by package protocol). The twelve version-1 types, their payload
// caps, the side that sends each one and its write priority come from the
// type table of internal/wiretype, which package protocol shares. A header
// is validated before its
// payload is read or allocated: an oversized frame costs eight bytes of
// reading and no allocation.
//
// # Concurrency model
//
// A Conn owns exactly two goroutines, both started with life.Group.Go:
//
//   - ctl-read receives exactly one message at a time. Accepted frames go to Intercept and then to a bounded
//     inbox for ReadFrame. Reserved types and types sent in the wrong
//     direction are read (up to 4 KiB), dropped and counted; the 17th is a
//     protocol violation, as is the 513th frame of a link.
//   - ctl-write writes the connection: one frame at a time from four bounded
//     priority queues (P0 pong; P1 ping and reliable frames; P2 punch_assist, full
//     refuses; P3 punch_progress, full evicts the oldest), each frame under its
//     own write deadline (2 s for a client). Send, SendCoalesced and SendFunc
//     never block on the network; WriteFrame and Flush wait with a bound.
//
// A write that fails, times out or panics fails the write side: the stream
// may hold part of a frame, so nothing more is written, queued frames are
// dropped and every waiter is woken. Done and Err report the first failure of
// either direction.
//
// # Ownership
//
// A Conn owns its Signal. Close stops the write queues, cancels both workers,
// closes the signal and waits for both workers to return. A stream adapter
// reads the fixed header and checks the payload bound before allocation. Other
// adapters preserve message boundaries and must bound their own incoming data.
package controlwire
