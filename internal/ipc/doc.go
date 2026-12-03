// Package ipc is the agent's client for the executor's agent socket
// (executor-ipc.md). The agent is unprivileged; it never imports executor
// packages and never listens on a socket.
//
// Every request opens one connection, sends one frame and reads one reply
// (R7, R11). Before a byte is written the client checks the socket
// directory and the socket file without following links and connects
// through the checked directory descriptor (R5 (a)–(c)); the peer must then
// be uid 0 by SO_PEERCRED (R5 (d)). A reply is used only after its header
// passes the reply rules of §4.1 and its payload passes the shared strict
// decoder and the field rules of §4.5 (R15). When the executor binding
// file is present, a signed reply whose key_id is not the SHA-256 of the
// bound public key is treated as no reply (R5a). The agent never verifies
// result signatures itself: the control plane does (R40), so the client
// hands every signed container on as the exact bytes it received (R38).
//
// Any failure of these steps is "executor unavailable" (R6, R46). Status
// bodies, trust-document results and refusals are never treated as
// authority: Monitor only records whether the last STATUS succeeded.
//
// Only the M2 request set is spoken: STATUS, EXECUTE and INSTALL_MANIFEST
// (R8, R47).
package ipc
