/* Windows backend: SPECIFICATION ONLY, not implemented.
 * This file is not compiled or tested on the Linux VM and
 * must not be presented as working Windows support.
 *
 * Contract to implement (see net.h) with IOCP:
 * - net_loop owns a completion port (CreateIoCompletionPort)
 *   plus a wakeup via PostQueuedCompletionStatus with a
 *   reserved completion key.
 * - IOCP is completion-based, not readiness-based: the
 *   backend must emulate level-triggered readiness by
 *   posting overlapped WSARecv with a zero/small buffer
 *   per socket and re-posting until WSAEWOULDBLOCK, or by
 *   owning per-connection receive buffers inside the
 *   backend. That design choice is the main open question
 *   and needs a Windows machine to measure.
 * - Sockets are SOCKET handles, not int fds: net.h would
 *   need a handle typedef before this can compile as-is.
 * - net_set_nonblocking maps to ioctlsocket(FIONBIO) +
 *   TCP_NODELAY.
 * - SO_REUSEPORT does not exist; multiple net threads
 *   share one listen socket associated with one port, or
 *   AcceptEx posts per loop.
 */
#error "net_windows.c is a specification, IOCP backend not implemented"
