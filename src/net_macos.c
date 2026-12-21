/* macOS/BSD backend: SPECIFICATION ONLY, not implemented.
 * This file is not compiled or tested on the Linux VM and
 * must not be presented as working macOS support.
 *
 * Contract to implement (see net.h) with kqueue:
 * - net_loop owns a kqueue fd; net_add registers
 *   EVFILT_READ (and EVFILT_WRITE when want_write) with
 *   udata = connection pointer. Level-triggered by
 *   default, matching net.h directly.
 * - net_wake via EVFILT_USER with NOTE_TRIGGER, or a
 *   self-pipe registered for read.
 * - net_wait wraps kevent() with a timespec timeout and
 *   translates EV_EOF/EV_ERROR to NET_ERROR|NET_READABLE.
 * - SO_REUSEPORT exists on macOS/BSD, so per-net-thread
 *   listen sockets work like Linux.
 * - net_set_nonblocking: fcntl O_NONBLOCK + TCP_NODELAY,
 *   same as Linux.
 * This backend is expected to be a near-mechanical port
 * of net_linux.c once a Mac is available to test on.
 */
#error "net_macos.c is a specification, kqueue backend not implemented"
