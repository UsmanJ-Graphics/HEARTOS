# Kernel IPC foundation

`MessageQueue` is a fixed-capacity, nonblocking FIFO for small kernel messages.
It stores up to eight messages, each with a 32-byte payload, sender ID, and
message type. `try_send` rejects a full queue and payloads larger than the
fixed payload area. `try_receive` rejects an empty queue or a null output.

The queue does not allocate memory and does not provide locking or blocking
waits. The process layer wraps queue access with interrupt masking on this
single-core kernel. `Process::send_message` targets a process ID and stamps the
sender from the current process; `Process::receive_message` reads the current
process's mailbox. Both operations are nonblocking. Kernel callers running as
process ID zero can send messages but do not have a process mailbox.

The initial ring-3 syscall ABI is defined in `include/heartos_syscall.h`:

- `SEND_MESSAGE` (5): recipient process ID in RDI, pointer to a
  `HeartOSIPCMessage` in RSI.
- `RECEIVE_MESSAGE` (6): writable pointer to a `HeartOSIPCMessage` in RDI.

Both return zero on success. Send returns `-EFAULT` for an invalid message
pointer, `-EINVAL` for an invalid destination or payload size, `-ESRCH` for an
unknown process, and `-EAGAIN` when its mailbox is full. Receive returns
`-EFAULT` for an invalid output buffer and `-EAGAIN` when there is no current
process mailbox or no queued message. These syscalls do not block.

Boot self-tests check empty/full behavior, FIFO ordering, payload integrity,
ring-index wraparound, oversized-message rejection, user-pointer validation,
and two simultaneously live ring-3 processes using separate address spaces to
send a request and reply through their mailboxes.
