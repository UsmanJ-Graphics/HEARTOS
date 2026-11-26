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

Blocking send/receive and user-facing IPC syscalls are later steps.

The boot self-test checks empty/full behavior, FIFO ordering, payload integrity,
ring-index wraparound, and oversized-message rejection.
