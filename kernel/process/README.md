# Process and scheduler foundation

The process subsystem defines a kernel thread control block and a fixed-capacity
FIFO ready queue. The queue accepts only `Ready` threads, rejects duplicate
entries, and clears queue links when a thread is removed. A startup self-test
checks empty behavior, FIFO ordering, capacity, duplicate rejection, and
re-queueing.

Kernel threads can be created with heap-backed stacks and cooperatively yield
through an x86_64 context switch. A boot-time test runs two threads and checks
their alternating execution order and stack cleanup. The same test exercises a
cooperative mutex, including contention, recursive-lock rejection, and
wrong-thread unlock rejection.

The scheduler is cooperative: it does not switch from the PIT interrupt, and
threads that do not yield can monopolize the CPU. The queue is single-core and
has no locking. The context-switch self-test currently runs on the UEFI path,
which provides the heap used for thread stacks. Preemptive scheduling and
interrupt-safe or SMP synchronization remain future work. The current mutex
waits by yielding, so its owner must remain runnable and must eventually unlock.
