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

While the scheduler is running, IRQ0 requests a round-robin switch after three
PIT ticks. The scheduler protects its queue updates by disabling interrupts on
the current CPU. On UEFI, the command shell now runs as a kernel thread; BIOS
still runs the shell directly. The scheduler accepts a prepared thread batch
before starting. A running kernel thread can create another kernel thread;
completed detached thread stacks are reclaimed on a later creation request.
Joinable threads return an ID, retain an exit code, and can be waited on once by
another kernel thread; they keep their TCB until joined, while detached threads
are reclaimed automatically. A keyboard interrupt only wakes general-purpose
waiters, not a thread blocked on a join. Threads can block and be woken by an
interrupt; the shell uses this to sleep while its keyboard queue is empty.
Threads can also be created with an existing address-space root; the scheduler
activates the next thread's root before switching stacks. A startup test
switches between two cloned roots and checks that kernel mappings and thread
state remain usable. This is groundwork for user processes; ring-3 threads and
per-thread privilege stacks are not part of this change. Startup tests cover
context switching, address-space switching, blocking, runtime creation/reaping,
join, and timer preemption on the UEFI path, which provides the heap for thread
stacks. SMP scheduling and ISR mutex use remain unsupported. The mutex waits by
yielding, so its owner must remain runnable and eventually unlock.

`process.hpp` and `process.cpp` add a fixed process table. Each process has one
joinable kernel thread, a PID, a parent PID, state, and exit code. Children can
be waited on only by their recorded parent. Generic kernel threads belong to
the system process (PID 0). This is kernel-only process management: processes
still execute in ring 0 and share the current address space until user mode and
per-process page tables are implemented.
