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
activates the next thread's root and points TSS.RSP0 at its separate privilege
stack before switching contexts. Each thread keeps a normal kernel execution
stack as well, so a ring-3 interrupt cannot overwrite suspended kernel frames.
A startup test switches between two cloned roots and checks both the active
root and TSS stack. This is groundwork for user processes;
scheduled ring-3 execution is still a follow-up. Startup tests cover context
switching, address-space/TSS switching, blocking, runtime creation/reaping,
join, and timer preemption on the UEFI path, which provides the heap for thread
stacks. The UEFI startup checks also run the ring-3 syscall test as a scheduled
kernel thread in its own cloned address space. This verifies scheduled user-mode
entry and return, but does not yet provide a general user-process API or ELF
loader. SMP scheduling and ISR mutex use remain unsupported. The mutex waits by
yielding, so its owner must remain runnable and eventually unlock.

`process.hpp` and `process.cpp` add a fixed process table. Each process has one
joinable kernel thread, a PID, a parent PID, an address-space root, state, and
exit code. Creating a process clones the current kernel mappings; the scheduler
runs its thread under that root, and the parent destroys the root after wait
joins the process. Children can be waited on only by their recorded parent.
Generic kernel threads belong to the system process (PID 0). Process entries
still execute in ring 0; user-mode process startup and loading executable images
remain future work.
