# Initial syscall ABI

HeartOS currently uses the DPL3 `int 0x80` gate for its first x86-64 syscall
interface. User code puts the syscall number in `RAX`; arguments use `RDI`,
`RSI`, `RDX`, `R10`, `R8`, and `R9`; the result is returned in `RAX`.

`GET_TICKS` (number `0`) returns the PIT tick count. `WRITE` (number `1`)
writes up to 256 bytes from a validated user-readable buffer to the serial
console; its pointer is in `RDI`, byte count in `RSI`, and result in `RAX`.
Unknown numbers return `-38` (`ENOSYS`). Invalid buffers return `-14`
(`EFAULT`) and oversized writes return `-22` (`EINVAL`). The ring-3 boot
self-test also uses a private completion number to leave its test routine;
that number is not part of the user ABI.

This is an initial ABI with one scalar service and a bounded serial write.
General file operations, process exit, and a user program launcher are not
implemented yet.
