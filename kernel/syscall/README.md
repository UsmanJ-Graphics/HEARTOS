# Initial syscall ABI

HeartOS currently uses the DPL3 `int 0x80` gate for its first x86-64 syscall
interface. User code puts the syscall number in `RAX`; arguments use `RDI`,
`RSI`, `RDX`, `R10`, `R8`, and `R9`; the result is returned in `RAX`.

The first public call is `GET_TICKS` (number `0`), which returns the PIT tick
count. Unknown numbers return `-38` (`ENOSYS`). The ring-3 boot self-test also
uses a private completion number to leave its test routine; that number is not
part of the user ABI.

This is only the ABI and one scalar service. Pointer arguments, user-memory
validation, process exit, file operations, and a user program launcher are not
implemented yet.
