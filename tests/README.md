# Tests
Boot, memory, CPU, driver and kernel tests.

`make test-valve-manager` checks the policy decisions for safe reads,
confirmation-required launches and disk mutations, protected/recovery state
blocks, and always-blocked kernel/raw-hardware actions.

`make test-heart-ai` checks the deterministic fixed-point HeartAI inference
prototype with normal, high-load, memory-pressure, anomaly, and critical input
vectors, plus invalid input handling. It does not validate trained weights or
live hardware telemetry.

`make test-heart-ai-training` checks CSV validation, stratified splitting,
deterministic training, validation metrics, and export-header generation using
temporary synthetic fixtures. Those fixtures test the tooling only; they are
not a HeartAI training dataset.

`make test-telemetry-sample` checks the shell's pure CPU-sample helper
(`user/shell/cpu_sample.h`) on the host: snapshot validation, no-baseline /
no-new-samples / counter-reset / malformed results, floor rounding, and exact
arithmetic for counters near `UINT64_MAX` (cross-checked against 128-bit
integers). It does not run the shell, the kernel accounting, or the
`GET_TELEMETRY` syscall.

`make test-shell-path` checks shell identity validation, current-directory path
joining, absolute paths, `.`/`..` normalization, path-length rejection, Hrun
path/argument parsing, and Htree child-path construction on the host.

`make test-gui-transition` checks the desktop's 120 ms window-border transition
timing against elapsed PIT ticks and verifies clipped, non-overlapping border
geometry at screen edges and for small or degenerate windows. It tests the
transition state logic only. It does not exercise `desktop.c` (call sites, draw
order, or redraw), so the visual effect still needs QEMU verification.

`make test-filesystem` builds a host test, generates the disposable GPT/FAT32
image, then checks case-insensitive nested file reads, root and subdirectory
listings, VFS integration, validated multi-entry LFN reads, short-alias
fallback, guarded multi-cluster FAT32 rewrite/rollback/restore, guarded empty
root and nested 8.3/long-name file creation, generated alias lookup, case-insensitive
duplicate rejection, LFN listing/VFS reads and partial-write rollback, LFN
deletion by alias with entry cleanup/cache invalidation and rollback, guarded
LFN directory creation, generated alias path lookup, duplicate rejection and
rollback, directory creation and rollback
with nested child-file access, empty-directory deletion/refusal/rollback by LFN
name and alias,
guarded cross-directory LFN file rename, alias-based lookup, open-handle
refusal, and rollback,
full-directory file and subdirectory extension/rollback, empty multi-cluster
directory deletion and cluster reclamation, guarded multi-cluster file
deletion/rollback, FSInfo
hint invalidation, cluster reclamation after shrink/delete, and read-only VFS
write rejection and cache refresh. The fixture contains `HELLO.TXT`, `RWTEST.TXT`,
`DOCS/README.TXT`, and `DOCS/Long Notes File.txt`. The write test uses only the
disposable host image and restores its original fixture bytes.

`make test-fat32-copy` runs a focused guarded-copy test, including destination
collision refusal and cleanup after an injected data-write failure.

`make test-elf64` checks the restricted static ELF64 loader input format,
including valid load layouts and rejection of malformed or unsupported images.
`make test-elf64-disk` builds the sample application, places it in the FAT32
fixture, and confirms VFS can load it and the ELF parser accepts it.
