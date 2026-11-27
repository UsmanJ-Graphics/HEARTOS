# Tests
Boot, memory, CPU, driver and kernel tests.

`make test-filesystem` builds a host test, generates the disposable GPT/FAT32
image, then checks case-insensitive nested file reads, root and subdirectory
listings, VFS integration, validated multi-entry LFN reads, short-alias
fallback, guarded variable-size one-sector overwrite and restore, and read-only VFS
write rejection and cache refresh. The fixture contains `HELLO.TXT`, `RWTEST.TXT`,
`DOCS/README.TXT`, and `DOCS/Long Notes File.txt`. The write test uses only the
disposable host image and restores its original fixture bytes.
