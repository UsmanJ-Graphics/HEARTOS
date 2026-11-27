# Tests
Boot, memory, CPU, driver and kernel tests.

`make test-filesystem` builds a host test, generates the disposable GPT/FAT32
image, then checks case-insensitive nested file reads, root and subdirectory
listings, VFS integration, validated multi-entry LFN reads, short-alias
fallback, and read-only write rejection. The fixture contains `HELLO.TXT`,
`DOCS/README.TXT`, and `DOCS/Long Notes File.txt`.
