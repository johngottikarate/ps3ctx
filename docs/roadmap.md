# Roadmap

## Open gaps

None known. The gaps from the third run of case 5 (9/10) are closed: each thread's longest and final silence and last message in `threads`, one interval's syscall rates against the one before in `calls`, and a thread's own lines through `timeline` with part of its name and type `raw`. Next: a fourth run of case 5, or a new game.

## Next steps

- **Live check (L1).** Run ps3ctx against a log while RPCS3 is still writing it.
- **More games.** Each new game so far exposed something Blitz never did. Keep blind-testing until a run needs no raw reads.
- **Stack dumps on official builds.** `stuck` needs symbols; official RPCS3 builds ship without a PDB, so silent hangs there can only be read from the log.
- **Other emulators.** The design (an event index with sources, a quiet-thread view, signatures, sealed blind tests) could serve as a reference for tools for other emulators.
