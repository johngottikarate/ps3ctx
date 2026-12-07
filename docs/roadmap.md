# Roadmap

## Open gaps

None known. The gaps from the third run of case 5 (9/10) are closed: each thread's longest and final silence and last message in `threads`, one interval's syscall rates against the one before in `calls`, and a thread's own lines through `timeline` with part of its name and type `raw`. The fourth run of case 5 then scored 9.5/10 with no raw-log reads. Next: a new game, to find what Saints Row 2 and Split/Second did not exercise.

## Next steps

- **Live check (L1).** Run ps3ctx against a log while RPCS3 is still writing it.
- **More games.** Each new game so far exposed something Blitz never did. Keep blind-testing until a run needs no raw reads.
- **Stack dumps on official builds.** `stuck` needs symbols; official RPCS3 builds ship without a PDB, so silent hangs there can only be read from the log.
- **Other emulators.** The design (an event index with sources, a quiet-thread view, signatures, sealed blind tests) could serve as a reference for tools for other emulators.
