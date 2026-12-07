# Roadmap

## Open gaps

None known. The four gaps from the case 5 rerun are closed: `threads` (each thread's first and last line, and which threads still log after a time), complete `usage` lists outside the summary, audio and microphone settings in the header, and the `known_issues` line. Rerun case 5 to see whether a session now needs no raw-log reads.

## Next steps

- **Live check (L1).** Run ps3ctx against a log while RPCS3 is still writing it.
- **More games.** Each new game so far exposed something Blitz never did. Keep blind-testing until a run needs no raw reads.
- **Stack dumps on official builds.** `stuck` needs symbols; official RPCS3 builds ship without a PDB, so silent hangs there can only be read from the log.
- **Other emulators.** The design (an event index with sources, a quiet-thread view, signatures, sealed blind tests) could serve as a reference for tools for other emulators.
