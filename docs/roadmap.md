# Roadmap

## Open gaps (from the case 5 rerun)

- **Per-thread activity view.** Each thread's first and last line, and which threads still log after a given time. The session grepped for this.
- **Full `usage` lists.** The `usage` event shows the top calls that stopped, fell or kept their pace; the session wanted the whole list.
- **Audio and microphone settings in the header.** Needed to rule a headset loop in or out.
- **Point to the game's known issues.** Two runs in a row did not call Saints Row 2's hang an RPCS3 bug. A generic hint (check the game's RPCS3 wiki page and issue tracker, try a newer build) would help for any game.

## Next steps

- **Live check (L1).** Run ps3ctx against a log while RPCS3 is still writing it.
- **More games.** Each new game so far exposed something Blitz never did. Keep blind-testing until a run needs no raw reads.
- **Stack dumps on official builds.** `stuck` needs symbols; official RPCS3 builds ship without a PDB, so silent hangs there can only be read from the log.
- **Other emulators.** The design (an event index with sources, a quiet-thread view, signatures, sealed blind tests) could serve as a reference for tools for other emulators.
