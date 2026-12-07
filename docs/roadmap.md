# Roadmap

## Open gaps (from the third run of case 5, 9/10)

- **A thread's last raw lines.** `timeline` shows source lines with type `raw`, but no tool description says so; the session read the lines before the hang and main_thread's calls other than its per-frame one from the log.
- **One interval's full syscall counts.** The `usage` event summarises the change; the session still read three usage lists (before, at and after the hang) to see every call.
- **Each thread's longest silence.** To show the final silence is longer than any loading screen, the session timed main_thread's gaps itself (and missed the longest, 32 s at boot).

## Next steps

- **Live check (L1).** Run ps3ctx against a log while RPCS3 is still writing it.
- **More games.** Each new game so far exposed something Blitz never did. Keep blind-testing until a run needs no raw reads.
- **Stack dumps on official builds.** `stuck` needs symbols; official RPCS3 builds ship without a PDB, so silent hangs there can only be read from the log.
- **Other emulators.** The design (an event index with sources, a quiet-thread view, signatures, sealed blind tests) could serve as a reference for tools for other emulators.
