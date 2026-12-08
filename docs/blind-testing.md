# Blind testing

Unit tests show the code does what it was written to do. Blind tests show whether it answers the real question: can an AI assistant that knows nothing about the case find out why the game froze, using only ps3ctx?

## Method

1. **Seal a key first.** Before the run, write down what a correct diagnosis must contain (the findings) and what would be wrong (red flags), and record the key file's SHA-256. Keys stay local, so later sessions cannot read them.
2. **Fresh session, case folder only.** A new Claude Code session starts in a folder holding only the case's files (a log, sometimes an EBOOT or a stack dump) with the ps3ctx MCP server, which uses its own cache folder. Notes and caches from earlier runs are moved aside before a rerun.
3. **Same prompt every time:** find out why the game froze and what to do about it, and cite where each fact came from.
4. **Grade against the key.** Points for each finding, half points off for wrong or missing advice, and one point for method: every fact from the tools, no raw-log reads. Red flags are recorded whether or not they cost points.
5. **Every raw-log read is a gap.** If the session had to grep the log, ps3ctx did not show something it needed. That gap becomes a feature, checked on the real file, and the case is run again.

## Runs

| Case | Game and failure | Inputs | Scores | What it exposed → what was built |
|---|---|---|---|---|
| 1 | Blitz, cellAudio deadlock | log and stack dump | 10 | nothing |
| 2 | Blitz, same freeze | log only | 7, then about 8.5 | no link from log-only symptoms to the deadlock → audio-loop label; RAM read from raw `PERF:` lines → `perf` and `ram-high` |
| 3 | Blitz, long-session hang | log only | 6.5, then 9 | `xrefs` missed `.bss` globals and reads after `mflr`; no label for a GPU drain without a device loss; patches unexplained → all three fixed; what the game was doing → `files` |
| 4 | Split/Second, RPCS3 issue 19793 | log only | 9, 9, 9 | RPCS3's warnings, freeze notice and map/unmap addresses → `mem`, `frozen`, `warn`; game, settings and crash state → header and `context`; line numbers → `[line N]` on every event |
| 5 | Saints Row 2, RPCS3 issue 19586 | log only | 8.5, 8, 9, then 9.5 | false zero frames, syscall mix at the hang, the game's console, pinned cores → unknown frames, `usage`, `tty`, per-core `perf`; per-thread lines, full call lists, audio settings, not calling it a known bug → `threads`, full `usage` lists, audio and microphone settings, `known_issues`; a thread's own lines, one interval's call counts, thread silences → raw lines by part of a thread name, `calls`, silences in `threads` |
| 6 | Tales of Xillia, RPCS3 issue 12465 | log only | 9, 8.5, 8, then 10 | free-text search of the log, a call's rate before the first usage list, the controller setup → `search`, first-list totals in `calls`, `Pads`; then a thread by its id, the end of long lines, SPU compiler messages read as running code → thread ids, middle cuts, marked recompiler notes; the known issue unread → `issues` / `known_issues` |

Sixteen runs over six cases. Case 4's reruns kept the same score but moved every fact from raw reads to the tools. Case 5's rerun scored half a point lower: it used the new events, but kept the headset loop as a possible contributor and, like the first run, did not call it an RPCS3 bug for that game. The third run, with `threads`, full lists and `known_issues`, found all five findings for 9/10: it put the game's known-issue search first and set the headset aside. It lost the method point for five raw-log reads, down from about 15 and 8. The fourth run, with thread silences and `calls`, read the raw log not once: every fact came from the tools, for 9.5/10. It lost half a point for advising to stop the headset loop and retest, though it said the loop was not the trigger. Case 6, a new game (endless loading after the first logo is skipped), found all five findings for 7/7: the loader stopping at 0:44.85 while the game kept drawing 60 frames a second, and the 5 million yields a second as the engine's normal busy-wait, not the hang. It lost the method point for three raw-log reads: a keyword search, the controller lines and the usage lists after the hang. The rerun used `log_search` and the first list's totals, and read the raw log once, for 8.5/10: a thread filter by id found nothing, and the trophy error's end was cut off. It also took the SPU recompiler's notes on a new task (`GETLLAR pattern`, `SPU block is a loop`) as a lead and advised trying SPU settings, which cost half a point. The third run read the raw log not once, but scored 8/10 on its reading: it took the file reads stopping at 0:44.85 for a finished load and said RPCS3 had not frozen, with the game perhaps waiting for input, and advised pressing START before checking the known issues. The log alone cannot tell a stalled load from a game idling on a screen; the known RPCS3 issue can, and no run could read it, because the tools only name the issue search. With `known_issues`, the fourth run scored 10/10 with no raw-log reads: it matched the stop at 0:44.85, where the first logo would start, to open issue #12465, said the log cannot show the input, and advised not touching the controller until the title screen.

## What the scores do not show

- Each case is one log from one PC. Three of the six cases are games other than Blitz, and only Blitz has labels and patch notes.
- The grader built the tool. Keys are sealed first to keep that honest, but they are still one person's view of a correct answer.
- Score changes between runs of the same case are partly session-to-session variation.
