# ps3ctx

ps3ctx turns what a PS3 game leaves behind in [RPCS3](https://github.com/RPCS3/rpcs3) into short answers with sources: the RPCS3 log, the decrypted EBOOT, freeze stack dumps and packet captures. It was built to find out why *Blitz: The League II* froze online, and it is now tested blind on other games. It runs as a command-line tool and as an MCP server, so an AI assistant (Claude Code, Codex) can ask it "why did it freeze?" instead of reading a 150,000-line log.

Every answer cites where it came from: an event's line in the log (`[line 110593]`), the EBOOT (`[elf]`), RPCS3's import table (`[nid]`) or a heuristic (`[heuristic]`). IP addresses and user names are masked.

> [!IMPORTANT]
> **ps3ctx is offline by default: it makes no network calls unless you turn them on.**
>
> Two features use the internet: `issues` (the MCP tool `known_issues`), which checks RPCS3's public bug tracker on GitHub for reports about your game and how old your RPCS3 build is, and `disc` (MCP `disc_files`), which downloads your disc's IRD file (its official file list) to tell a dump with missing files from a game looking for optional ones, to check the size of every disc file the game opened, and (with `--contents`) to compare your dump's files byte for byte with the disc's. Only the serial is sent; your files are read on your machine and never leave it. While they are off, they say `skipped: needs --online` (`issues` also gives you the links to search by hand). Everything else works offline.
>
> To turn it on, pick one:
>
> - **For one command:** add `--online`, for example `python -m ps3ctx issues --online`
> - **Always, on this computer:** run `python -m ps3ctx online on` once (`python -m ps3ctx online off` turns it off again)
> - **For an AI assistant (MCP):** add `"PS3CTX_ONLINE": "1"` to the server's `env` in your MCP config, as in [the MCP setup below](#using-it-from-an-ai-assistant-mcp)
>
> Run `python -m ps3ctx online` to see whether it is on and every address it can contact. When it is on, ps3ctx contacts only `api.github.com` (the game's title and serial, to search RPCS3's issues, and RPCS3's newest build), `github.com` (logs other players attached to those issues, and IRD files) and `flexby420.github.io` (the IRD database's list of discs). It never sends your files. Details are under [Network use](#network-use-off-unless-you-turn-it-on).

## What it reads

| Input | Commands | What you get |
|---|---|---|
| RPCS3 log | `log summary`, `timeline`, `quiet`, `threads`, `calls`, `search`, `issues`, `loops`, `rate`, `perf`, `files`, `mem`, `kernel` | The game, its serial and the settings in effect (audio and microphone too); where to check whether it is a known RPCS3 bug for that game; threads that went quiet, and each thread's first and last line, longest silence and last message; every syscall's rate around a hang; repeating loops; frame rate; CPU (with pinned cores) and RAM; files, movies and saves; memory faults traced to the mapping that held the address; RPCS3's own warnings and crash state; the syscalls that stopped at a hang and the ones that kept going; the game's own console messages; known problems recognised from the log alone; from a Kernel Explorer dump, what each PPU thread waits on, who holds it, and any deadlock among the game's locks |
| Decrypted EBOOT | `index`, `at`, `fn`, `xrefs`, `imports`, `strings`, `spu` | Functions, callers, string and global references (TOC- and `.bss`-aware), named imports, embedded SPU programs |
| Freeze stack dump (cdb) | `stuck`, `snap` | Host and guest threads classified (parked, lock wait, running), joined to the log and the EBOOT, matched against known freeze signatures |
| Packet capture | `net index`, `net summary`, `net gaps`, `net seq`, `net changes` | Flows, gaps, sequence counters and traffic changes, on the same clock as the log |

The log reader works from RPCS3's own logging, so it works for any game. Only the `match` labels in `signatures.json` and the patch notes in `patches.json` are about Blitz.

## Quick start

Python 3.10 or newer, on Windows, Linux or macOS. From the repo folder:

    python -m pip install .
    ps3ctx log summary "path\to\RPCS3.log"

That installs the `ps3ctx` command (and its one dependency, capstone). Without installing, `python -m ps3ctx` works the
same from the repo folder after `python -m pip install -r ps3ctx/requirements.txt`; the examples below use that form.

    python -m ps3ctx log summary "path\to\RPCS3.log"
    python -m ps3ctx quiet
    python -m ps3ctx timeline --from 6:00 --to 6:15

For an EBOOT (decrypted):

    python -m ps3ctx index EBOOT.elf
    python -m ps3ctx fn 0x52248c
    python -m ps3ctx xrefs "cellAudioPortOpen"

Caches live in `%LOCALAPPDATA%\ps3ctx`. Your files never leave the machine.

### Network use: off unless you turn it on

Out of the box ps3ctx makes no network calls. A command that needs the network says `skipped: needs --online` and, for `issues`, gives the links to search by hand. Three switches turn it on:

- `--online` on one command, for that run only: `ps3ctx issues --online`.
- `ps3ctx online on`, kept in `%APPDATA%\ps3ctx\config.json` (`ps3ctx online off` turns it off; `ps3ctx online` shows the state and lists every server below).
- The environment variable `PS3CTX_ONLINE=1`, the easy switch for an MCP server's launch settings (`"env": {"PS3CTX_ONLINE": "1"}`). `PS3CTX_ONLINE=0` turns it off and wins over the config file.
- One feature at a time: the variable and `ps3ctx online` also take `disc` (the IRD check) or `issues` (the known-issue lookup), or both as `disc,issues`. `PS3CTX_ONLINE=disc` keeps the known-issue lookup off and the disc check on.

Every server ps3ctx can contact when it is on:

| Server | Used by | What it sends and reads |
|---|---|---|
| `api.github.com` | `issues` (MCP `known_issues`) | Searches RPCS3's public issues for the game's title and serial from the log header, then reads the comments of the issues it found, and reads RPCS3's newest published build (its public release list) to say how far behind the log's build is. No token, nothing from your files. Answers are kept for a day. |
| `github.com` | `issues` (MCP `known_issues`), `disc` (MCP `disc_files`) | `issues`: downloads up to nine RPCS3 logs other players attached to those issues and keeps only their build and fatal-error lines (kept for good, since attachments do not change). `disc`: downloads the disc's IRD file from the public IRD database (FlexBy420/playstation_3_ird_database), by its serial (kept for good). |
| `flexby420.github.io` | `disc` (MCP `disc_files`) | Reads the IRD database's list of discs, to find the IRD files for the log's serial. Nothing is sent but the request. Kept for a day. |

All network code goes through `ps3ctx/online.py`, which checks the switches before every call.

## Using it from an AI assistant (MCP)

`python -m ps3ctx mcp` serves 28 tools over stdio with no extra dependencies. Each tool runs the matching CLI command and returns its text, 40 lines unless the call asks for more (up to 400). Start with `case_open` on a folder that holds the run's files (`RPCS3.log`, `EBOOT.elf`, a cdb stack dump, captures).

Installed with pip, the server is `ps3ctx mcp`: `{"mcpServers": {"ps3ctx": {"command": "ps3ctx", "args": ["mcp"]}}}`. From the repo folder without installing:

Claude Code (`.mcp.json`):

    {"mcpServers": {"ps3ctx": {"command": "python", "args": ["-m", "ps3ctx", "mcp"], "env": {"PYTHONPATH": "<repo folder>"}}}}

The same with the known-issues lookup turned on (the only part that uses the network):

    {"mcpServers": {"ps3ctx": {"command": "python", "args": ["-m", "ps3ctx", "mcp"], "env": {"PYTHONPATH": "<repo folder>", "PS3CTX_ONLINE": "1"}}}}

Codex (`config.toml`):

    [mcp_servers.ps3ctx]
    command = "python"
    args = ["-m", "ps3ctx", "mcp"]
    env = { PYTHONPATH = "<repo folder>" }

Add `PS3CTX_ONLINE = "1"` to that `env` to turn the known-issues lookup on.

## How it was tested

- **81 synthetic tests**: `python -m unittest discover -s ps3ctx/tests`.
- **76 real-file acceptance checks** on Blitz, Split/Second, Saints Row 2, Tales of Xillia, Prototype, Need for Speed: ProStreet, Armored Core 4, FIFA 15, Plants vs. Zombies: Garden Warfare and Fight Night Round 4 logs, an EBOOT, cdb dumps and captures: `python -m ps3ctx.tests.acceptance_local`. Only names, SHA-1s, counts and times are committed; the files stay on the machine that made them, so the checks skip what you do not have. Each new feature is checked by turning it off and watching its check fail.
- **Blind tests**: a fresh AI session gets only a case folder and the MCP server, and its diagnosis is graded against a key sealed before the run. Every raw-log read it needed became a feature. Eleven cases, thirty runs, 3 to 10 out of 10 (the 3 was the first run of case 8, a negative control whose cause, a missing game file, the tool could not yet tell from probes). Case 9, a new game (FIFA 15) whose run had nothing wrong, scored 10 on its first run; case 10, a new game (Plants vs. Zombies: Garden Warfare) that ran but needed PSN with RPCS3's network off, scored 9.5; case 11, a new game (Fight Night Round 4) that crashed in its own code while loading a fight, scored 9.5. Every case has since been rerun with the known-issue lookup off, so a run has to find the cause from the log: 7.5 to 10. See [blind testing](docs/blind-testing.md).

## Docs

- [Reference](docs/reference.md): every command, event type and option.
- [What it found](docs/case-studies.md): the Blitz freezes, Split/Second and Saints Row 2.
- [Blind testing](docs/blind-testing.md): the method and every run.
- [Acceptance checks](ps3ctx/tests/ACCEPTANCE.md): each real-file check and its result.
- [Roadmap](docs/roadmap.md): open gaps and next steps.
- [Build log](docs/build-log.md): how it was built, phase by phase.

## Privacy

Never commit logs, EBOOTs, dumps, captures, keys or account data: they hold game code and personal details. The `.gitignore` keeps the usual ones out. Local-only files in the cache folder: `roles.json` (names for IP addresses), `redact.txt` (literals to hide), `acceptance-paths.json` (where your test files are) and `snapshot-config.json`.

## Origin and credits

Built by **Jonny** with Claude (Anthropic) while getting *Blitz: The League II* to play online in RPCS3, first inside a private repo (moved here from its commit 02fddb0; the earlier history and pull requests stay there). It stands on RPCS3: its logs, its symbol names and its source. The offline checks for causes outside RPCS3's code (the `note` events) follow the ones RPCS3's support bot ([RPCS3/discord-bot](https://github.com/RPCS3/discord-bot), LGPL-2.1) points out in logs; they are written anew here, with no code copied.

## License

ps3ctx is free software under the GNU General Public License, version 2 only (GPL-2.0-only): see [LICENSE](LICENSE). Every source file says so in its first line. `ps3ctx/spu.py` is ported from RPCS3's SPU decoder (`SPUOpcodes.h`, `SPUDisAsm`), and RPCS3 is GPL-2.0-only too (`ps3ctx/RPCS3-LICENSE.txt`). `ps3ctx/nids.json` is generated by `ps3ctx/generate_nids.py` from RPCS3 revision ee50b804.
