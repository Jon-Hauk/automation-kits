# automation-kits

Self-contained diagnostic scripts that get **handed to someone else** to run.

That is the whole distinction from a toolbox like
[fieldkit](https://github.com/Jon-Hauk/fieldkit). An operator's toolbox assumes
the person running it is the one who was hired: sitting at the machine, with
the repo cloned, knowing what the output means. Everything here assumes the
opposite — the person running it is the client, on their own machine, with no
repo, no context, and no particular reason to trust the author yet.

That difference drives every rule below.

Each kit is one file plus a README. Download the file, read it, run it, send
back what it produces. There is nothing to install and nothing that phones
home.

## What belongs here

A kit earns its place if it solves a recurring troubleshooting problem and
the next case of the same shape would want it again. The kit compounds; the
individual job does not. If a script only ever made sense for one machine's
one problem, it belongs in working notes, not here.

## Rules for anything in this folder

These are not style preferences. Each one exists because the recipient is a
stranger who is entitled to be suspicious.

1. **One file, no dependencies.** No repo clone, no module import, no package
   install, no internet access. If it cannot be pasted into a folder and run,
   it does not work here.

2. **Readable end to end by the person running it.** Assume they will read it
   before trusting it, because the careful ones do — and the careful ones are
   the clients worth having. Comments explain *why*, in language aimed at them
   rather than at another developer.

3. **Windows PowerShell 5.1, ASCII only, no admin required.** 5.1 is what is
   actually present on a client machine. Requiring elevation turns a two-minute
   favour into a negotiation. Where a check genuinely needs admin, report that
   it was skipped and why, rather than failing.

4. **Say what the script does NOT do.** Every kit ends its output with an
   explicit list of what was not touched, not run, and not established. This is
   the single highest-trust element in any of these, and it costs nothing.

5. **Never overstate a guarantee.** "Read-only" is the obvious temptation and it
   is not deliverable under Windows — something as ordinary as a last-access
   timestamp update will make a liar of it. State the precise guarantee that is
   actually true, and name the exception. A caveat volunteered is worth more
   than a claim defended.

6. **Refuse rather than guess.** If the script cannot establish that a
   precondition holds, it stops and explains. It never proceeds on an
   assumption it could not verify.

7. **Labels describe observations, not history.** `VDL_ZERO` says what was
   measured. `NEVER_WRITTEN` claims to know what happened. The first can be
   wrong about the cause without being wrong; the second cannot, and a client
   can make an expensive decision on the strength of it.

8. **Run it before shipping it.** Against fixtures with known answers, on more
   than one filesystem. Every kit here has had real bugs that reading the code
   did not reveal.

## Kits

| Kit | Purpose | Status |
|---|---|---|
| [`copy-failure-triage/`](copy-failure-triage/) | Files show the right name and size after a failed copy, but will not open. Gathers the evidence that separates the possible causes. | tested, unused in the field |

## Status honesty

"Tested" means fixtures with known answers pass. It does not mean the kit has
been run outside those fixtures on a real machine. Kits that have been run
on real machines should say so, and say what broke.

## Licence

Apache-2.0. See [LICENSE](LICENSE).

Use them, fork them, adapt them. If one of these saves you an afternoon, that
is the entire point.
