# copy-failure-triage

**Problem it addresses:** a copy or backup to another drive appeared to
succeed. The destination shows the expected files, with the right names and the
right sizes. They will not open. The source is gone.

That symptom has several distinct causes with very different prospects, and
guessing between them is where people waste money — either paying for recovery
that cannot work, or abandoning data that was recoverable.

## What it collects

| Signal | Why it matters |
|---|---|
| **Valid Data Length** (`fsutil file queryValidData`) | The strongest thing available. NTFS tracks, per file, how far into it data has ever been written; reads past that return zeros without consulting the disk. A file sized 4 MB reporting VDL 0 has had nothing written into it that the filesystem knows about. NTFS only. |
| Allocated ranges (`fsutil file queryAllocRanges`) | Whether the space backing the file is contiguous, holed, or absent. |
| Head / middle / tail bytes | 4 KB from each of three regions per sampled file: zero fraction, 0xFF fraction, and magic-number match against the extension. |
| Control folder comparison | Files on the *same drive* known to still open. Separates "this drive is faulty" from "this one copy went wrong" — the most useful distinction available, and free. |
| Volume, filesystem, free space | Free space bounds how much older deleted content could still be physically present. |
| Timestamp clustering | A narrow write-time range across every file is consistent with one copy event rather than damage accumulated over time. |

The valid-data-length check is metadata only, roughly 10 ms per file, so it
runs across the whole population rather than the sample. That section of the
report is a count, not an extrapolation — which matters, because a dozen files
cannot characterise tens of thousands and the report says so.

## Usage

```powershell
.\Get-CopyFailureTriage.ps1 -Path 'E:\Affected' -ControlPath 'E:\OlderGoodFiles'
```

`-OutputPath` defaults to the Desktop and **must be on a different volume** than
the drive being examined. `-SampleCount` (default 12) sets the deep byte
inspection; `-PopulationScanLimit` (default 5000) caps the metadata scan.

## Safety properties

- Never opens a file for writing. Never writes to the examined volume. Never
  consumes free space there — the thing that actually matters, since free space
  is where anything still recoverable lives.
- Runs no chkdsk, no repair utility, no recovery software. No network access.
- **Refuses** if the report would land on the volume under examination, tested
  by volume GUID rather than drive letter. A letter can be a `subst` mapping, a
  mount point or a virtual volume; two letters can be one disk.
- **Refuses** if volume identity cannot be resolved at all, rather than
  assuming. Unresolvable usually means an indirection it cannot see through.
- **Refuses** the system drive without `-Force`.
- Detects whether NTFS last-access updates are enabled and tells the reader
  plainly that Windows may therefore have touched a last-accessed timestamp on
  files it read — metadata only, no content change, no free space consumed.

It is deliberately **not** described as "read-only". That word promises more
than any script running under Windows can deliver.

## Testing

Nine fixtures with known answers (all-zero; sparse with VDL 0; valid JPEG
header with empty body; PNG content named `.docx`; intact ZIP; unknown
extension; random bytes named `.jpg`; zero-length; all-0xFF), plus two control
files. Exercised on both NTFS and exFAT, and against a volume where
`Get-Volume` returns nothing.

Bugs that testing found and reading the code did not:

- `fsutil file queryallocatedranges` does not exist. It is `queryAllocRanges`,
  and it requires `offset=` and `length=`. The wrong form failed silently on
  every file.
- A file with a valid header and an empty body was classified `ALL_ZERO`. A
  20-byte magic number is 0.5% of a 4 KB sample, so the zero-ratio test fired
  before the signature test and discarded the header — which is precisely the
  distinction between "never written" and "written then cut short". The
  signature test now runs first.
- The "different drive" guard compared drive letters, and the test suite was
  using `subst` onto the same disk. The guard passed. It was wrong, and the
  test that should have caught it was the thing hiding it.
- With `Get-Volume` returning nothing, the report lost filesystem type, size
  and free space entirely, and would have skipped the population scan on a
  genuine NTFS drive. Falls back to `DriveInfo`.
- `fsutil` left a non-zero exit code behind on non-NTFS volumes, so a
  successful run reported failure.

## Limits worth stating

- Valid Data Length and allocated ranges are NTFS features. On exFAT — common
  on portable drives — neither exists, and the strongest test is unavailable.
  The report says so rather than quietly falling back to weaker evidence.
- Drive health is not established. SMART needs admin, and USB bridges often do
  not pass it through at all.
- This is triage, not proof of irrecoverability. Specialist labs can do things
  it cannot, and deciding recovery is not worth attempting needs more than this.
