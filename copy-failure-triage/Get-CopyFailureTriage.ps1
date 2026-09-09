<#
.SYNOPSIS
    Read-only triage of files that show the correct name and size but will
    not open, after a copy or backup operation appeared to succeed.

.DESCRIPTION
    This script is designed to make no content writes of any kind to the drive
    being examined. It does not repair, modify, mount, unmount, reformat or
    "fix" that drive. Specifically it does NOT run chkdsk, sfc, defrag, or any
    recovery or repair utility, and it does not create, delete or rename
    anything on it.

    It is deliberately not described as "read-only", because that word implies
    a guarantee no script running under Windows can make. See the caveat below
    about last-access timestamps. What it does guarantee is that it never
    opens a file for writing, never writes to the examined volume, and never
    consumes free space there -- which is what actually matters, because free
    space is where any recoverable data still lives.

    Everything it does to the examined drive is one of:
      - reading volume properties (capacity, filesystem type, cluster size)
      - reading file metadata (name, size, timestamps, allocation)
      - reading at most 12 KB from inside each sampled file

    The only thing it writes anywhere is its own report, and that is written
    to a folder you choose, which the script REFUSES to place on the drive
    being examined.

    One honest caveat, stated plainly because it is the sort of thing that
    should not be buried. If the computer has NTFS last-access timestamp
    updates enabled, then Windows itself -- not this script -- may update the
    "last accessed" timestamp of a file when anything reads it, including
    this script and including Windows Explorer. That is a metadata timestamp.
    It does not alter file contents and it does not consume free space, so it
    cannot destroy recoverable data. The report records which setting is in
    force on your machine so you can see for yourself. If you need literally
    zero change of any kind, the correct procedure is to image the drive
    first and run this against the image instead of the drive.

    Why it exists: when a copy fails in a way that leaves the correct file
    names and sizes visible but the contents unusable, there are several
    distinct causes with very different prospects for recovery. Telling them
    apart requires looking at what is actually in the bytes, and at how the
    filesystem has allocated space for each file. That is what this collects.

    It reaches no conclusion on its own. It gathers evidence for a human to
    read.

.PARAMETER Path
    Folder holding the affected files. Sampled recursively.

.PARAMETER ControlPath
    Optional but strongly recommended: a folder on the SAME drive holding
    older files that are known to still open correctly. Comparing the two
    separates "this drive is faulty" from "this one copy went wrong", which
    is the most useful distinction available and costs nothing to collect.

.PARAMETER OutputPath
    Where to write the report. Defaults to your Desktop. Must not be on the
    drive being examined; the script stops if it is.

.PARAMETER SampleCount
    How many affected files to inspect. Default 12. Sampling spreads across
    file extensions rather than taking the first N.

.PARAMETER Force
    Required only to examine the system drive, which is not the intended use.

.EXAMPLE
    .\Get-CopyFailureTriage.ps1 -Path 'E:\Backup2026' -ControlPath 'E:\Photos2019'

.NOTES
    Windows PowerShell 5.1 compatible. ASCII only. No admin rights required.
    No network access. Nothing is transmitted anywhere.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [string]$ControlPath,
    [string]$OutputPath,
    [int]$SampleCount = 12,
    [int]$PopulationScanLimit = 5000,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$SCRIPT_VERSION = '1.1.0'

# ---------------------------------------------------------------------------
# Volume identity.
#
# Comparing drive letters is not a sound test for "a different drive". A
# letter can be a subst mapping, a mount point, or a virtual volume, all of
# which can put two different letters on the same physical storage. Writing
# the report onto the drive being examined would consume the free space that
# may still hold recoverable data, so this test has to be right.
#
# GetVolumeNameForVolumeMountPoint resolves a path root to the volume GUID
# underneath it. If it cannot resolve one, that is treated as a refusal
# rather than a pass, because unresolvable usually means an indirection we
# cannot see through.
# ---------------------------------------------------------------------------
$volApiAvailable = $false
try {
    if (-not ('Win32.VolumeIdentity' -as [type])) {
        Add-Type -Namespace 'Win32' -Name 'VolumeIdentity' -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool GetVolumeNameForVolumeMountPoint(
    string lpszVolumeMountPoint,
    System.Text.StringBuilder lpszVolumeName,
    uint cchBufferLength);
'@ -ErrorAction Stop
    }
    $volApiAvailable = $true
} catch {
    $volApiAvailable = $false
}

function Get-VolumeIdentity {
    <#  Returns the volume GUID path for a filesystem path, or $null if it
        cannot be established. UNC paths return a marker instead: they are on
        another machine entirely, so they can never be the examined volume.  #>
    param([string]$AnyPath)
    if ($AnyPath -like '\\*') { return 'UNC:' + (($AnyPath -split '\\')[2]) }
    if (-not $volApiAvailable) { return $null }
    try {
        $root = [System.IO.Path]::GetPathRoot($AnyPath)
        if (-not $root) { return $null }
        if (-not $root.EndsWith('\')) { $root += '\' }
        $sb = New-Object System.Text.StringBuilder 260
        if ([Win32.VolumeIdentity]::GetVolumeNameForVolumeMountPoint($root, $sb, 260)) {
            return $sb.ToString()
        }
        return $null
    } catch {
        return $null
    }
}

# ---------------------------------------------------------------------------
# File signatures. Maps an extension to the byte patterns a healthy file of
# that type must begin with. Off is where the pattern starts.
# ---------------------------------------------------------------------------
$Signatures = @{
    'jpg'  = @(@{ Off = 0; Hex = 'FFD8FF' })
    'jpeg' = @(@{ Off = 0; Hex = 'FFD8FF' })
    'png'  = @(@{ Off = 0; Hex = '89504E470D0A1A0A' })
    'gif'  = @(@{ Off = 0; Hex = '474946383961' }, @{ Off = 0; Hex = '474946383761' })
    'bmp'  = @(@{ Off = 0; Hex = '424D' })
    'tif'  = @(@{ Off = 0; Hex = '49492A00' }, @{ Off = 0; Hex = '4D4D002A' })
    'tiff' = @(@{ Off = 0; Hex = '49492A00' }, @{ Off = 0; Hex = '4D4D002A' })
    'pdf'  = @(@{ Off = 0; Hex = '25504446' })
    'zip'  = @(@{ Off = 0; Hex = '504B0304' })
    'docx' = @(@{ Off = 0; Hex = '504B0304' })
    'xlsx' = @(@{ Off = 0; Hex = '504B0304' })
    'pptx' = @(@{ Off = 0; Hex = '504B0304' })
    'odt'  = @(@{ Off = 0; Hex = '504B0304' })
    'doc'  = @(@{ Off = 0; Hex = 'D0CF11E0A1B11AE1' })
    'xls'  = @(@{ Off = 0; Hex = 'D0CF11E0A1B11AE1' })
    'ppt'  = @(@{ Off = 0; Hex = 'D0CF11E0A1B11AE1' })
    'msg'  = @(@{ Off = 0; Hex = 'D0CF11E0A1B11AE1' })
    'rtf'  = @(@{ Off = 0; Hex = '7B5C727466' })
    'mp4'  = @(@{ Off = 4; Hex = '66747970' })
    'm4v'  = @(@{ Off = 4; Hex = '66747970' })
    'm4a'  = @(@{ Off = 4; Hex = '66747970' })
    'mov'  = @(@{ Off = 4; Hex = '66747970' })
    'heic' = @(@{ Off = 4; Hex = '66747970' })
    'mkv'  = @(@{ Off = 0; Hex = '1A45DFA3' })
    'webm' = @(@{ Off = 0; Hex = '1A45DFA3' })
    'avi'  = @(@{ Off = 0; Hex = '52494646' })
    'wav'  = @(@{ Off = 0; Hex = '52494646' })
    'webp' = @(@{ Off = 0; Hex = '52494646' })
    'ogg'  = @(@{ Off = 0; Hex = '4F676753' })
    'flac' = @(@{ Off = 0; Hex = '664C6143' })
    'mp3'  = @(@{ Off = 0; Hex = '494433' }, @{ Off = 0; Hex = 'FFFB' }, @{ Off = 0; Hex = 'FFF3' })
    '7z'   = @(@{ Off = 0; Hex = '377ABCAF271C' })
    'rar'  = @(@{ Off = 0; Hex = '526172211A07' })
    'gz'   = @(@{ Off = 0; Hex = '1F8B' })
    'exe'  = @(@{ Off = 0; Hex = '4D5A' })
}

# Reverse lookup: what does this header actually look like, whatever the
# extension claims? Used to spot a file holding some OTHER file's content,
# which is the fingerprint of clusters the failed copy never overwrote.
$KnownHeaders = @(
    @{ Hex = 'FFD8FF';           Name = 'JPEG image';     Off = 0 }
    @{ Hex = '89504E47';         Name = 'PNG image';      Off = 0 }
    @{ Hex = '47494638';         Name = 'GIF image';      Off = 0 }
    @{ Hex = '25504446';         Name = 'PDF document';   Off = 0 }
    @{ Hex = '504B0304';         Name = 'ZIP or Office file (docx, xlsx, pptx)'; Off = 0 }
    @{ Hex = 'D0CF11E0A1B11AE1'; Name = 'Legacy Office file (doc, xls, ppt)';    Off = 0 }
    @{ Hex = '7B5C727466';       Name = 'RTF document';   Off = 0 }
    @{ Hex = '1A45DFA3';         Name = 'Matroska video'; Off = 0 }
    @{ Hex = '52494646';         Name = 'RIFF container (avi, wav, webp)'; Off = 0 }
    @{ Hex = '4F676753';         Name = 'OGG media';      Off = 0 }
    @{ Hex = '664C6143';         Name = 'FLAC audio';     Off = 0 }
    @{ Hex = '494433';           Name = 'MP3 audio';      Off = 0 }
    @{ Hex = '4D5A';             Name = 'Windows executable'; Off = 0 }
    @{ Hex = '49492A00';         Name = 'TIFF image';     Off = 0 }
    @{ Hex = '377ABCAF271C';     Name = '7-Zip archive';  Off = 0 }
    @{ Hex = '526172211A07';     Name = 'RAR archive';    Off = 0 }
    @{ Hex = '1F8B';             Name = 'GZIP archive';   Off = 0 }
    @{ Hex = '66747970';         Name = 'MP4, MOV or HEIC'; Off = 4 }
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function ConvertTo-Hex {
    param([byte[]]$Bytes, [int]$Count = 32)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return '' }
    $n = [Math]::Min($Count, $Bytes.Length)
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $n; $i++) { $null = $sb.Append('{0:X2}' -f $Bytes[$i]) }
    return $sb.ToString()
}

function ConvertTo-Printable {
    param([byte[]]$Bytes, [int]$Count = 32)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return '' }
    $n = [Math]::Min($Count, $Bytes.Length)
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $n; $i++) {
        $b = $Bytes[$i]
        if ($b -ge 32 -and $b -le 126) { $null = $sb.Append([char]$b) } else { $null = $sb.Append('.') }
    }
    return $sb.ToString()
}

function Get-ByteFractions {
    <#  What proportion of the buffer is 0x00, and what proportion is 0xFF?
        Space that was allocated but never written reads as one or the other
        depending on the device, so both are worth measuring.  #>
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) {
        return [pscustomobject]@{ Zero = $null; FF = $null; Count = 0 }
    }
    $z = 0
    $f = 0
    foreach ($b in $Bytes) {
        if ($b -eq 0) { $z++ }
        elseif ($b -eq 255) { $f++ }
    }
    [pscustomobject]@{
        Zero  = [Math]::Round($z / $Bytes.Length, 4)
        FF    = [Math]::Round($f / $Bytes.Length, 4)
        Count = $Bytes.Length
    }
}

function Test-Signature {
    param([byte[]]$Bytes, [string]$Hex, [int]$Off = 0)
    $need = $Hex.Length / 2
    if ($null -eq $Bytes -or $Bytes.Length -lt ($Off + $need)) { return $false }
    for ($i = 0; $i -lt $need; $i++) {
        $expect = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16)
        if ($Bytes[$Off + $i] -ne $expect) { return $false }
    }
    return $true
}

function Get-ActualHeaderName {
    param([byte[]]$Bytes)
    foreach ($k in $KnownHeaders) {
        if (Test-Signature -Bytes $Bytes -Hex $k.Hex -Off $k.Off) { return $k.Name }
    }
    return $null
}

function Read-FileRegion {
    <#  Reads $Length bytes at $Offset. Opens with FileAccess::Read and shares
        the file, so nothing is locked and nothing can be written.  #>
    param([string]$FilePath, [long]$Offset, [int]$Length)
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream(
            $FilePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite)
        if ($Offset -ge $fs.Length) { return , (New-Object byte[] 0) }
        $null = $fs.Seek($Offset, [System.IO.SeekOrigin]::Begin)
        $want = [int][Math]::Min([long]$Length, $fs.Length - $Offset)
        if ($want -le 0) { return , (New-Object byte[] 0) }
        $buf = New-Object byte[] $want
        $got = 0
        while ($got -lt $want) {
            $n = $fs.Read($buf, $got, $want - $got)
            if ($n -le 0) { break }
            $got += $n
        }
        if ($got -lt $want) {
            if ($got -le 0) { return , (New-Object byte[] 0) }
            $trimmed = New-Object byte[] $got
            [Array]::Copy($buf, $trimmed, $got)
            return , $trimmed
        }
        return , $buf
    } finally {
        if ($fs) { $fs.Dispose() }
    }
}

function Get-FileAllocation {
    <#  Two NTFS questions that consumer tools never ask, both read-only and
        both answerable without admin rights.

        Valid Data Length is the decisive one. NTFS records how far into a file
        real data has ever been written; anything past that point is returned as
        zeros without the disk being touched. So a file whose size is recorded
        as 4 MB but whose valid data length is 0 was never written at all. That
        is a fact from the filesystem, not an inference from sampling bytes.

        Allocated ranges then show whether the space is contiguous, holed, or
        absent entirely.

        Neither exists on exFAT or FAT32, so both return null there.  #>
    param([string]$FilePath, [long]$Length)

    $vdl = $null
    try {
        $out = & fsutil file queryValidData "$FilePath" 2>&1
        if ($LASTEXITCODE -eq 0) {
            $m = [regex]::Match(($out | Out-String), 'Valid Data Length is\s*(0x[0-9a-fA-F]+)\s*\((\d+)\)')
            if ($m.Success) { $vdl = [long]$m.Groups[2].Value }
        }
    } catch { }

    $total = $null
    $ranges = $null
    if ($Length -gt 0) {
        try {
            $out = & fsutil file queryAllocRanges offset=0 length=$Length "$FilePath" 2>&1
            if ($LASTEXITCODE -eq 0) {
                $total = [long]0
                $ranges = 0
                foreach ($line in $out) {
                    $m = [regex]::Match([string]$line, 'Length:\s*(0x[0-9a-fA-F]+)')
                    if ($m.Success) {
                        $total += [Convert]::ToInt64($m.Groups[1].Value.Substring(2), 16)
                        $ranges++
                    }
                }
            }
        } catch { }
    }

    if ($null -eq $vdl -and $null -eq $total) { return $null }
    [pscustomobject]@{ ValidDataLength = $vdl; AllocatedBytes = $total; RangeCount = $ranges }
}

function Get-FileClassification {
    <#  Turns the measurements into a named pattern. Deliberately conservative:
        anything it cannot place confidently is left unclassified rather than
        forced into a bucket.  #>
    param($Rec)

    $ext = $Rec.Extension
    $expected = $Signatures[$ext]
    $headOk = $false
    if ($expected) {
        foreach ($sig in $expected) {
            if (Test-Signature -Bytes $Rec.HeadBytes -Hex $sig.Hex -Off $sig.Off) { $headOk = $true; break }
        }
    }

    $zAll = @(@($Rec.HeadStats.Zero, $Rec.MidStats.Zero, $Rec.TailStats.Zero) | Where-Object { $null -ne $_ })
    $fAll = @(@($Rec.HeadStats.FF,   $Rec.MidStats.FF,   $Rec.TailStats.FF)   | Where-Object { $null -ne $_ })
    $allZero = ($zAll.Count -gt 0) -and ((@($zAll | Where-Object { $_ -lt 0.995 })).Count -eq 0)
    $allFF   = ($fAll.Count -gt 0) -and ((@($fAll | Where-Object { $_ -lt 0.995 })).Count -eq 0)

    # Valid Data Length outranks everything else below, because it is the
    # filesystem stating what was written rather than us guessing from bytes.
    if ($null -ne $Rec.ValidDataLength -and $Rec.Length -gt 0) {
        if ($Rec.ValidDataLength -eq 0) {
            return 'VDL_ZERO - NTFS reports zero valid data for this file: its size is recorded, but no data has been written into it that the filesystem is aware of'
        }
        if ($Rec.ValidDataLength -lt ($Rec.Length * 0.9)) {
            return 'VDL_BELOW_SIZE - NTFS reports valid data covering only part of the recorded size'
        }
    }

    if ($null -ne $Rec.AllocatedBytes -and $Rec.Length -gt 0) {
        if ($Rec.AllocatedBytes -eq 0) {
            return 'NO_ALLOC_RANGES - the filesystem reports no allocated ranges backing this file'
        }
        if ($Rec.AllocatedBytes -lt ($Rec.Length * 0.9)) {
            return 'ALLOC_BELOW_SIZE - only part of the recorded size is backed by allocated space on disk'
        }
    }

    # The signature test runs before the zero-ratio test on purpose. A valid
    # magic number is only a few bytes inside a 4 KB sample, so a file with a
    # correct header and an empty body still reads as ~99.5% zeros. Judged on
    # the ratio alone it would be called ALL_ZERO and the surviving header --
    # which is the whole distinction between "never written" and "written and
    # then cut short" -- would be thrown away.
    if ($headOk) {
        if ($null -ne $Rec.TailStats.Zero -and $Rec.TailStats.Zero -gt 0.995) {
            return 'HEADER_MATCHES_TAIL_EMPTY - the header matches the extension, but the sampled end of the file is all zeros'
        }
        return 'HEADER_MATCHES - the header matches the extension; content beyond the three sampled regions was not examined'
    }

    if ($allZero) { return 'SAMPLED_ALL_ZERO - all three sampled regions read as zeros' }
    if ($allFF)   { return 'SAMPLED_ALL_FF - all three sampled regions read as 0xFF, the erased pattern' }

    if ($Rec.ActualHeader) {
        return ("HEADER_SUGGESTS_OTHER_FORMAT - the header looks like a {0}, not a {1}" -f $Rec.ActualHeader, $ext.ToUpper())
    }

    if (-not $expected) {
        return 'NO_REFERENCE_SIGNATURE - this extension has no known header to compare against'
    }

    return 'HEADER_UNRECOGNISED - does not begin with a header this script recognises'
}

function Select-SampleFiles {
    <#  Spreads the sample across extensions instead of taking the first N,
        because the first N are usually all the same type in the same folder. #>
    param($Files, [int]$Count)
    $byExt = @($Files | Group-Object { $_.Extension.ToLower() })
    $picked = New-Object System.Collections.ArrayList
    $round = 0
    while ($picked.Count -lt $Count) {
        $addedThisRound = $false
        foreach ($g in $byExt) {
            if ($picked.Count -ge $Count) { break }
            if ($g.Group.Count -gt $round) {
                $null = $picked.Add($g.Group[$round])
                $addedThisRound = $true
            }
        }
        if (-not $addedThisRound) { break }
        $round++
    }
    return $picked
}

function Get-FileRecord {
    param([System.IO.FileInfo]$F, [bool]$IsControl)

    $ext = $F.Extension.TrimStart('.').ToLower()
    $head = $null
    $mid = $null
    $tail = $null
    $readErr = $null
    try {
        $head = Read-FileRegion -FilePath $F.FullName -Offset 0 -Length 4096
        if ($F.Length -gt 8192) {
            $mid  = Read-FileRegion -FilePath $F.FullName -Offset ([long]($F.Length / 2)) -Length 4096
            $tail = Read-FileRegion -FilePath $F.FullName -Offset ([Math]::Max([long]0, $F.Length - 4096)) -Length 4096
        }
    } catch {
        $readErr = ($_.Exception.Message -replace '\s+', ' ').Trim()
    }

    $alloc = Get-FileAllocation -FilePath $F.FullName -Length $F.Length

    $rec = [pscustomobject]@{
        IsControl        = $IsControl
        Name             = $F.Name
        Folder           = $F.DirectoryName
        Extension        = $ext
        Length           = $F.Length
        ValidDataLength  = $(if ($alloc) { $alloc.ValidDataLength } else { $null })
        AllocatedBytes   = $(if ($alloc) { $alloc.AllocatedBytes } else { $null })
        AllocRanges      = $(if ($alloc) { $alloc.RangeCount } else { $null })
        Attributes       = $F.Attributes.ToString()
        CreationTimeUtc  = $F.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
        LastWriteTimeUtc = $F.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
        ReadError        = $readErr
        HeadBytes        = $head
        HeadHex          = ConvertTo-Hex -Bytes $head -Count 32
        HeadAscii        = ConvertTo-Printable -Bytes $head -Count 32
        HeadStats        = Get-ByteFractions -Bytes $head
        MidStats         = Get-ByteFractions -Bytes $mid
        TailStats        = Get-ByteFractions -Bytes $tail
        ActualHeader     = Get-ActualHeaderName -Bytes $head
        Classification   = $null
    }
    $rec.Classification = Get-FileClassification -Rec $rec
    return $rec
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------

if (-not (Test-Path -LiteralPath $Path)) { Write-Error "Path not found: $Path"; exit 2 }
$Path = (Resolve-Path -LiteralPath $Path).ProviderPath
$targetLetter = ([System.IO.Path]::GetPathRoot($Path)).TrimEnd('\')

if ($ControlPath) {
    if (-not (Test-Path -LiteralPath $ControlPath)) { Write-Error "ControlPath not found: $ControlPath"; exit 2 }
    $ControlPath = (Resolve-Path -LiteralPath $ControlPath).ProviderPath
}

$sysRoot = ([System.IO.Path]::GetPathRoot($env:SystemRoot)).TrimEnd('\')
if ($targetLetter -eq $sysRoot -and -not $Force) {
    Write-Error "$targetLetter is this computer's system drive, which is not what this script is for. Re-run with -Force only if you are certain."
    exit 2
}

if (-not $OutputPath) { $OutputPath = [Environment]::GetFolderPath('Desktop') }
if (-not (Test-Path -LiteralPath $OutputPath)) { Write-Error "OutputPath not found: $OutputPath"; exit 2 }
$OutputPath = (Resolve-Path -LiteralPath $OutputPath).ProviderPath
$outLetter = ([System.IO.Path]::GetPathRoot($OutputPath)).TrimEnd('\')

# Hard stop. Writing the report onto the drive under examination would put new
# data into the very free space that may still hold recoverable content.
$targetVolId = Get-VolumeIdentity -AnyPath $Path
$outVolId    = Get-VolumeIdentity -AnyPath $OutputPath

if ($null -eq $targetVolId -or $null -eq $outVolId) {
    Write-Error @"
Could not establish that the report location and the drive being examined are
different volumes.

  examined : $targetLetter  (volume id: $(if ($targetVolId) { $targetVolId } else { 'could not be resolved' }))
  report to: $outLetter  (volume id: $(if ($outVolId) { $outVolId } else { 'could not be resolved' }))

This usually means one of them is a substituted (subst) drive, a mount point,
or a virtual volume, where a drive letter does not reliably tell you which
physical disk you are on. Rather than guess, this stops. Use a plain drive
letter for both, or a network path for the report.
"@
    exit 2
}

if ($targetVolId -eq $outVolId) {
    Write-Error "The report would land on the same volume being examined ($targetVolId), which would consume free space that may still hold recoverable data. Choose an -OutputPath on a genuinely different drive."
    exit 2
}

Write-Host ""
Write-Host "  Copy-failure triage (read-only)  v$SCRIPT_VERSION" -ForegroundColor Cyan
Write-Host "  ---------------------------------------------------"
Write-Host "  Examining : $Path"
if ($ControlPath) { Write-Host "  Control   : $ControlPath" }
Write-Host "  Report to : $OutputPath"
Write-Host ""
Write-Host "  Reads from $targetLetter. Writes only to $outLetter." -ForegroundColor Yellow
Write-Host "  No repair, no chkdsk, no changes of any kind to $targetLetter." -ForegroundColor Yellow
Write-Host ""

# ---------------------------------------------------------------------------
# Volume and device facts
# ---------------------------------------------------------------------------

Write-Host "  Collecting volume information..." -ForegroundColor Gray
$volume = $null
$partition = $null
$disk = $null
$reliability = $null
$letterOnly = $targetLetter.TrimEnd(':')
try { $volume = Get-Volume -DriveLetter $letterOnly -ErrorAction Stop } catch { }

# Get-Volume fails on volumes Windows does not surface through the storage
# stack -- encrypted containers and some USB enclosures among them. DriveInfo
# still answers, and it carries the two things this report cannot do without:
# the filesystem type, which decides which tests are even possible, and the
# free space, which bounds what could still be recoverable.
$driveInfo = $null
try { $driveInfo = New-Object System.IO.DriveInfo($targetLetter) } catch { }
try {
    $partition = Get-Partition -DriveLetter $letterOnly -ErrorAction Stop
    $disk = Get-Disk -Number $partition.DiskNumber -ErrorAction Stop
} catch { }
try {
    if ($disk) {
        $pd = @(Get-PhysicalDisk -ErrorAction Stop | Where-Object { $_.DeviceId -eq [string]$disk.Number })
        if ($pd.Count -gt 0) { $reliability = $pd[0] | Get-StorageReliabilityCounter -ErrorAction Stop }
    }
} catch { }

$fsutilInfo = [ordered]@{}
$fsutilCmds = @(
    @{ Key = 'volumeinfo'; Args = @('fsinfo', 'volumeinfo', $targetLetter) }
    @{ Key = 'ntfsinfo';   Args = @('fsinfo', 'ntfsinfo', $targetLetter) }
    @{ Key = 'usnjournal'; Args = @('usn', 'queryjournal', $targetLetter) }
    @{ Key = 'lastaccess'; Args = @('behavior', 'query', 'disablelastaccess') }
)
foreach ($c in $fsutilCmds) {
    try {
        $r = & fsutil @($c.Args) 2>&1
        $text = ($r | Out-String).Trim()
        # Several fsutil queries need Administrator. That is a gap in what we
        # can see, not a fault on the drive, and it should not read like one.
        if ($text -match 'Access is denied') {
            $text = 'Needs Administrator to read. Not collected. This is a limit on visibility, not a problem with the drive.'
        }
        $fsutilInfo[$c.Key] = $text
    } catch {
        $fsutilInfo[$c.Key] = 'not available: ' + (($_.Exception.Message -replace '\s+', ' ').Trim())
    }
}

$isElevated = $false
try {
    $isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

# Was NTFS permitted to update last-access timestamps while we read? 0 and 2
# mean enabled; 1 and 3 mean disabled. Reported rather than assumed.
$lastAccessEnabled = $null
if ($fsutilInfo['lastaccess'] -match 'DisableLastAccess\s*=\s*(\d)') {
    $lastAccessEnabled = ($matches[1] -eq '0' -or $matches[1] -eq '2')
}

# ---------------------------------------------------------------------------
# Inventory and sampling
# ---------------------------------------------------------------------------

Write-Host "  Inventorying affected folder (names and sizes only)..." -ForegroundColor Gray
$all = @(Get-ChildItem -LiteralPath $Path -File -Recurse -Force -ErrorAction SilentlyContinue)
if ($all.Count -eq 0) { Write-Error "No files found under $Path"; exit 2 }

$extHistogram = @($all | Group-Object { $_.Extension.ToLower() } |
    Sort-Object Count -Descending |
    Select-Object @{ n = 'Extension'; e = { if ($_.Name) { $_.Name } else { '(none)' } } },
                  Count,
                  @{ n = 'TotalBytes'; e = { ($_.Group | Measure-Object Length -Sum).Sum } })

$writeTimes  = @($all | Select-Object -ExpandProperty LastWriteTimeUtc | Sort-Object)
$createTimes = @($all | Select-Object -ExpandProperty CreationTimeUtc | Sort-Object)
$totalBytes  = ($all | Measure-Object Length -Sum).Sum

# --- Population scan -------------------------------------------------------
# The deep byte inspection below only looks at a dozen files, which can never
# characterise tens of thousands. The valid-data-length question, though, is
# pure metadata and costs about 10 ms per file, so it can be asked of the
# whole population instead of a sample. That turns the single strongest signal
# from an extrapolation into a count.
$fsName = $null
if ($volume -and $volume.FileSystem) { $fsName = $volume.FileSystem }
elseif ($driveInfo -and $driveInfo.IsReady) { $fsName = $driveInfo.DriveFormat }
$fsIsNtfs = ($fsName -eq 'NTFS')
$popScanned = 0
$popVdlZero = 0
$popVdlPartial = 0
$popVdlFull = 0
$popCapped = $false

if ($fsIsNtfs) {
    $limit = [Math]::Min($all.Count, $PopulationScanLimit)
    if ($all.Count -gt $PopulationScanLimit) { $popCapped = $true }
    Write-Host ("  Checking valid-data-length across {0:N0} files (about {1:N0}s)..." -f $limit, ($limit * 0.011)) -ForegroundColor Gray
    for ($p = 0; $p -lt $limit; $p++) {
        $pf = $all[$p]
        if ($pf.Length -le 0) { continue }
        $a = Get-FileAllocation -FilePath $pf.FullName -Length $pf.Length
        if ($null -eq $a -or $null -eq $a.ValidDataLength) { continue }
        $popScanned++
        if ($a.ValidDataLength -eq 0) { $popVdlZero++ }
        elseif ($a.ValidDataLength -lt ($pf.Length * 0.9)) { $popVdlPartial++ }
        else { $popVdlFull++ }
        if (($popScanned % 250) -eq 0) { Write-Host '.' -NoNewline -ForegroundColor DarkGray }
    }
    Write-Host ''
} else {
    Write-Host "  Filesystem is not NTFS - the valid-data-length test is unavailable." -ForegroundColor DarkYellow
}

Write-Host ("  Sampling {0} of {1} files for byte inspection..." -f ([Math]::Min($SampleCount, $all.Count)), $all.Count) -ForegroundColor Gray
$sample = Select-SampleFiles -Files $all -Count $SampleCount

$records = New-Object System.Collections.ArrayList
foreach ($f in $sample) {
    $null = $records.Add((Get-FileRecord -F $f -IsControl $false))
    Write-Host '.' -NoNewline -ForegroundColor DarkGray
}
Write-Host ''

$controlRecords = New-Object System.Collections.ArrayList
if ($ControlPath) {
    Write-Host "  Sampling control folder (files believed still good)..." -ForegroundColor Gray
    $controlAll = @(Get-ChildItem -LiteralPath $ControlPath -File -Recurse -Force -ErrorAction SilentlyContinue)
    if ($controlAll.Count -gt 0) {
        foreach ($f in (Select-SampleFiles -Files $controlAll -Count ([Math]::Min(6, $SampleCount)))) {
            $null = $controlRecords.Add((Get-FileRecord -F $f -IsControl $true))
            Write-Host '.' -NoNewline -ForegroundColor DarkGray
        }
    }
    Write-Host ''
}

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$txtPath  = Join-Path $OutputPath ("triage-report-$stamp.txt")
$jsonPath = Join-Path $OutputPath ("triage-report-$stamp.json")

$L = New-Object System.Collections.ArrayList
function Add-Line { param([string]$Text = '') $null = $L.Add($Text) }

$osCaption = ''
try { $osCaption = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption } catch { $osCaption = 'unknown' }

Add-Line 'COPY-FAILURE TRIAGE REPORT'
Add-Line '=========================='
Add-Line ("Generated      : {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Add-Line ("Script version : {0}" -f $SCRIPT_VERSION)
Add-Line ("Computer       : {0}" -f $env:COMPUTERNAME)
Add-Line ("OS             : {0}" -f $osCaption)
Add-Line ("PowerShell     : {0}" -f $PSVersionTable.PSVersion.ToString())
Add-Line ("Examined path  : {0}" -f $Path)
if ($ControlPath) { Add-Line ("Control path   : {0}" -f $ControlPath) }
Add-Line ("Run as admin   : {0}" -f $(if ($isElevated) { 'yes' } else { 'no - some filesystem detail below could not be read' }))
Add-Line ''
Add-Line 'This report was produced by a read-only script. No file contents were'
Add-Line 'altered, no files were created, renamed or deleted on the examined drive,'
Add-Line 'no repair tool was run, and no free space was consumed.'
if ($lastAccessEnabled -eq $true) {
    Add-Line ''
    Add-Line 'One qualification, since precision matters more than a clean claim:'
    Add-Line 'this computer has NTFS last-access timestamp updates ENABLED (see the'
    Add-Line 'fsutil lastaccess section below). Windows may therefore have updated'
    Add-Line 'the "last accessed" timestamp on the files that were read. That is a'
    Add-Line 'metadata timestamp only. It does not change file contents and it does'
    Add-Line 'not overwrite free space, so it cannot destroy recoverable data. The'
    Add-Line 'same thing happens whenever Explorer opens a folder.'
} elseif ($lastAccessEnabled -eq $false) {
    Add-Line ''
    Add-Line 'This computer has NTFS last-access timestamp updates DISABLED, so even'
    Add-Line 'the last-accessed timestamps of the files read are unchanged.'
}
Add-Line ''

Add-Line '1. VOLUME'
Add-Line '---------'
if ($volume) {
    Add-Line ("Drive letter   : {0}" -f $targetLetter)
    Add-Line ("Label          : {0}" -f $volume.FileSystemLabel)
    Add-Line ("Filesystem     : {0}" -f $volume.FileSystem)
    if ($volume.AllocationUnitSize) {
        Add-Line ("Cluster size   : {0:N0} bytes" -f $volume.AllocationUnitSize)
    }
    Add-Line ("Size           : {0:N0} bytes ({1:N1} GB)" -f $volume.Size, ($volume.Size / 1GB))
    Add-Line ("Free           : {0:N0} bytes ({1:N1} GB)" -f $volume.SizeRemaining, ($volume.SizeRemaining / 1GB))
    Add-Line ("Health         : {0}" -f $volume.HealthStatus)
} elseif ($driveInfo -and $driveInfo.IsReady) {
    Add-Line ("Drive letter   : {0}" -f $targetLetter)
    Add-Line ("Label          : {0}" -f $driveInfo.VolumeLabel)
    Add-Line ("Filesystem     : {0}" -f $driveInfo.DriveFormat)
    Add-Line ("Drive type     : {0}" -f $driveInfo.DriveType)
    Add-Line ("Size           : {0:N0} bytes ({1:N1} GB)" -f $driveInfo.TotalSize, ($driveInfo.TotalSize / 1GB))
    Add-Line ("Free           : {0:N0} bytes ({1:N1} GB)" -f $driveInfo.TotalFreeSpace, ($driveInfo.TotalFreeSpace / 1GB))
    Add-Line ''
    Add-Line 'Windows did not surface this volume through its storage management'
    Add-Line 'layer, so the figures above come from the basic filesystem interface'
    Add-Line 'instead and the disk model and health fields are unavailable. That is'
    Add-Line 'normal for encrypted containers and for some USB enclosures.'
} else {
    Add-Line 'Neither Get-Volume nor DriveInfo returned anything for this drive'
    Add-Line 'letter, which is unusual. Mention it when you send the report.'
}
if ($disk) {
    Add-Line ("Disk model     : {0}" -f $disk.FriendlyName)
    Add-Line ("Bus type       : {0}" -f $disk.BusType)
    Add-Line ("Disk health    : {0}" -f $disk.HealthStatus)
    Add-Line ("Serial         : {0}" -f $disk.SerialNumber)
}
Add-Line ''
Add-Line 'Free space matters here: it is the upper bound on how much older,'
Add-Line 'previously deleted content could still be physically present on this'
Add-Line 'drive. Do not write anything new to it.'
Add-Line ''

Add-Line '2. DRIVE HEALTH COUNTERS'
Add-Line '------------------------'
if ($reliability) {
    Add-Line ("Read errors, uncorrected  : {0}" -f $reliability.ReadErrorsUncorrected)
    Add-Line ("Read errors, corrected    : {0}" -f $reliability.ReadErrorsCorrected)
    Add-Line ("Write errors, uncorrected : {0}" -f $reliability.WriteErrorsUncorrected)
    Add-Line ("Temperature               : {0}" -f $reliability.Temperature)
    Add-Line ("Power on hours            : {0}" -f $reliability.PowerOnHours)
} else {
    Add-Line 'Not available. There are two ordinary reasons for that, and neither'
    Add-Line 'is a fault on the drive: reading these counters usually requires'
    Add-Line 'Administrator, and USB enclosures frequently do not pass SMART data'
    Add-Line 'through to Windows at all.'
    Add-Line ''
    Add-Line 'This matters more than it looks. An earlier opinion that the drive is'
    Add-Line '"physically healthy" cannot be confirmed or contradicted from here.'
    Add-Line 'A real health check means reading the SMART attributes directly and'
    Add-Line 'doing a full surface read, connected without the USB bridge in the'
    Add-Line 'way. Until that is done, drive health is an assumption.'
}
Add-Line ''

Add-Line '3. FILESYSTEM DETAIL'
Add-Line '--------------------'
foreach ($k in $fsutilInfo.Keys) {
    Add-Line ("--- fsutil {0} ---" -f $k)
    Add-Line $fsutilInfo[$k]
    Add-Line ''
}

Add-Line '4. AFFECTED FOLDER INVENTORY'
Add-Line '----------------------------'
Add-Line ("File count      : {0:N0}" -f $all.Count)
Add-Line ("Total size      : {0:N0} bytes ({1:N1} MB)" -f $totalBytes, ($totalBytes / 1MB))
Add-Line ("Zero-byte files : {0:N0}" -f (@($all | Where-Object { $_.Length -eq 0 })).Count)
Add-Line ''
Add-Line 'Timestamps in UTC. A narrow range across every file is consistent with'
Add-Line 'one single copy operation rather than damage accumulated over time.'
Add-Line ("Earliest write  : {0}" -f $writeTimes[0].ToString('yyyy-MM-dd HH:mm:ss'))
Add-Line ("Latest write    : {0}" -f $writeTimes[$writeTimes.Count - 1].ToString('yyyy-MM-dd HH:mm:ss'))
Add-Line ("Earliest create : {0}" -f $createTimes[0].ToString('yyyy-MM-dd HH:mm:ss'))
Add-Line ("Latest create   : {0}" -f $createTimes[$createTimes.Count - 1].ToString('yyyy-MM-dd HH:mm:ss'))
Add-Line ''
Add-Line 'VALID DATA LENGTH ACROSS THE WHOLE FOLDER'
Add-Line ''
if ($fsIsNtfs -and $popScanned -gt 0) {
    Add-Line 'NTFS records, for every file, how far into it data has ever actually'
    Add-Line 'been written. This is metadata, so it was checked across the files'
    Add-Line 'below rather than estimated from a handful. These are counts, not'
    Add-Line 'extrapolations.'
    Add-Line ''
    Add-Line ("  files checked                    : {0:N0}" -f $popScanned)
    Add-Line ("  no data ever written (VDL = 0)   : {0:N0}  ({1:N1}%)" -f $popVdlZero, $(if ($popScanned) { 100 * $popVdlZero / $popScanned } else { 0 }))
    Add-Line ("  written only in part             : {0:N0}  ({1:N1}%)" -f $popVdlPartial, $(if ($popScanned) { 100 * $popVdlPartial / $popScanned } else { 0 }))
    Add-Line ("  fully written                    : {0:N0}  ({1:N1}%)" -f $popVdlFull, $(if ($popScanned) { 100 * $popVdlFull / $popScanned } else { 0 }))
    if ($popCapped) {
        Add-Line ''
        Add-Line ("  Stopped at the {0:N0}-file limit; there are more files than that." -f $PopulationScanLimit)
        Add-Line '  Re-run with a higher -PopulationScanLimit to cover all of them.'
    }
} elseif ($fsIsNtfs) {
    Add-Line 'This filesystem is NTFS but no valid-data-length figures came back.'
    Add-Line 'That is unusual and worth mentioning when you send the report.'
} else {
    Add-Line ("This volume is {0}, not NTFS. Valid data length and allocated ranges" -f $(if ($fsName) { $fsName } else { 'of an undetermined type' }))
    Add-Line 'are NTFS concepts and do not exist here, so the strongest available'
    Add-Line 'test could not be run at all.'
    Add-Line ''
    Add-Line 'Everything in this report therefore rests on sampled bytes alone,'
    Add-Line 'which is materially weaker evidence. Treat the per-file findings as'
    Add-Line 'indications rather than measurements, and note that exFAT in'
    Add-Line 'particular keeps no journal, so there is also no record of the'
    Add-Line 'interrupted copy to recover.'
}
Add-Line ''
Add-Line 'Extensions present:'
Add-Line ("  {0,-14} {1,8}  {2,18}" -f 'EXT', 'COUNT', 'TOTAL BYTES')
foreach ($e in $extHistogram) {
    Add-Line ("  {0,-14} {1,8:N0}  {2,18:N0}" -f $e.Extension, $e.Count, $e.TotalBytes)
}
Add-Line ''

function Add-RecordBlock {
    param($Rec, [int]$Index)
    Add-Line ("[{0}] {1}" -f $Index, $Rec.Name)
    Add-Line ("     folder         : {0}" -f $Rec.Folder)
    Add-Line ("     recorded size  : {0:N0} bytes" -f $Rec.Length)
    if ($null -ne $Rec.ValidDataLength) {
        $vpct = 0
        if ($Rec.Length -gt 0) { $vpct = [Math]::Round(100 * $Rec.ValidDataLength / $Rec.Length, 1) }
        Add-Line ("     ever written   : {0:N0} bytes, {1}% of recorded size" -f $Rec.ValidDataLength, $vpct)
    } else {
        Add-Line '     ever written   : not reportable (needs NTFS; exFAT and FAT32 cannot answer this)'
    }
    if ($null -ne $Rec.AllocatedBytes) {
        $pct = 0
        if ($Rec.Length -gt 0) { $pct = [Math]::Round(100 * $Rec.AllocatedBytes / $Rec.Length, 1) }
        Add-Line ("     space on disk  : {0:N0} bytes, {1}% of recorded size, {2} range(s)" -f $Rec.AllocatedBytes, $pct, $Rec.AllocRanges)
    }
    Add-Line ("     created  (UTC) : {0}" -f $Rec.CreationTimeUtc)
    Add-Line ("     modified (UTC) : {0}" -f $Rec.LastWriteTimeUtc)
    Add-Line ("     attributes     : {0}" -f $Rec.Attributes)
    if ($Rec.ReadError) {
        Add-Line ("     READ ERROR     : {0}" -f $Rec.ReadError)
        Add-Line '     A read error here is significant. It points at the drive itself'
        Add-Line '     rather than the copy. Stop and report this before going further.'
    }
    Add-Line ("     first 32 bytes : {0}" -f $Rec.HeadHex)
    Add-Line ("     as text        : {0}" -f $Rec.HeadAscii)
    $hz = $(if ($null -ne $Rec.HeadStats.Zero) { $Rec.HeadStats.Zero } else { 'n/a' })
    $mz = $(if ($null -ne $Rec.MidStats.Zero)  { $Rec.MidStats.Zero }  else { 'n/a' })
    $tz = $(if ($null -ne $Rec.TailStats.Zero) { $Rec.TailStats.Zero } else { 'n/a' })
    Add-Line ("     zero fraction  : head {0}   middle {1}   end {2}" -f $hz, $mz, $tz)
    if ($Rec.ActualHeader) { Add-Line ("     header reads as: {0}" -f $Rec.ActualHeader) }
    Add-Line ("     PATTERN        : {0}" -f $Rec.Classification)
    Add-Line ''
}

Add-Line '5. SAMPLED AFFECTED FILES'
Add-Line '-------------------------'
$i = 1
foreach ($r in $records) { Add-RecordBlock -Rec $r -Index $i; $i++ }

if ($controlRecords.Count -gt 0) {
    Add-Line '6. CONTROL FILES (older files believed to still open correctly)'
    Add-Line '---------------------------------------------------------------'
    Add-Line 'These come from the same drive. If they read cleanly while the affected'
    Add-Line 'files do not, the drive is behaving and the fault lies with the one copy'
    Add-Line 'operation. If these are damaged too, the conclusion is very different.'
    Add-Line ''
    $i = 1
    foreach ($r in $controlRecords) { Add-RecordBlock -Rec $r -Index $i; $i++ }
}

Add-Line '7. PATTERN SUMMARY'
Add-Line '------------------'
$summary = @($records | Group-Object { ($_.Classification -split ' - ')[0] } | Sort-Object Count -Descending)
foreach ($g in $summary) { Add-Line ("  {0,-30} {1} of {2} sampled" -f $g.Name, $g.Count, $records.Count) }
Add-Line ''
if ($controlRecords.Count -gt 0) {
    Add-Line '  Control files:'
    foreach ($g in @($controlRecords | Group-Object { ($_.Classification -split ' - ')[0] } | Sort-Object Count -Descending)) {
        Add-Line ("  {0,-30} {1} of {2} sampled" -f $g.Name, $g.Count, $controlRecords.Count)
    }
    Add-Line ''
}
Add-Line 'These labels name what was OBSERVED, not what happened. The difference'
Add-Line 'matters: an observation can be explained by more than one history, and'
Add-Line 'choosing between those histories is a judgement this script does not'
Add-Line 'make. What each one means:'
Add-Line ''
Add-Line '  VDL_ZERO'
Add-Line '      The strongest single indicator available here. NTFS tracks, per'
Add-Line '      file, how far into it data has ever been written; reads past that'
Add-Line '      point return zeros without the disk being consulted. Zero means the'
Add-Line '      size is recorded but no data has been written that the filesystem'
Add-Line '      knows about. The usual explanation is that the copy reserved the'
Add-Line '      file at full size and then never delivered the contents. If that is'
Add-Line '      what happened, there is nothing inside these files to repair,'
Add-Line '      because there is no damaged content - there is no content. Any'
Add-Line '      remaining hope would rest on older copies elsewhere on the drive.'
Add-Line ''
Add-Line '  NO_ALLOC_RANGES / SAMPLED_ALL_ZERO / SAMPLED_ALL_FF'
Add-Line '      Point the same way as VDL_ZERO, but reached from allocation records'
Add-Line '      or from the sampled bytes rather than from the valid-data record.'
Add-Line '      Weaker individually; meaningful when they agree with it.'
Add-Line ''
Add-Line '  VDL_BELOW_SIZE / ALLOC_BELOW_SIZE / HEADER_MATCHES_TAIL_EMPTY'
Add-Line '      Consistent with a copy that started and stopped partway. Some'
Add-Line '      formats tolerate partial data far better than others, so this is'
Add-Line '      worth examining per file type rather than in aggregate.'
Add-Line ''
Add-Line '  HEADER_SUGGESTS_OTHER_FORMAT'
Add-Line '      The bytes at the start look like a different kind of file than the'
Add-Line '      extension claims. One explanation is that the space was reused'
Add-Line '      without being overwritten, which would also mean older deleted'
Add-Line '      material is still physically present. Another is simply a file with'
Add-Line '      a misleading extension. Worth investigating, not concluding from.'
Add-Line ''
Add-Line '  HEADER_MATCHES'
Add-Line '      The beginning is correct for the type. Note this says nothing about'
Add-Line '      the other 99% of the file. If files like this still will not open,'
Add-Line '      the damage is deeper inside and needs full-file examination.'
Add-Line ''
Add-Line 'This script does not decide what happened. It records what is there.'
Add-Line ''
Add-Line ''
Add-Line '8. WHAT THIS REPORT DOES NOT ESTABLISH'
Add-Line '--------------------------------------'
Add-Line 'Read this part before drawing conclusions from anything above.'
Add-Line ''
Add-Line ("  - The byte-level findings come from {0} sampled files. They do not" -f $records.Count)
Add-Line '    characterise the whole set and must not be read as though they do.'
if ($fsIsNtfs -and $popScanned -gt 0) {
    Add-Line '    The valid-data-length figures in section 4 are the exception: those'
    Add-Line '    were counted across the population, not extrapolated from a sample.'
} else {
    Add-Line '    No population-wide measurement was possible on this filesystem, so'
    Add-Line '    EVERY finding here rests on a small sample.'
}
Add-Line ''
Add-Line '  - This is not proof that data is unrecoverable. It is triage. Deciding'
Add-Line '    that recovery is not worth attempting is a judgement that needs more'
Add-Line '    than this, and specialist labs can do things this cannot.'
Add-Line ''
Add-Line '  - Drive health was not established. See section 2.'
Add-Line ''
Add-Line '  - No conclusion is offered about WHY the copy failed. Cable, enclosure,'
Add-Line '    power loss, software fault and premature disconnection can all produce'
Add-Line '    similar traces, and this cannot tell them apart.'
Add-Line ''
Add-Line 'Until someone has looked at this properly, the safe actions are:'
Add-Line '  - do not write anything further to this drive'
Add-Line '  - do not run chkdsk or accept any Windows offer to "fix" it'
Add-Line '  - do not run recovery software directly against it'
Add-Line '  - if the data matters, image the drive first and work from the image'
Add-Line ''

Add-Line '9. WHAT WAS NOT DONE'
Add-Line '--------------------'
Add-Line '  - no chkdsk, no repair, no defragmentation, no formatting'
Add-Line '  - no files created, renamed, deleted or moved on the examined drive'
Add-Line '  - no recovery or carving tool was run'
Add-Line '  - no data left this computer'
Add-Line ("  - the only files written were this report and its JSON copy, on {0}" -f $outLetter)
Add-Line ''

$reportText = ($L -join "`r`n")
Set-Content -LiteralPath $txtPath -Value $reportText -Encoding ASCII

$json = [pscustomobject]@{
    scriptVersion = $SCRIPT_VERSION
    generated     = (Get-Date).ToString('o')
    computer      = $env:COMPUTERNAME
    examinedPath  = $Path
    controlPath   = $ControlPath
    volume        = $(if ($volume) { $volume | Select-Object DriveLetter, FileSystemLabel, FileSystem, Size, SizeRemaining, HealthStatus } else { $null })
    disk          = $(if ($disk) { $disk | Select-Object Number, FriendlyName, BusType, HealthStatus, Size, SerialNumber } else { $null })
    reliability   = $(if ($reliability) { $reliability | Select-Object ReadErrorsUncorrected, ReadErrorsCorrected, WriteErrorsUncorrected, Temperature, PowerOnHours } else { $null })
    fsutil        = $fsutilInfo
    inventory     = [pscustomobject]@{
        fileCount     = $all.Count
        totalBytes    = $totalBytes
        zeroByteFiles = (@($all | Where-Object { $_.Length -eq 0 })).Count
        extensions    = $extHistogram
        earliestWrite = $writeTimes[0].ToString('o')
        latestWrite   = $writeTimes[$writeTimes.Count - 1].ToString('o')
    }
    populationVdl = [pscustomobject]@{
        filesystemIsNtfs = $fsIsNtfs
        filesChecked     = $popScanned
        vdlZero          = $popVdlZero
        vdlBelowSize     = $popVdlPartial
        vdlFull          = $popVdlFull
        cappedAtLimit    = $popCapped
        scanLimit        = $PopulationScanLimit
    }
    volumeIdentity = [pscustomobject]@{
        examined = $targetVolId
        report   = $outVolId
    }
    affected      = @($records        | Select-Object * -ExcludeProperty HeadBytes)
    control       = @($controlRecords | Select-Object * -ExcludeProperty HeadBytes)
}
$json | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $jsonPath -Encoding ASCII

Write-Host ''
Write-Host '  Pattern summary:' -ForegroundColor White
foreach ($g in $summary) {
    Write-Host ("    {0,-30} {1} of {2}" -f $g.Name, $g.Count, $records.Count) -ForegroundColor Yellow
}
Write-Host ''
Write-Host '  Report written:' -ForegroundColor Green
Write-Host "    $txtPath"
Write-Host "    $jsonPath"
Write-Host ''
Write-Host "  Send both files back. Nothing on $targetLetter was changed." -ForegroundColor Green
Write-Host ''

# fsutil sets $LASTEXITCODE on volumes that cannot answer its queries, which
# is expected rather than a failure. Exit explicitly so callers are not misled.
exit 0
