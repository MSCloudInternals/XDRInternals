# Export a Defender for Identity user timeline

```powershell
Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' `
    -FromDate $fromUtc -ToDate $toUtc -Path './identity.ndjson'
```

Supply one selector (`-Upn`, `-AadId`, `-Sid`, or `-RadiusUserId`) and a range of
up to 180 days. To resume an interrupted export, rerun the same command with the
same selector, UTC bounds, and path, omitting `-Force`. Preserve the manifest and
parts directory between invocations. Choose a fresh path if a `.parts` directory
already exists without a valid export manifest. Even with `-Force`, the exporter
checks the previous window plan and refuses directories containing unexpected
entries or links. Cleanup removes only planned part files and their partials.

Only `TimestampKeysetV4` manifests support resume and completed-output reuse.
Earlier generations could accept incomplete responses. Use a fresh path or
`-Force` to collect all windows again. A preexisting `.partial` must be a regular
file matching the length and SHA-256 recorded in a `Publishing` manifest.
If a partial cannot be verified or a `.manifest.json.partial` exists, preserve
those files and choose a fresh path. These checks also apply with `-Force`.

## Export lifecycle

`Export-XdrIdentityUserTimeline` resolves one user, fingerprints the canonical API
identifiers, and divides the requested range into adjacent 12-hour windows. Up to eight
windows run concurrently; pages within each window remain sequential.

Some portal entities cannot be resolved through the UPN lookup even though their AadId
and SID resolve correctly. The exporter fails that UPN selection instead of sending the
raw UPN directly: live testing found that the timeline endpoint accepted such a raw UPN
but returned an empty result for a range that returned events with resolved identifiers.
Use the AadId or SID from the Defender user URL for those entities.

The identity endpoint is not a continuation API. It accepts POST bodies containing
`count` and `skip`, but live testing found that offset pages drift when many events
share a timestamp: adjacent pages can repeat records while omitting different records.
The exporter therefore sends `skip = 0` and pages by timestamp. It validates that:

- `count` is an integer equal to the length of the `data` array, including empty
  and single-record pages, and does not exceed the requested page size;
- `errors` is an empty JSON object;
- every `Timestamp` is parseable, descending, and inside the service envelope
  with only the exact lower-bound padding exception described below;
- only representations differing in observed volatile fields share a duplicate key.

To implement a conventional half-open `[FromDate, ToDate)` interval, the worker sends
Unix-second bounds `(ceil(FromDate)-1 second, ceil(ToDate))`. Portal probes also observed
rows exactly equal to the sent lower bound. The exporter tolerates that
equality only when it is below the logical `FromDate`, and omits it from output. Rows
strictly below the sent lower bound or at/above the sent upper bound still fail closed.
Raw ordering, page length and complete-second withholding include the padding rows;
filtering them does not turn a full page into a short response. An entirely full
single-second page still fails with `UnpageableBoundary`. Exact logical half-open
filtering prevents an event on an adjacent window boundary from being duplicated or lost.

For every full 1,000-row response, the worker withholds the complete oldest API-second
group, commits only the newer prefix, and repeats `skip = 0` with that second included
as the new exclusive upper bound. A partial response completes the window. If one
second fills a complete page, the API cannot prove which additional records may exist
in that second. The export fails with `UnpageableBoundary` and preserves completed
parts; it never discards the second or publishes a partial final file.

Identity events are written without removing or rewriting correlation properties.
Live testing also found that `EventId` is reused across timestamps and that identical
representations can recur with different `Id`, `RowNumber`, and `Description` values.
The duplicate key therefore combines the timestamp, `EventId` when present, and a
canonical payload hash excluding those three observed volatile fields. The first raw
object is retained unchanged and later matching representations are counted. Stable
payload differences remain separate events. Offsetless timestamps are interpreted
as UTC, matching the getter. If JSON serialization would truncate the stable payload
or output record at depth 100, the window fails before publication. This check
includes volatile fields on duplicate rows.

The identity manifest also supports a recoverable `Publishing` state. The expected final
length and SHA-256 are committed before the atomic move, allowing an interrupted rerun
to validate either the final or partial output and complete publication without
redownloading finished windows. During `-Force`, an existing final file remains readable
until the replacement has passed validation.

## Historical live fixture and candidate qualification

The live receipt for PR #130 at `4d239ffafc7d19f72f53c67359b50e0da4adcd3f`
records 10,070 events over a fixed dense seven-day UTC interval, across 14
12-hour windows and 21 pages, with interruption and resume. Use the approved
fixture's original identity and UTC bounds from the receipt.

After independent review and when the live lane is available, record the candidate
SHA and export the same range to a fresh path. Interrupt after at least one part
has completed, then rerun in a fresh authenticated process with the same arguments.
Check that completed parts are hash-validated and reused, the manifest reaches
`Complete`, and the summary matches the output's line count, byte length, and
SHA-256. Validate descending timestamps and exact half-open membership. Compare
the logical event set with an uninterrupted export over the same range and record
any service-side drift. The historical counts are a reference for the original
snapshot.
