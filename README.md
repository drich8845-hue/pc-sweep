# PC Sweep

A Windows cleaner that shows you every file before it deletes anything. It finds temporary files, browser caches and large files you no longer use, and runs malware scans through Microsoft Defender.

No ads, no tracking, and no network code of its own.

![Temp and junk page, showing sample data](docs/junk.png)

## What it does

- **Temp and junk:** temp files, browser and app caches, crash reports, old Windows Update downloads, the Recycle Bin, and stray `.tmp` files on your drives.
- **Unused files:** your own files of 1 MB or more, filtered by how long since you used them and by size. Nothing is ticked for you.
- **Malware (beta):** Microsoft Defender scans in report-only mode, then quarantines what you choose.
- **Activity log:** a local record of what was removed and what could not be.

Before any deletion you see the full list and choose between the Recycle Bin and permanent deletion.

![Confirmation window, showing sample data](docs/confirm.png)

## Requirements

64-bit Windows 10 or 11 with .NET Framework 4.8, which Windows 11 and current versions of Windows 10 include. Malware scans need Microsoft Defender to be active.

The app is not code-signed, so Windows may warn about an unknown publisher. You can build it yourself instead.

## Build

There is nothing to install: the build uses the C# compiler that comes with Windows.

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

## Test

The tests run the real scan and delete code on a dummy folder tree. The folder you name must not exist yet. One dummy file ends up in your Recycle Bin.

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1 -Test
.\tests\Tests.exe "$env:TEMP\pcsweep-test"
```

`.\tests\Tests.exe --dry-run` scans your real drives and prints totals without deleting anything.

## How it avoids deleting the wrong thing

- Each item is checked again just before deletion. Files changed since the scan are kept.
- Links and junctions are never followed.
- Windows, installed programs, app data, game libraries and cloud-synced folders are left out of the drive search. Only specific known temp and cache folders inside them are cleaned.
- Caches of a running browser are left alone.
- Rows hidden by a search or filter are never deleted.

## Known limits

- **Malware removal has not been tested on a real detection.** Clean scans, failed scans and report parsing are tested.
- Defender's real-time protection may act on a threat before the app shows it.
- Reading files in a malware scan resets their last-opened date. After one, PC Sweep shows the last-changed date for those files.

Use it at your own risk, and keep backups of files you care about.

## Support button

Set `SupportUrl` in `src/App.cs` to an `https://` address to show a "Support this project" button. It is hidden while that is empty.

## License

[MIT](LICENSE)
