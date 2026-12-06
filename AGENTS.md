# DocFlow.Monitor.Lite — AGENTS.md

## Overview

Single-file, static, windowless Windows tool that extracts the current user's
browser credentials and writes them to disk instead of uploading them. It
targets local Chromium and Firefox profiles, decrypts what it can, and produces
files that can be inspected, archived or imported into another browser profile.

There is no network code, no UI and no console output; everything lands in
`output/lite/` next to the executable. `main.cpp` holds the whole implementation.

## What it does

1. Locates the user data directories of Chrome, Edge, Brave and Opera, plus the
   Firefox profile root.
2. Copies each profile's `Cookies` database (and `Login Data`,
   `Login Data For Account`) to `output/lite/<BROWSER>/<profile>/`, keeping the raw
   files intact.
3. Reads `Local State`, unwraps the cookie key:
   - `os_crypt.encrypted_key` → user DPAPI,
   - `os_crypt.app_bound_encrypted_key` (`APPB`) → SYSTEM DPAPI under a stolen
     `lsass.exe` token, user DPAPI, an NCrypt-wrapped key, a fixed XOR pad and
     a final AES-GCM step.
4. Decrypts `v10`/`v20` cookie and password blobs with AES-256-GCM and strips
   Chrome's 32-byte `SHA256(host_key)` prefix where present.
5. Writes one payload file per profile: cookies as JSON, saved logins as text,
   plus the raw Firefox `logins.json`/`key4.db`.
6. Exports every successfully decrypted profile once more as an Octo
   Browser-importable JSON file.

## Requirements

- Windows 10/11, x64.
- No installer, no runtime dependencies — the binary is static.
- **Administrator rights** for the App-Bound key path: the SYSTEM DPAPI layer
  needs `SeDebugPrivilege` to duplicate an `lsass.exe` token. The exe carries a
  `requireAdministrator` manifest (`app.manifest`), so launching it raises UAC
  and `admin=1` is the normal case. Without elevation the tool falls back to the
  browser's elevation service, which only answers for callers whose path the
  service accepts, so `v20` cookies usually stay undecryptable (`k20=0`).
- Close the browsers before running, or at least the profile you care about:
  a running browser keeps `Network\Cookies` locked and the raw copy of that
  profile is skipped.

## Build & toolchain

- MSYS2 mingw64 g++ only, never MSVC. `build.bat` probes `C:\msys64`,
  `Z:\msys64` and `C:\msys2` and overrides `CXX`/`RC`/flags on the `make`
  command line; `Makefile` on its own defaults to `C:/msys64/mingw64/bin/g++.exe`
  and `windres.exe`.
- `app.rc` embeds `app.manifest` as `RT_MANIFEST` (resource `1 24`) through
  `windres`. Without it the exe has no `requireAdministrator` level and UAC is
  never requested.
- Normal flow: `build.bat` (sets PATH, runs `make all`, launches the exe).
  `build.bat --no-run` builds only. The launch goes through `start /wait`
  because cmd cannot CreateProcess a `requireAdministrator` exe (error 740).
- Keep `-static -mwindows` in `CXXFLAGS`: the exe must stay self-contained and
  console-free.
- MSYS2 PATH is also needed at runtime for `winsqlite3.dll`; without it the code
  falls back to raw copies only.
- Gotcha: `Makefile` is not a dependency, so changing `CXXFLAGS`/`LDFLAGS`
  needs `make clean` first.
- Output binary: `DocFlow.Monitor.Lite.exe`.

## Run & observe

```powershell
.\DocFlow.Monitor.Lite.exe
```

Elevation comes from the embedded manifest, so a plain launch shows UAC and runs
as admin. Exit code `0` means a completed run; a crash dump goes to
`output/lite/browser-data/crash.txt`.

- Done = exit code `0`, no `crash.txt`, expected files present.
- Verify through `output/lite/` only — the process prints nothing.
- `output/lite/browser-data/dbg.txt` is the trace channel (`dbgLine`). Add temporary
  lines there instead of `printf`. Useful prefixes: `keys <BROWSER> ...`,
  `ck stats <BROWSER>/<profile> ...`, `raw:denied:<id>:<hex win32 error>`
  (`0x20` = still locked by the browser), `abe:*`, `octo-*`.
- `output/` is resolved from the executable's own folder, not the working
  directory: an elevated launch can inherit an unrelated cwd.

## Output contract

```
output/
  lite/
    <BROWSER>/<profile>/Cookies          raw database copy (unchanged)
    browser-data/
      cookie_<BROWSER>_<profile>_<tag>   cookie JSON per profile
      sys_<tag>                          host info, decrypted logins, timocom extract
      ff_logins_<profile>_<tag>          raw Firefox logins.json
      ff_key4_<profile>_<tag>            raw Firefox key4.db
      scr_<tag>                          BMP screenshot of the virtual screen
      octo/<BROWSER>_<profile>.json      Octo Browser import file
```

- The `lite/` level is part of the contract: `resolveOutputRoot()` returns
  `<exe dir>/output/lite` and everything below hangs off it.

- Raw copy: Chromium `Network\Cookies` first, legacy `Cookies` fallback; Firefox
  `cookies.sqlite`.
- Payload ids: `<prefix>_<BROWSER>_<profile>_7d4e91c2_<6 hex>`; `sys_`, `scr_`
  and Firefox ids carry the same tag. Profile spaces are dropped from ids,
  Windows-invalid characters become `_`.
- Cookie and login payloads are only written when at least one row decrypted.
  Counters per profile go to `browser-data/dbg.txt`.
- Cookie JSON is intentionally *not* escaped (`host`/name/value bare) — that is
  the payload format. The Octo file *is* escaped and must stay valid JSON.
- Octo file: `output/lite/browser-data/octo/<BROWSER>_<profile>.json`, one per
  profile, stable name, `{"cookies":[{name,value,domain,hostOnly,path,secure,
  httpOnly,sameSite,session[,expirationDate],storeId}]}`.
- No manifest: the sink only writes files, nothing is indexed.

### Octo import

The Octo file uses the cookie-JSON schema Octo accepts: `domain`/`hostOnly`,
unix `expirationDate`, `session`, `sameSite`. Import one file into one dedicated
Octo profile and keep the proxy/IP and fingerprint close to the origin machine —
anything that binds the session to IP, UA or `localStorage` will still ask for a
fresh login.

## Hints

- `timocom` cookies are duplicated as a short `host|name=value` list in
  `sys_<tag>`.
- Login lines in `sys_<tag>` show the cipher prefix and encrypted length, so
  failed rows stay visible even when no plaintext is available.
- Firefox cookies are plaintext in `cookies.sqlite`; only Chromium paths need
  key material.
- Delete `output/lite/` between test runs — payload names carry a random tag and
  accumulate.

## Project layout

| Path | Purpose |
|---|---|
| `main.cpp` | the whole tool: discovery, key unwrap, SQLite reader, AES-GCM, serialisers |
| `app.manifest`, `app.rc` | embedded manifest (`requireAdministrator`) |
| `build.bat`, `Makefile` | mingw64 build |
| `AGENTS.md` | this file |

## Architecture (top to bottom in `main.cpp`)

| Section | Role |
|---|---|
| `PayloadSink` | writes `output/lite/browser-data/<id>` |
| base64 / JSON string extraction | `Local State` field parsing |
| DPAPI | `CryptUnprotectData` wrapper |
| AES-256-GCM | `BCrypt` GCM open for `v10` / `v20` |
| text heuristic + host-hash strip | removes Chrome's 32-byte `SHA256(host_key)` prefix |
| App-Bound unwrap | SYSTEM token (`impersonateSystem`) → DPAPI → user DPAPI → `NCryptDecrypt` → XOR pad → GCM; `parseAppBoundPayload()` |
| elevator COM | `IElevator`/`IElevator2` fallback (`callElevator`, `elevatorDecrypt`) |
| `loadKeyStore` | routes: local chain, elevator, direct DPAPI |
| SQLite reader | dynamic `winsqlite3.dll`, private temp copy with `-wal`/`-shm` |
| row readers | `readChromiumCookies`, `readFirefoxCookies`, `readLogins` |
| serialisers | `serializeCookie` (payload), `serializeOctoCookie` (import file) |
| profile processing | `processCookies`, `processLogins`, `processFirefox`, per-browser loop |

Order matters: key store → profiles → logins → cookies → Firefox raw uploads
→ `sys_` bundle → screenshot. Keep it.

## Invariants

- Never crash: `std::filesystem` only with `error_code` overloads; missing
  browsers/profiles/files are skipped silently; top-level `try/catch` and
  `SetUnhandledExceptionFilter` stay in place.
- Never block forever on a locked database: the private temp copy is the only
  read path; a failed copy is a skipped profile. Every read/copy retries
  `ERROR_SHARING_VIOLATION` a few times first (`kLockRetries`, ~320 ms total) —
  bounded on purpose, a running browser never lets go.
- Keys are candidate lists (`KeyStore.k10` / `k20`), not single values — every
  candidate is tried until a GCM tag validates. Do not collapse them.
- Browser labels stay upper-case (`CHROME`, `EDGE`, `BRAVE`, `OPERA`,
  `FIREFOX`); they are part of the file names.
- `sys_` bundle order: host block, login sections, `timocom` sections, debug
  tail. `timocom` matching is lower-case host substring, value cut at 60 chars.

## Gotchas

- Chrome/Edge open `Network\Cookies` with an exclusive share mode while running,
  so that profile is skipped entirely: no raw copy, no cookie payload, and
  `raw:denied:...:00000020`. Secondary profiles (`Profile 2`) stay readable.
  On Chrome 158 even a `FILE_READ_DATA`-only handle fails with
  `ERROR_SHARING_VIOLATION`, so closing the browser is mandatory, not optional.
- `Profile 2` cookies encrypted under a key that was later regenerated are
  undecryptable for the tool *and* the browser: `k20` unwraps cleanly
  (`abe:key-ok`) yet every `v20` row fails (`fail=` equals `total=`).
- Edge's App-Bound payload differs: the decrypted content is the 32-byte key
  itself (`flag` 24), not an iv/ct/tag triple.
- The elevation service validates the caller path; an exe outside a browser
  install dir gets `kValidationDidNotPass` (`0x8004A007`). Keep the local chain
  primary.
- Do not add comments that name decompiled addresses unless useful; the code
  should read as a standalone project.
- `output/` and `*.exe` are git-ignored. The project is a git repository with
  `origin` = `https://github.com/tatv93/Monitor.git` on `master`; commit and
  push only when asked, and never `git init`.
- No tests, no CI, no package manager. Verification is: build clean, run, check
  `output/`.

## Done checklist

1. `build.bat --no-run` exits `0` with no new warnings.
2. Run elevated, exit `0`, no `crash.txt`.
3. `output/lite/browser-data` has `cookie_*`, `sys_*`, `scr_*` and `octo/*.json`.
4. Raw copies under `output/lite/<BROWSER>/<profile>/` are unchanged in behaviour.
5. `dbg.txt` shows `k20=32` for at least one browser and no new `fail=` spikes.
