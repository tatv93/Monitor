# AGENTS.md

## Toolchain & build

- Build with MSYS2 mingw64 g++ only (hardcoded in Makefile), not MSVC (also installed but unused).
- Standard build+run: `build.bat` (sets PATH to `C:\msys64\mingw64\bin;C:\msys64\usr\bin`, runs `make all`, then runs the exe).
- Keep `-static -mwindows` in CXXFLAGS — the exe must be self-contained (no MSYS2 DLLs) and windowless (GUI subsystem, no console).
- Gotcha: editing Makefile variables does NOT trigger a rebuild (Makefile isn't a dependency). Run `make clean` first after changing CXXFLAGS.
- Output binary: `DocFlow.Monitor.Lite.exe`. `make run` also works with PATH set.

## App behavior

- `main.cpp` raw-copies browser cookie files (no parsing) to `output/{browser}/{profile}/{filename}`:
  - Chromium: Chrome/Edge/Brave `%LOCALAPPDATA%\<browser>\User Data\{profile}\Network\Cookies` (legacy `Cookies` fallback)
  - Firefox: `%APPDATA%\Mozilla\Firefox\Profiles\{profile}\cookies.sqlite`
- Must never crash: all `std::filesystem` calls use `error_code` overloads; top-level `try/catch`; missing browsers/files are silently skipped.
- Runs silently: no console, no logging output. Verify success by checking `output/` contents and exit code, not stdout.

## Repo facts

- Not a git repository. Never init or commit (user manages that themselves).
- No tests, no CI, no package manager — verification is just building and running the exe.
