# ExtremeDumper (mefkureci fork)

Advanced .NET assembly dumper. This is a maintained fork of
[wwh1004/ExtremeDumper](https://github.com/wwh1004/ExtremeDumper), updated for current libraries and hardened for
use in isolated malware-analysis and CTF environments.

> ⚠️ Run it only inside an isolated VM. Dumping, AntiAntiDump and the loader hook start or inject into untrusted
> processes, which can run hostile code.

## What this fork changes

- Targets **.NET Framework 4.7.2**, **.NET 8** and **.NET 10** (`net472;net8.0-windows;net10.0-windows`); the
  injected AntiAntiDump core targets `net35;net8.0`.
- Updated to **dnlib 5** and **Microsoft.Diagnostics.Runtime 3.1.x**.
- Hardened dump pipeline — see `docs/tutorials/` for each change, with the failing-then-passing tests behind it:
  - Robust dumping of modules with broken headers, guard pages and over-long names.
  - PE and COR20 header repair for modules whose headers were erased after loading.
  - AntiAntiDump channel fixes (parallel requests, immediate hit-trigger capture, correct metadata streams).
  - Loader-hook fixes (long paths, parallel loads, no handle inheritance) and an isolated fast-dump folder.
  - A clear error (instead of a crash) when AntiAntiDump is used on a CoreCLR process.
- CI (GitHub Actions) builds all targets and runs dump / loader-hook / AntiAntiDump tests against real processes.

## Features

- List processes and highlight .NET processes.
- List modules in a process and highlight .NET modules.
- Walk memory pages and dump all valid .NET assemblies (process dump), with a `dump.json` recording each file's
  SHA-256, size, source address and whether it was complete or repaired.
- Dump a single module from the modules view.
- Inject a .NET assembly into a process (**.NET Framework CLR 2.x / 4.x only**).
- AntiAntiDump mode: inject a core DLL into the target and read metadata from CLR internals to defeat anti-dump
  protection (**.NET Framework only**; CoreCLR is not supported yet).
- .NET assembly loader hook: start a program and save assemblies loaded via `Assembly.Load(byte[])`
  (**.NET Framework targets**; also usable via `version.dll` hijack).

## Known limitations

- AntiAntiDump and the loader hook support .NET Framework targets only, not CoreCLR (.NET Core / .NET 5+).
- Injection is CLR 2.x / 4.x only; there is no .NET Core injection.
- `BatchDumper`, `ObfuscationAnalyzer` and `RuntimeAnalyzer` are **experimental and not wired into the UI** yet;
  treat them as work in progress.
- JIT-time IL capture (for methods whose body is only produced at JIT time) is not implemented.

## Build

Requires Visual Studio 2022 with the .NET 8 and .NET 10 SDKs and the Windows SDK (for the native loader hook).

```
dotnet build ExtremeDumper.sln -c Release
```

The native `ExtremeDumper.LoaderHook` project is built with MSBuild (see `.github/workflows/build.yml`).

## Downloads

Built by GitHub Actions on every push; download the artifact from the
[Actions tab](https://github.com/mefkureci/ExtremeDumper/actions) of this fork.

## License

See the LICENSE file. Original work by wwh1004; this fork keeps that license.

## Credits

- Original author: wwh1004
- Fork and hardening: mefkureci
- Libraries: dnlib, Microsoft.Diagnostics.Runtime, NativeSharp, Ookii.Dialogs, Costura.Fody — see package
  references for individual licenses.
