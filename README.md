# libmvt

Kotlin Multiplatform library to scan acquisitions following the [MVT](https://docs.mvt.re/en/latest/) framework approach.
The library is used by [Bugbane](https://github.com/osservatorionessuno/bugbane) but can also be used standalone.

Currently the library is in alpha phase and fast-moving development so:
- no Maven pre-compiled package is available
- no standalone package is available
- API interfaces are unstable and can change heavily between versions
- expect bugs

## Standalone (CLI)

Run analysis on an AndroidQF output directory or zip (same flow as Bugbane, without Android):

```bash
./gradlew jvmRun --args="[--indicators <dir>] <path-to-directory-or.zip>"

# Alternatively, after installDist:
./build/install/libmvt-jvm/bin/libmvt [--indicators <dir>] <directory-or.zip>
```

Parse an **unpacked** iOS sysdiagnose directory (host unpacks `.tar.gz` first):

```bash
./gradlew jvmRun --args="--sysdiagnose [--indicators <dir>] <path-to-unpacked-sysdiagnose>"

# Alternatively:
./build/install/libmvt-jvm/bin/libmvt --sysdiagnose [--indicators <dir>] <unpacked-sysdiagnose-dir>
```

## Build, test & install

```bash
./gradlew jvmTest build installJvmDist
```
