# wolfHSM SBOM

A public POSIX build can write a CycloneDX 1.6 file and an SPDX 2.3 file.
This repository does not contain the generator. The generator is the
`tools/sbom` directory in a wolfSSL tree, which is a copy of
[wolfssl-compliance-tooling](https://github.com/wolfSSL/wolfssl-compliance-tooling).

## Build

From the repository root:

```
make sbom
```

This command writes the library SBOM and the test-program SBOM in `test/`.

You can run the same targets in one directory:

```
make -C test sbom
make -C test sbom-app
```

These directories have the same pair of targets:

- `benchmark`
- `examples/posix/wh_posix_server`
- `examples/posix/wh_posix_client`
- `test-refactor/posix`
- `tools/whnvmtool`

`WOLFSSL_DIR` is the wolfSSL tree the build already uses. From `test/` the
default is `../../wolfssl`. That tree must contain
`tools/sbom/build/sbom.mk`. wolfSSL master has this directory. The wolfSSL
5.9.4 release does not.

When that file is missing, set `SBOM_TOOLKIT` to a checkout of
wolfssl-compliance-tooling:

```
make sbom SBOM_TOOLKIT=/path/to/wolfssl-compliance-tooling
```

`make sbom` stops with the line `See docs/SBOM.md` when neither path exists.
`make` and `make clean` do not need the generator.

`WOLFSSL_LIB=1` links an installed wolfSSL and does not define
`WOLFSSL_USER_SETTINGS`. The generator would add that macro itself, so
this build expands `wolfhsm/wh_settings.h` with the real flags and passes
that dump. The header then includes the installed `wolfssl/options.h`.

`NOCRYPTO=1` records no wolfSSL dependency. The generator is still required.

```
make -C test sbom NOCRYPTO=1 WOLFSSL_DIR=/path/to/wolfssl
```

## Contents

The library SBOM lists `src/*.c` and `port/posix/*.c`. It does not hash the
static archive. That archive also contains wolfSSL objects.

The program SBOM lists the C files of that program. It omits the wolfHSM
library, the POSIX port, and wolfSSL.

The settings header is `wolfhsm/wh_settings.h`. The record keeps macros that
start with `WOLFHSM_`.

The package version comes from the `wolfHSM Release` line in `ChangeLog.md`.

The license id is `GPL-3.0-or-later`.

## Ports

A port directory with no public Makefile has no SBOM target.

## Check

The checker ships in the same wolfSSL tree:

```
python3 "$WOLFSSL_DIR/tools/sbom/validate_sbom.py" \
  --name-prefix wolfhsm FILE...
```
