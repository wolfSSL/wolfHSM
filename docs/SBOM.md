# wolfHSM SBOM

A public POSIX build can write a CycloneDX 1.6 file and an SPDX 2.3 file
for the wolfHSM library. This repository does not contain the generator.
The generator is the `tools/sbom` directory in a wolfSSL tree, which is a
copy of
[wolfssl-compliance-tooling](https://github.com/wolfSSL/wolfssl-compliance-tooling).

## Build

From the repository root:

```
make sbom
```

This command writes the library SBOM in `test/`.

The same target is available in these directories. Each directory records
its own `-D` flags:

- `benchmark`
- `examples/posix/wh_posix_server`
- `examples/posix/wh_posix_client`
- `test-refactor/posix`
- `tools/whnvmtool`

`WOLFSSL_DIR` is the wolfSSL tree the build already uses. From `test/` the
default is `../../wolfssl`. That tree must contain
`tools/sbom/build/sbom.mk` and `wolfssl/version.h`. wolfSSL master has
`tools/sbom`. The wolfSSL 5.9.4 release does not.

When `tools/sbom` is missing, set `SBOM_TOOLKIT` to a checkout of
wolfssl-compliance-tooling:

```
make sbom SBOM_TOOLKIT=/path/to/wolfssl-compliance-tooling
```

The version in the document comes from `wolfssl/version.h` under
`WOLFSSL_DIR`. `make sbom` stops when that file is missing.

`make sbom` stops with the line `See docs/SBOM.md` when the generator is
missing. `make` and `make clean` do not need the generator.

`WOLFSSL_LIB=1` links an installed wolfSSL and does not define
`WOLFSSL_USER_SETTINGS`. This build expands `wolfhsm/wh_settings.h` with
the build `-D` and `-I` flags and passes that dump. The header then
includes `wolfssl/options.h`.

An install prefix contains the headers and does not contain `tools/sbom`.
Point `SBOM_TOOLKIT` at the generator. Point `WOLFSSL_DIR` at the directory
that contains `wolfssl/version.h`. For an install, that directory is the
`include` directory.

`NOCRYPTO=1` records no wolfSSL dependency. The generator is still required.

```
make -C test sbom NOCRYPTO=1 WOLFSSL_DIR=/path/to/wolfssl
```

## Contents

The SBOM lists `src/*.c` and `port/posix/*.c`. It does not hash the static
archive. That archive also contains wolfSSL objects.

The settings header is `wolfhsm/wh_settings.h`. The record keeps macros that
start with `WOLFHSM_`.

The package version comes from the `wolfHSM Release` line in `ChangeLog.md`.

The license id is `GPL-3.0-or-later`.

The test programs, the benchmark, and the examples have no SBOM. Those
programs are not the library a customer ships.

## Ports

A port directory with no public Makefile has no SBOM target.

## Check

The checker ships in the same wolfSSL tree:

```
python3 "$WOLFSSL_DIR/tools/sbom/validate_sbom.py" \
  --name-prefix wolfhsm FILE...
```
