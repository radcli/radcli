![Tests](https://github.com/radcli/radcli/actions/workflows/tests.yaml/badge.svg?branch=master)

# The radcli library

## Introduction

The radcli library is a library for writing RADIUS Clients. The library's
approach is to allow writing RADIUS-aware application in less than 50 lines
of C code. It was based originally on freeradius-client and radiusclient-ng
and is source compatible with them.


## Background

A modern RADIUS client library was missing: one with asynchronous request
handling for event-driven applications, RFC 5176 Dynamic Authorization
(CoA/Disconnect) support, and native handling of modern RADIUS attributes
(RFC 8044 types, 64-bit counters). radcli2 fills that gap, alongside a
documented API, a test suite, and support for TCP, TLS and DTLS transport.


## About the radcli2 API

`libradcli2` is a rewrite of the original API, developed with human
direction and AI agent assistance. Its goals are to:

- make the library safer to use, with safer internal handling of data;
- support secure transport layer by design (TLS/DTLS);
- be extendable without breaking the ABI, so that security and bug fixes
  can be delivered without requiring applications to recompile;
- bring modern RADIUS features not present in the original library, such
  as CoA/Disconnect (RFC 5176) and RFC 8044 attribute types, while
  allowing further protocol enhancements without ABI breakage;
- provide an asynchronous API by design.

- **New code:** should use `libradcli2` (`#include <radcli/radcli2.h>`). It's
  built around opaque, forward-compatible structures, supports RFC 5176 (CoA/
  Disconnect), RFC 8044 attribute types, and asynchronous request handling.
  See `src/radexample.c` and `src/radexample-async-dae.c` (async).
- Porting legacy code to the radcli2 API? See `doc/migration-guide.md`.

## Documentation

Documentation and examples are available at:
https://radcli.github.io/radcli/

## Compilation

radcli uses [Meson](https://mesonbuild.com/) as its build system.

```
meson setup build
ninja -C build
sudo ninja -C build install
```

Required dependencies (Fedora/RHEL pkg):
```
dnf install -y meson ninja-build nettle-devel gnutls-devel libabigail doxygen doxy2man
```

Useful `meson setup` options (`-Doption=value`):
- `-Dtls=disabled` — disable TLS/DTLS (GnuTLS dependency)
- `-Dlegacy-compat=true` — install freeradius-client/radiusclient-ng compat headers and `.so` symlinks
- `-Ddocs=disabled` — skip Doxygen/doxy2man man page generation

See [`AGENTS.md`](AGENTS.md) for testing, ABI-check, and other maintainer commands.

## Contributing/Submitting pull requests

For adding new features or extending functionality in addition to the code,
please also submit a test program which verifies the correctness of operation.
See `tests/` and `.github/workflows` for the existing test suite.

## AI Assistance Policy

AI tool use is assumed and does not require disclosure, but every line you
submit is your responsibility regardless of how it was generated. Follow the
guidance in [`AGENTS.md`](AGENTS.md) and load the matching persona from
`contrib/ai/personas/` (`radcli-contributor` for external contributors,
`radcli-core-dev` for maintainers) before starting AI-assisted work.



## Bug reporting

Please use the issue tracker at:
https://github.com/radcli/radcli/issues


## Web Site

The web site https://radcli.github.io/radcli is the primary web-site for
radcli and is generated from the `doc/` Doxygen output and `doc/web/`.

The site is deployed to GitHub Pages automatically whenever a GitHub release
is published (`.github/workflows/web.yaml`). To re-publish without a new
release, run the "Web site" workflow manually from the Actions tab, selecting
the release tag under "Use workflow from".

To preview the site locally, run:
```
ninja -C build web
```
This regenerates the Doxygen HTML and assembles it with `doc/web/` in
`build/web/`.
