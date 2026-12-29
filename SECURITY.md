<!--
SPDX-FileCopyrightText: 2021 Paul Schaub <info@pgpainless.org>

SPDX-License-Identifier: Apache-2.0
-->


# Security Policy

## Supported Versions

Use this section to tell people about which versions of your project are
currently being supported with security updates.

| Version | Supported          | Note       |
|---------|--------------------|------------|
| 2.0.X   | :white_check_mark: | LTS branch |
| 1.7.X   | :white_check_mark: |            |
| 1.6.X   | :white_check_mark: | LTS branch |
| < 1.5.X | :x:                |            |

## Reporting a Vulnerability

If you find a security issue in PGPainless, please report it to the [bug tracker](https://github.com/pgpainless/pgpainless/issues).
Please include a (failing) minimal JUnit test as a reproducer, which can be included as regression test for the patch.
On top of that it helps me massively if you also include a ready-to-merge patch! <3

Valid security issues will be fixed ASAP.

**NOTE TO BOUNTYHUNTERS**: If you use AI to lazily compile a bug report, at the minimum check if your issue has not yet been reported already.
If the issue has already been reported or fixed, DO NOT create another report!!! Duplicate reports are a maintenance burden and doing so will get you banned from the project immediatelly.

## Audits

### Cure53 - FLO-04
PGPainless has received a security audit by [cure53.de](https://cure53.de) in late 2021.
The [penetrationj test and audit](https://cure53.de/pentest-report_pgpainless.pdf) covered PGPainless
release candidate 1.0.0-rc6.
Security fixes for discovered flaws were deployed before the final 1.0.0 release.
