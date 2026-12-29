# Third-party notices

PrivateVault's own code is under the Business Source License 1.1
([LICENSE](LICENSE)), except for the parts that [LICENSING.md](LICENSING.md)
lists as open.
This file lists the code by others that this repository, the Python package
or the container image includes, with the notices its licences require.

Python, npm and Rust packages that a package manager installs keep their own
licence files where they are installed, and are not repeated here. The
exception is psycopg: the container image installs it by default, under a
copyleft licence, so its terms and where to get its source are stated below.
`tests/test_third_party_notices.py` keeps this file in step with the code.

## @noble/hashes 2.4.0, @noble/curves 2.4.0 and @noble/post-quantum 0.7.1

Bundled into `agent_dna/mcp_control/browser/crypto.js` by
`tools/browser_check` (ADR 0062). The bundle ships in the Python package and
the container image, and is inlined into `docs/mcp-control/verify.html` and
every report check page made from it. The bundle's first comment carries this
licence too, so every copy has it.

```text
The MIT License (MIT)

Copyright (c) 2022 Paul Miller (https://paulmillr.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the “Software”), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

@noble/post-quantum has the same licence with the line
`Copyright (c) 2024 Paul Miller (https://paulmillr.com)`.

## Apache Fineract 1.11.0

`pilot/fineract/01-init.sh` is the file
config/docker/postgresql/docker-entrypoint-initdb.d/01-init.sh of Fineract's
1.11.0 release, with its licence header kept. The Fineract pilot is not in
the Python package or the container image.

Licence: the Apache License 2.0, the licence in [LICENSE](LICENSE).
Fineract's notice (`NOTICE_SOURCE` at 1.11.0):

```text
Apache Fineract
Copyright 2008-2021 The Apache Software Foundation

This product includes software developed by The Apache Software
Foundation (http://www.apache.org/).
```

## psycopg, psycopg-binary and psycopg-pool

The container image installs these by default (`PV_DB_PACKAGES` in
`Dockerfile`). The Python package installs them only with its `postgres`
or `dev` extra.

- Licence: GNU Lesser General Public License v3.0 only (LGPL-3.0-only), which
  incorporates the GNU General Public License v3.0
  (<https://www.gnu.org/licenses/gpl-3.0.txt>).
- Copyright (C) 2020 The Psycopg Team (psycopg-pool: 2021); some files carry
  later years.
- The licence text is installed with each package. In the image:
  `/usr/local/lib/python3.12/site-packages/<package>-<version>.dist-info/licenses/LICENSE.txt`.
- The version in an image:
  `docker run --rm --entrypoint pip <image> show psycopg psycopg-binary psycopg-pool`.
- Source of every version: <https://github.com/psycopg/psycopg>, tagged per
  release; psycopg and psycopg-pool also publish source distributions on
  <https://pypi.org/project/psycopg/> and <https://pypi.org/project/psycopg-pool/>.
- psycopg-binary also contains libpq and the libraries it needs (OpenSSL,
  Kerberos, LDAP, SASL and others), each under its own licence. The wheel
  lists them in `psycopg_binary-<version>.dist-info/sboms/`.

## Archivo

`demos/showcase/archivo.woff2` is the Archivo typeface, Latin subset, from the
npm package @fontsource-variable/archivo 5.3.1, under the SIL Open Font
License 1.1. Copyright 2020 The Archivo Project Authors
(https://github.com/Omnibus-Type/Archivo). The full licence is next to it in
`demos/showcase/archivo-OFL.txt`. Only the repository includes it, not the
Python package or the container image.
