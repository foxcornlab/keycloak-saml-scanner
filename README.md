# `keycloak-saml-scanner`

Per-`CVE` triage for three `Keycloak` account-takeover flaws: `CVE-2026-127227` (`CVSS 9.6`, identity-brokering takeover, fixed `26.8.3`), `CVE-2026-117691` (`CVSS 9.1`, `SAML` signature bypass, fixed `26.8.2`), and `CVE-2026-114461` (`CVSS 8.1`, `WebAuthn` passwordless substitution, same fix as `CVE-2026-127227`). Give it a version you own, an install directory, or a base `URL`, and it grades each `CVE` separately. It never attempts a broker login, never swaps a session user, never sends a `SAML` message, never logs in.

`v2` exists because `v1` graded `26.8.2` as `PATCHED`, and `26.8.2` is exactly the build open to the `9.6` broker flaw. A build patched for the first `CVE` reading as safe while open to its successor is the trap. No single verdict here calls `26.8.2` clean.

## `The flaws`

`CVE-2026-127227` is improper enforcement of a behavioural workflow (`CWE-841`) in identity brokering. When a brokered login finished, `Keycloak` recorded that the flow was done without tracking which user completed it. An attacker with a valid account at any configured external identity provider (`OIDC`, `SAML`, `Google`, `GitHub`, `Entra ID`, any protocol) can swap the session user and finish the login as any local user, realm admin included: username only, no password, no `MFA`, no victim interaction. Disclosed and fixed `15 December 2026`. A public `PoC` appeared within a day (`16 December`), `CERT-EU` issued advisory `2026-029` on `17 December`, and on `20-21 December` responders were reported to be investigating intrusions where this is the suspected entry point. Exploitation is suspected, not confirmed: neither `Red Hat` nor `CISA` has confirmed it, and it is not in `CISA KEV` as of the `22 December 2026` catalog. `Red Hat` lists no workaround. `Censys` counted `94,906` internet-facing web properties running `Red Hat Keycloak` or `SSO` (web properties, not hosts).

`CVE-2026-117691` is improper verification of cryptographic signature (`CWE-347`) in the `SAML HTTP-Redirect` binding: percent-encoded parameter names (`%53AMLResponse`) are processed while signature verification only checks literal names, so a crafted unsigned message placed before the signed one is acted on instead. Only `SAML` use is exposed.

`CVE-2026-114461` is the same selected-user-can-change root cause in the `WebAuthn` passwordless authenticator, closed by the same fix commit and the same fixed builds as `CVE-2026-127227`. It is graded here so it is not silently dropped.

## `Correction: the RHBK backports do carry the SAML fix`

`v1` of this scanner said the `26.6.9` / `26.4.18` backports lacked the `SAML` fix, following a `6 November 2026` phasetwo note. That is wrong. `Red Hat` shipped both on `7 November 2026`: `RHSA-2026:96037` (`26.4.18`) and `RHSA-2026:96040` (`26.6.9`) explicitly list `CVE-2026-117691`, and `NVD` marks both builds unaffected. The phasetwo note predates those shipments. There are no community builds at those numbers, so `v2` grades by product line (`--product community|rhbk|rh-sso`, auto-detected from a `redhat` suffix), not by version alone.

## `The traps: per-CVE grades`

| `Signal` | `CVE-2026-117691` | `CVE-2026-127227` / `CVE-2026-114461` | `Why` |
| --- | --- | --- | --- |
| community `26.8.4`+ | `PATCHED` | `PATCHED` | `26.8.4` (`21 December 2026`) is the upgrade target: `18` further security fixes (`15 Keycloak`, `3 Undertow`) on top of `26.8.3` |
| community `26.8.3` | `PATCHED` | `PATCHED`, go to `26.8.4` | Fixed for these `CVE`s, not the end state |
| community `26.8.2` | `PATCHED` | `VULNERABLE` | The `SAML` fix release is the broker-flaw build. `--saml-usage no` does not clear it: `OIDC`-only brokering is still exposed |
| community `26.8.0` / `26.8.1` | `VULNERABLE` | `VULNERABLE` | `26.8.0` also carries the `;` separator variant fixed in `26.8.1` |
| community `26.7.x` | `VULNERABLE` | `VULNERABLE` | End of life, no fix on line; upgrade path is `26.8.4` |
| community `26.6.x` / `26.4.x` | `VULNERABLE` | `VULNERABLE` | No community fix on those lines. If the build is actually `RHBK`, re-run with `--product rhbk` |
| `RHBK 26.6.9` / `26.4.18` | `PATCHED` | `VULNERABLE` | `SAML` fix carried (see correction above); broker fix needs `26.6.10` / `26.4.19` |
| `RHBK 26.6.10` / `26.4.19` | `PATCHED` | `PATCHED` | Fixed builds, `15 December 2026` |
| `RH-SSO 7.6.x` below `7.6.15` | `PATCHED` (unaffected) | `VULNERABLE` | Separate product line, graded on its own table, never on `26.x` |
| `RH-SSO 7.6.15`+ | `PATCHED` | `PATCHED` | Fixed build |
| below `26.4`, or any snapshot | `UNKNOWN` | `UNKNOWN` | No affected-version data and no fix for those lines. `UNKNOWN` is not clean |

Affected-range honesty: `Keycloak` has not stated the oldest affected upstream version for `CVE-2026-127227`; release notes name `26.8.2`. This tool invents no lower bound: `26.4` through `26.8.2` grade `VULNERABLE` (the `RHBK` and `RH-SSO` fixes on older lines show the code predates `26.8`), below `26.4` grades `UNKNOWN`.

Preconditions are separate inputs and never read as patched: `--saml-usage no` clears only the `SAML` flaw, `--brokering no` (no external `IdP` configured) clears only the broker flaw, `--webauthn no` clears only the `WebAuthn` flaw. A cleared flaw grades `NOT-EXPOSED` with the version still shown behind the fix.

Hunt note: `Keycloak` does not store login events by default, so a patched grade says nothing about December logins. If brokering was on while unpatched, review `IdP`, proxy, and admin-event logs since `15 December 2026`, plus administrator logins, new users, and client or identity-provider changes.

## `What it checks`

- `A version you supply` (`--version 26.8.2`): per-`CVE` grades for your product line
- `Product line` (`--product community|rhbk|rh-sso`): default `auto` (`rhbk` if the version carries a `redhat` suffix, else community)
- `Posture` (`--saml-usage`, `--brokering`, `--webauthn`, each `yes|no|unknown`): precondition inputs, default `unknown`, which keeps the `VULNERABLE` grade and tells you to confirm
- `A version from a file` (`--version-file version.txt`): first line, or the `version=` line of `keycloak-version.properties`
- `An install directory` (`--local /opt/keycloak`): `bin/kc.sh --version`, jar properties, jar filenames, or directory name; source disagreement is reported, never silently picked
- `A live Keycloak you own` (`--url https://id.example.com`): plain unauthenticated `GET`s of the welcome and login pages, reading the version in its own theme resource URLs (`resources/26.8.2/...`), plus the `OIDC` discovery document to confirm it is `Keycloak`. No login, no form, no broker flow
- `An offline inventory` (`--inventory-json keycloak.json`): `{label, version|path}` entries, each optionally carrying `product`, `saml`, `brokering`, `webauthn`
- `The CVE summary` (`--list`)

## `Usage`

```sh
# the trap: SAML-patched, broker-vulnerable
python3 keycloak_saml_scanner.py --version 26.8.2 --brokering yes

# fixed, current target
python3 keycloak_saml_scanner.py --version 26.8.4

# RHBK: SAML-patched, broker-vulnerable until 26.6.10
python3 keycloak_saml_scanner.py --version 26.6.9 --product rhbk

# RH-SSO on its own line
python3 keycloak_saml_scanner.py --version 7.6.14 --product rh-sso

# no external IdP: broker flaw not reachable, still not patched
python3 keycloak_saml_scanner.py --version 26.8.2 --brokering no --webauthn no

# install directory / live server you own / fleet file
python3 keycloak_saml_scanner.py --local /opt/keycloak --brokering yes
python3 keycloak_saml_scanner.py --url https://id.example.com --brokering yes
python3 keycloak_saml_scanner.py --inventory-json keycloak.json

# machine-readable, and the summary
python3 keycloak_saml_scanner.py --version 26.8.2 --json
python3 keycloak_saml_scanner.py --list
```

Exit codes: `0` = nothing vulnerable found, `2` = vulnerable finding, `1` = scan error. `UNKNOWN` and `NOT-EXPOSED` do not change the exit code, and neither is clean.

## `Tests`

```sh
python3 -m unittest discover -s tests -v
```

`57` tests, all passing: the `26.8.2` per-`CVE` split, `26.8.3` patched-but-target-`26.8.4`, `RHBK 26.6.9` / `26.4.18` `SAML`-patched and broker-vulnerable, `RH-SSO 7.6` on its own line, precondition inputs (`--saml-usage no` never clears the broker flaw), `UNKNOWN` below `26.4` and for snapshots, version extraction, local detection including source disagreement, `CLI` exit codes, `JSON`, inventory, and mock-server `--url` probes.

## `Sources`

- `Red Hat` `CVE-2026-127227` record and errata: `CVSS 3.1 9.6`, `CWE-841`, fixed community `26.8.3`, `RHBK 26.4.19` / `26.6.10`, `RH-SSO 7.6.15`, no workaround
- `Keycloak 26.8.3` release notes, `15 December 2026`; `26.8.4` release notes, `21 December 2026`: `18` further security fixes
- `CERT-EU` advisory `2026-029`, `17 December 2026`; `BleepingComputer`, `20-21 December 2026`: suspected intrusions under investigation, exploitation not confirmed
- `Censys` advisory, `18 December 2026`: public `PoC` since `16 December`, `94,906` internet-facing web properties, no vendor or government exploitation report at that date
- `RHSA-2026:96037` / `RHSA-2026:96040`, issued `7 November 2026`, and `NVD CVE-2026-117691`: `RHBK 26.4.18` / `26.6.9` carry the `SAML` fix (the `v2` correction)
- `Keycloak 26.8.2` release notes, `5 November 2026`, and `GHSA-c85j-3hq2-q6wj`: the `SAML` fix, no affected-version data in the advisory

Disagreements, stated plainly. Some trackers label `CVE-2026-127227` actively exploited; `Red Hat` and `CISA` have not confirmed exploitation and it is absent from the `22 December 2026 KEV` catalog, so this tool says suspected. The `26.8.3` changelog title ("account takeover in `26.8.2`") suggests a narrow window, while the `RHBK` and `RH-SSO` fixed builds show older lines affected; this tool follows the fixed-build evidence and invents no lower bound. No `nuclei` template for `CVE-2026-127227` was found on `23 December 2026` (code search, `0` results).

## `Disclaimer`

Defensive triage only, for systems you own or are authorised to assess. This tool detects exposure from version strings you supply or from version information a `Keycloak` server publishes about itself. It does not exploit anything, and it is not a substitute for the vendor update or a compromise review.

## `Thanks to`

- The `Keycloak` and `Red Hat` teams for the advisories and fixed builds
- `Mayssen Aidoudi` (`Think-it GmbH`) for reporting the `SAML` flaw
- `Eldar Zeynalli` (`GMO Flatt Security`) and `Gokulnath Rajendran` for reporting the broker flaw

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
