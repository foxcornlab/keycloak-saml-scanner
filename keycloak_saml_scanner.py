#!/usr/bin/env python3
"""Detection-only per-CVE triage for Keycloak account-takeover flaws.

Three flaws, graded separately, because a build patched for one can still
be open to the next:

CVE-2026-117691 (CVSS 9.1, CWE-347): signature bypass in the SAML
HTTP-Redirect binding. Keycloak processes percent-encoded query parameter
names (``%53AMLResponse``) while signature verification only checks literal
names, so an unauthenticated attacker supplies a crafted unsigned SAML
message and the server acts on it instead of the signed one. Only realms
using SAML are exposed. Fixed in community 26.8.2 (5 November 2026), and
in Red Hat build of Keycloak (RHBK) 26.4.18 / 26.6.9 (RHSA-2026:96037 /
96040, 7 November 2026). Correction to v1 of this scanner: those RHBK
backports DO carry the SAML fix; the phasetwo note v1 relied on predates
the Red Hat shipments. There are no community builds at 26.4.18/26.6.9,
so grading is by product line, not version alone.

CVE-2026-127227 (CVSS 3.1 9.6, CWE-841): identity-brokering account
takeover. On post-broker-login completion Keycloak recorded that the flow
finished without tracking which user completed it, so an attacker with a
valid account at a configured external identity provider (OIDC, SAML,
Google, GitHub, Entra ID, any protocol) can swap the session user and
finish the login as any local user, realm admin included: username only,
no password, no MFA, no victim interaction. Disclosed and fixed
15 December 2026: community 26.8.3, RHBK 26.4.19 / 26.6.10, Red Hat
Single Sign-On (RH-SSO) 7.6.15. No workaround. A public PoC appeared
16 December; incident responders were reported on 20-21 December to be
investigating intrusions where this is the suspected entry point.
Exploitation is suspected, not confirmed: neither Red Hat nor CISA has
confirmed it and it is not in CISA KEV as of the 22 December 2026 catalog.
26.8.2, the SAML fix release, is VULNERABLE to this flaw. That is the
whole point of per-CVE grading: no single verdict may call 26.8.2 clean.

CVE-2026-114461 (CVSS 8.1): WebAuthn passwordless identity substitution,
same root cause, closed by the same fix commit and the same fixed builds
as CVE-2026-127227. Graded here too so it is not silently dropped.

26.8.3 fixes CVE-2026-127227 but is not the end state: 26.8.4 shipped
21 December 2026 with 18 further security fixes (15 Keycloak, 3 Undertow).
26.8.3 grades PATCHED for these CVEs with 26.8.4 named as the upgrade
target. Keycloak has not stated the oldest affected upstream version for
CVE-2026-127227 (26.8.2 is named; RHBK and RH-SSO fixes on older lines
show the code predates 26.8), so no lower bound is invented here: 26.4
through 26.8.2 grade VULNERABLE, below 26.4 grades UNKNOWN. 26.7 is end
of life with no fix; the upgrade path is 26.8.4.

This tool sends no payloads and no exploit traffic. It never attempts a
broker login, never swaps a session user, never sends a SAML message,
never logs in. The only network it touches is a plain unauthenticated GET
of public pages when you pass --url, to read the version Keycloak prints
in its theme resource URLs. A PATCHED grade says nothing about December
logins: Keycloak does not store login events by default, so review IdP,
proxy, and admin-event logs since 15 December 2026 if brokering was on.

Usage:
    python3 keycloak_saml_scanner.py --version 26.8.2 --brokering yes
    python3 keycloak_saml_scanner.py --version 26.8.4
    python3 keycloak_saml_scanner.py --version 26.6.9 --product rhbk
    python3 keycloak_saml_scanner.py --version 7.6.14 --product rh-sso
    python3 keycloak_saml_scanner.py --local /opt/keycloak --brokering yes
    python3 keycloak_saml_scanner.py --url https://id.example.com
    python3 keycloak_saml_scanner.py --inventory-json keycloak.json
    python3 keycloak_saml_scanner.py --list

Exit codes: 0 = nothing vulnerable found, 2 = vulnerable finding,
1 = scan error. UNKNOWN does not change the exit code, but it is not
clean. NOT-EXPOSED means the version is behind the fix but the operator
declared the precondition (SAML use, external IdP brokering, WebAuthn
passwordless) absent; it never reads as patched.
"""

import argparse
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

CVES = (
    {"id": "CVE-2026-117691", "cvss": "9.1", "name": "SAML redirect-binding signature bypass"},
    {"id": "CVE-2026-127227", "cvss": "9.6", "name": "identity-brokering account takeover"},
    {"id": "CVE-2026-114461", "cvss": "8.1", "name": "WebAuthn passwordless identity substitution"},
)
CVE_ID = "CVE-2026-127227"

VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")
RESOURCES_RE = re.compile(r"resources/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?)/")

# Fixed builds per product line.
# SAML: community 26.8.2; RHBK 26.4.18 / 26.6.9; RH-SSO 7 unaffected (NVD).
# Broker + WebAuthn: community 26.8.3 (target 26.8.4); RHBK 26.4.19 /
# 26.6.10; RH-SSO 7.6.15.
RHBK_SAML_FIXED = {(26, 4): (26, 4, 18), (26, 6): (26, 6, 9)}
RHBK_BROKER_FIXED = {(26, 4): (26, 4, 19), (26, 6): (26, 6, 10)}


def parse_version(raw):
    """Parse a Keycloak version string -> (tuple, kind, note).

    kind: "release", "rhbk" (redhat suffix), "snapshot", or None.
    """
    if raw is None:
        return None, None, "no version string supplied"
    text = str(raw).strip()
    if not text:
        return None, None, "empty version string"
    match = VERSION_RE.search(text)
    if not match:
        return None, None, "no x.y.z version in %r" % text
    version = tuple(int(match.group(i)) for i in (1, 2, 3))
    rest = text[match.end():]
    if "redhat" in text.lower():
        return version, "rhbk", "Red Hat build of Keycloak"
    if "-snapshot" in text.lower() or re.search(r"-\d{8,}", rest):
        return version, "snapshot", "snapshot build, fix presence depends on build date"
    return version, "release", ""


def _v(version):
    return ".".join(str(x) for x in version)


def _grade_saml(version, product):
    if product == "rh-sso":
        return "PATCHED", "Red Hat Single Sign-On 7 is unaffected by CVE-2026-117691 (NVD)"
    if product == "rhbk":
        fixed = RHBK_SAML_FIXED.get(version[:2])
        if fixed is None:
            if version >= (26, 8, 2):
                return "PATCHED", "at or above the 26.8.2 SAML fix"
            return ("UNKNOWN", "no RHBK SAML fix is published for the %s line; "
                    "RHBK fixes are 26.4.18 / 26.6.9" % _v(version[:2] + (0,)))
        if version >= fixed:
            return ("PATCHED", "RHBK %s carries the SAML fix (RHSA-2026:96037/96040); "
                    "correction: v1 of this scanner wrongly said the backports lacked it"
                    % _v(fixed))
        return "VULNERABLE", "RHBK SAML fix is %s" % _v(fixed)
    # community
    if version >= (26, 8, 2):
        return "PATCHED", "at or above the 26.8.2 SAML fix"
    if version >= (26, 8, 0):
        detail = "SAML fix only in 26.8.2"
        if version == (26, 8, 0):
            detail += " (26.8.0 also carries the `;` separator variant fixed in 26.8.1)"
        return "VULNERABLE", detail
    if version >= (26, 4, 0):
        detail = ("no community SAML fix on the %s line; upgrade to 26.8.4"
                  % _v(version[:2] + (0,)))
        if version[:2] in RHBK_SAML_FIXED:
            detail += (". If this is actually Red Hat build of Keycloak, re-run "
                       "with --product rhbk: RHBK %s does carry the fix"
                       % _v(RHBK_SAML_FIXED[version[:2]]))
        if version[:2] == (26, 7):
            detail += ". 26.7 is end of life"
        return "VULNERABLE", detail
    return ("UNKNOWN", "advisory carries no affected-version data below 26.4 and no "
            "fix exists for this line; assume exposure if SAML redirect binding "
            "is used and upgrade to 26.8.4")


def _grade_broker_like(version, product, cve):
    """CVE-2026-127227 and CVE-2026-114461 share fixed builds."""
    if product == "rh-sso":
        if version[:2] != (7, 6):
            return ("UNKNOWN", "RH-SSO fix is published for 7.6.15; no grading "
                    "data for the %s line" % _v(version[:2] + (0,)))
        if version >= (7, 6, 15):
            return "PATCHED", "at or above the RH-SSO 7.6.15 fix"
        return "VULNERABLE", "RH-SSO fix is 7.6.15"
    if product == "rhbk":
        fixed = RHBK_BROKER_FIXED.get(version[:2])
        if fixed is None:
            if version >= (26, 8, 3):
                return "PATCHED", "at or above the 26.8.3 fix"
            return ("UNKNOWN", "no RHBK fix is published for the %s line; RHBK "
                    "fixes are 26.4.19 / 26.6.10" % _v(version[:2] + (0,)))
        if version >= fixed:
            return "PATCHED", "at or above the RHBK %s fix" % _v(fixed)
        detail = "RHBK fix is %s" % _v(fixed)
        if version == RHBK_SAML_FIXED.get(version[:2]):
            detail += ("; this build is PATCHED for the SAML flaw but still "
                       "open to %s" % cve)
        return "VULNERABLE", detail
    # community
    if version >= (26, 8, 4):
        return "PATCHED", "at or above 26.8.4, the current upgrade target"
    if version >= (26, 8, 3):
        return ("PATCHED", "26.8.3 fixes %s, but 26.8.4 (21 December 2026) adds "
                "18 further security fixes; upgrade target is 26.8.4" % cve)
    if version >= (26, 4, 0):
        detail = "fix is 26.8.3, upgrade target 26.8.4"
        if version == (26, 8, 2):
            detail += ("; 26.8.2 is PATCHED for the SAML flaw and VULNERABLE "
                       "to %s" % cve)
        if version[:2] == (26, 7):
            detail += "; 26.7 is end of life with no fix on line"
        if version < (26, 8, 0):
            detail += ("; oldest affected upstream version is unstated, graded "
                       "vulnerable because RHBK/RH-SSO fixes on older lines show "
                       "the code predates 26.8")
        return "VULNERABLE", detail
    return ("UNKNOWN", "oldest affected upstream version is unstated and no fix "
            "exists for this line; assume exposure and upgrade to 26.8.4")


def grade_cves(version, kind, product):
    """Raw per-CVE grades before precondition inputs. Returns list of dicts."""
    out = []
    for meta in CVES:
        if version is None:
            verdict, detail = "UNKNOWN", "no version to grade"
        elif kind == "snapshot":
            verdict, detail = ("UNKNOWN",
                               "snapshot build of %s: fix presence depends on "
                               "build date; treat as unpatched until confirmed"
                               % _v(version))
        elif meta["id"] == "CVE-2026-117691":
            verdict, detail = _grade_saml(version, product)
        else:
            verdict, detail = _grade_broker_like(version, product, meta["id"])
        out.append({"cve": meta["id"], "cvss": meta["cvss"], "name": meta["name"],
                    "verdict": verdict, "detail": detail})
    return out


PRECONDITIONS = {
    "CVE-2026-117691": ("saml_usage",
                        "no SAML redirect binding in use, so this flaw is not "
                        "reachable here; the version is still behind the fix",
                        "confirm whether any realm brokers SAML or has a SAML "
                        "client on the HTTP-Redirect binding"),
    "CVE-2026-127227": ("brokering",
                        "no external identity provider configured for brokering, "
                        "so this flaw is not reachable here; the version is "
                        "still behind the fix and adding an IdP reopens it. "
                        "Note --saml-usage no does not clear this flaw: "
                        "OIDC-only brokering is still exposed",
                        "confirm whether any realm has an external identity "
                        "provider configured (OIDC, SAML, Google, GitHub, "
                        "Entra ID); any protocol counts"),
    "CVE-2026-114461": ("webauthn",
                        "WebAuthn passwordless login not enabled, so this flaw "
                        "is not reachable here; the version is still behind the fix",
                        "confirm whether WebAuthn passwordless login is enabled"),
}


def apply_preconditions(cves, saml_usage="unknown", brokering="unknown",
                        webauthn="unknown"):
    values = {"saml_usage": saml_usage, "brokering": brokering,
              "webauthn": webauthn}
    for entry in cves:
        key, absent, confirm = PRECONDITIONS[entry["cve"]]
        value = values[key]
        if value == "no" and entry["verdict"] == "VULNERABLE":
            entry["verdict"] = "NOT-EXPOSED"
            entry["detail"] += ". " + absent + "."
        elif value == "unknown" and entry["verdict"] == "VULNERABLE":
            entry["detail"] += ". Precondition unconfirmed: " + confirm + "."
    return cves


def overall_verdict(cves):
    verdicts = [c["verdict"] for c in cves]
    for level in ("VULNERABLE", "UNKNOWN", "NOT-EXPOSED"):
        if level in verdicts:
            return level
    return "PATCHED"


def resolve_product(kind, product):
    if kind == "rhbk":
        return "rhbk"
    if product in ("community", "rhbk", "rh-sso"):
        return product
    return "community"


def scan_version(raw, label, saml_usage="unknown", brokering="unknown",
                 webauthn="unknown", product="auto"):
    version, kind, note = parse_version(raw)
    resolved = resolve_product(kind, product)
    if version is None:
        return {"label": label, "version": raw, "product": resolved,
                "verdict": "UNKNOWN", "detail": note, "kind": kind, "cves": []}
    cves = apply_preconditions(grade_cves(version, kind, resolved),
                               saml_usage, brokering, webauthn)
    verdict = overall_verdict(cves)
    detail = "; ".join("%s %s" % (c["cve"], c["verdict"]) for c in cves)
    if verdict == "VULNERABLE":
        detail += (". Hunt: Keycloak does not store login events by default, so "
                   "review IdP, proxy, and admin-event logs since 15 December 2026")
    return {"label": label, "version": raw, "parsed": _v(version),
            "kind": kind, "product": resolved, "verdict": verdict,
            "detail": detail, "cves": cves}


def extract_version_from_html(html):
    match = RESOURCES_RE.search(html or "")
    return match.group(1) if match else None


def probe_url(base, timeout=10):
    """Plain unauthenticated GETs only; reads the theme-resource version."""
    base = base.rstrip("/")
    headers = {"User-Agent": "keycloak-saml-scanner/2.0 (detection-only)"}
    html_pages, warnings, confirmed = [], [], False
    try:
        req = urllib.request.Request(
            base + "/realms/master/.well-known/openid-configuration",
            headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            doc = json.loads(resp.read().decode("utf-8", "replace"))
        if "/realms/master" in doc.get("issuer", ""):
            confirmed = True
        else:
            warnings.append("discovery document issuer %r does not look like "
                            "Keycloak master realm" % doc.get("issuer", ""))
    except (urllib.error.URLError, ValueError, json.JSONDecodeError) as exc:
        warnings.append("could not read OIDC discovery document: %s" % exc)
    for path, label in (("/", "welcome page"),
                        ("/realms/master/protocol/openid-connect/auth"
                         "?client_id=account-console&response_type=code",
                         "login page")):
        try:
            req = urllib.request.Request(base + path, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                html_pages.append((label, resp.read().decode("utf-8", "replace")))
        except urllib.error.HTTPError as exc:
            try:
                html_pages.append((label, exc.read().decode("utf-8", "replace")))
            except Exception:
                warnings.append("%s returned HTTP %s" % (label, exc.code))
        except urllib.error.URLError as exc:
            warnings.append("%s unreachable: %s" % (label, exc.reason))
    for label, html in html_pages:
        raw = extract_version_from_html(html)
        if raw:
            return raw, "theme resource URL on %s" % label, warnings, confirmed
    raise ValueError("no Keycloak version found in welcome or login page; the "
                     "deployment may use a custom theme that hides the "
                     "versioned resource URLs. Use --version or --local.")


def detect_local(path):
    """Version from kc.sh, jar properties/filenames, or directory name.

    Disagreement between sources is an error, never a silent pick.
    """
    root = Path(path)
    if not root.is_dir():
        raise ValueError("not a directory: %s" % path)
    found, warnings = {}, []
    kc_sh = root / "bin" / "kc.sh"
    if kc_sh.is_file():
        try:
            out = subprocess.run([str(kc_sh), "--version"], capture_output=True,
                                 text=True, timeout=30, cwd=str(root)).stdout
            match = VERSION_RE.search(out or "")
            if match:
                found[match.group(0)] = "bin/kc.sh --version"
        except (OSError, subprocess.SubprocessError) as exc:
            warnings.append("kc.sh --version failed: %s" % exc)
    lib = root / "lib"
    if lib.is_dir():
        jars = sorted(lib.rglob("*keycloak-common-*.jar"))
        jars += sorted(lib.rglob("*keycloak-services-*.jar"))
        for jar in jars:
            try:
                with zipfile.ZipFile(jar) as zf:
                    try:
                        props = zf.read("keycloak-version.properties").decode()
                    except KeyError:
                        props = ""
                for line in props.splitlines():
                    if line.startswith("version="):
                        found[line.split("=", 1)[1].strip()] = (
                            "keycloak-version.properties in %s" % jar.name)
                        break
                else:
                    match = re.search(r"keycloak-(?:common|services)-(\d+\.\d+\.\d+)",
                                      jar.name)
                    if match:
                        found.setdefault(match.group(1), "jar filename %s" % jar.name)
            except (zipfile.BadZipFile, OSError) as exc:
                warnings.append("could not read %s: %s" % (jar.name, exc))
        if not jars:
            for jar in sorted(lib.rglob("*keycloak-*.jar")):
                match = re.search(r"keycloak-[A-Za-z-]+-(\d+\.\d+\.\d+)", jar.name)
                if match:
                    found.setdefault(match.group(1), "jar filename %s" % jar.name)
    if not found:
        match = VERSION_RE.search(root.name)
        if match:
            found[match.group(0)] = "directory name %s" % root.name
    if not found:
        raise ValueError("no Keycloak version found under %s: no kc.sh, no "
                         "versioned jars, no version in the directory name" % path)
    if len(found) > 1:
        raise ValueError("version sources disagree under %s: %s"
                         % (path, "; ".join("%s (%s)" % (v, m)
                                            for v, m in found.items())))
    raw, method = next(iter(found.items()))
    return raw, method, warnings


def print_result(result, as_json=False):
    if as_json:
        print(json.dumps(result, indent=2))
        return
    print("[%s] %s" % (result["verdict"], result["label"]))
    print("  version: %s" % result["version"])
    if result.get("parsed"):
        print("  parsed:  %s (%s, %s)" % (result["parsed"], result["kind"],
                                          result["product"]))
    for entry in result.get("cves", []):
        print("  [%s] %s (CVSS %s) %s" % (entry["verdict"], entry["cve"],
                                          entry["cvss"], entry["name"]))
        print("      %s" % entry["detail"])
    if not result.get("cves"):
        print("  detail:  %s" % result["detail"])


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Detection-only per-CVE triage for Keycloak "
                    "CVE-2026-127227 (9.6 broker account takeover, fixed "
                    "26.8.3), CVE-2026-117691 (9.1 SAML bypass, fixed "
                    "26.8.2) and CVE-2026-114461 (WebAuthn, fixed 26.8.3).")
    parser.add_argument("--version", help="Keycloak version, e.g. 26.8.2")
    parser.add_argument("--version-file", help="file holding a version string")
    parser.add_argument("--local", nargs="?", const=".",
                        help="local Keycloak install directory")
    parser.add_argument("--url", help="base URL of a Keycloak you own")
    parser.add_argument("--inventory-json",
                        help="JSON list of {label, version|path, product, "
                             "saml, brokering, webauthn} entries")
    parser.add_argument("--product", choices=["auto", "community", "rhbk", "rh-sso"],
                        default="auto",
                        help="product line (default auto: rhbk if the version "
                             "carries a redhat suffix, else community). "
                             "26.4.18/26.6.9 exist only as RHBK builds")
    parser.add_argument("--saml-usage", choices=["yes", "no", "unknown"],
                        default="unknown",
                        help="SAML redirect binding in use (CVE-2026-117691 "
                             "precondition only; never clears the broker flaw)")
    parser.add_argument("--brokering", choices=["yes", "no", "unknown"],
                        default="unknown",
                        help="external identity provider configured for "
                             "brokering, any protocol (CVE-2026-127227 "
                             "precondition)")
    parser.add_argument("--webauthn", choices=["yes", "no", "unknown"],
                        default="unknown",
                        help="WebAuthn passwordless login enabled "
                             "(CVE-2026-114461 precondition)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--list", action="store_true",
                        help="show the CVE summary and exit")
    args = parser.parse_args(argv)
    posture = dict(saml_usage=args.saml_usage, brokering=args.brokering,
                   webauthn=args.webauthn, product=args.product)

    if args.list:
        print("CVE-2026-127227: Keycloak identity-brokering account takeover")
        print("  CVSS 3.1 9.6, CWE-841. Post-broker-login completion was not")
        print("  bound to the user who completed it: any valid external-IdP")
        print("  account can finish the login as any local user, realm admin")
        print("  included, username only, no password or MFA.")
        print("  Disclosed/fixed 15 December 2026: community 26.8.3 (upgrade")
        print("  target 26.8.4, 21 December, 18 more security fixes), RHBK")
        print("  26.4.19 / 26.6.10, RH-SSO 7.6.15. No workaround. Public PoC")
        print("  16 December; suspected intrusions reported 20-21 December,")
        print("  exploitation not confirmed, not in CISA KEV as of 22 December.")
        print("CVE-2026-117691: SAML HTTP-Redirect binding signature bypass")
        print("  CVSS 9.1, CWE-347, fixed community 26.8.2, RHBK 26.4.18 /")
        print("  26.6.9. 26.8.2 is PATCHED for this and VULNERABLE to")
        print("  CVE-2026-127227: per-CVE grading is the point of v2.")
        print("CVE-2026-114461: WebAuthn passwordless identity substitution")
        print("  CVSS 8.1, same fix commit and fixed builds as CVE-2026-127227.")
        return 0

    results = []
    if args.version:
        results.append(scan_version(args.version, "version %s" % args.version,
                                    **posture))
    if args.version_file:
        try:
            text = Path(args.version_file).read_text().strip()
        except OSError as exc:
            print("error: cannot read %s: %s" % (args.version_file, exc),
                  file=sys.stderr)
            return 1
        raw = text.splitlines()[0].strip() if text.splitlines() else ""
        for line in text.splitlines():
            if line.strip().startswith("version="):
                raw = line.strip().split("=", 1)[1].strip()
                break
        results.append(scan_version(raw, "file %s" % args.version_file, **posture))
    if args.local is not None:
        try:
            raw, method, warnings = detect_local(args.local)
        except ValueError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 1
        for warning in warnings:
            print("warning: %s" % warning, file=sys.stderr)
        results.append(scan_version(
            raw, "local install %s (%s)" % (args.local, method), **posture))
    if args.url:
        try:
            raw, method, warnings, confirmed = probe_url(args.url)
        except ValueError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 1
        for warning in warnings:
            print("warning: %s" % warning, file=sys.stderr)
        if not confirmed:
            print("warning: could not confirm the target is Keycloak via OIDC "
                  "discovery; version taken from page content", file=sys.stderr)
        results.append(scan_version(raw, "remote %s (%s)" % (args.url, method),
                                    **posture))
    if args.inventory_json:
        try:
            entries = json.loads(Path(args.inventory_json).read_text())
        except (OSError, ValueError) as exc:
            print("error: cannot read inventory %s: %s"
                  % (args.inventory_json, exc), file=sys.stderr)
            return 1
        if not isinstance(entries, list):
            print("error: inventory must be a JSON list", file=sys.stderr)
            return 1
        for entry in entries:
            label = entry.get("label", entry.get("host", "?"))
            entry_posture = dict(
                saml_usage=entry.get("saml", entry.get("saml_usage", args.saml_usage)),
                brokering=entry.get("brokering", args.brokering),
                webauthn=entry.get("webauthn", args.webauthn),
                product=entry.get("product", args.product))
            if "version" in entry:
                results.append(scan_version(entry["version"], label, **entry_posture))
            elif "path" in entry:
                try:
                    raw, method, _ = detect_local(entry["path"])
                except ValueError as exc:
                    results.append({"label": label, "version": None,
                                    "product": entry_posture["product"],
                                    "verdict": "UNKNOWN", "detail": str(exc),
                                    "cves": []})
                    continue
                results.append(scan_version(
                    raw, "%s (%s)" % (label, method), **entry_posture))
            else:
                results.append({"label": label, "version": None,
                                "product": entry_posture["product"],
                                "verdict": "UNKNOWN",
                                "detail": "entry has neither version nor path",
                                "cves": []})

    if not results:
        parser.print_usage(sys.stderr)
        print("error: give one of --version, --version-file, --local, --url, "
              "--inventory-json, or --list", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for result in results:
            print_result(result)
    return 2 if any(r["verdict"] == "VULNERABLE" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
