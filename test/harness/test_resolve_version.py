"""packaging/resolve-version.sh: the version from nginx.org's repository
metadata is accepted only in its plain form (it ends up in an RPM spec)."""

import gzip
import pathlib
import shlex
import subprocess

import pytest

SCRIPT = (pathlib.Path(__file__).resolve().parents[2]
          / "packaging" / "resolve-version.sh")


def resolve(tmp_path, family, version):
    """Run resolve_org_version over a metadata file that names `version`."""
    if family == "deb":
        name = "Packages.gz"
        text = f"Package: nginx\nVersion: {version}\n\n"
    else:
        name = "primary.xml.gz"
        ver, _, rel = version.partition("-")
        text = ("<name>nginx</name>\n"
                f'<version epoch="2" ver="{ver}" rel="{rel}"/>\n')
    data = tmp_path / name
    data.write_bytes(gzip.compress(text.encode()))
    # curl serves that one file and fails for any other URL
    # (zcat: macOS's own wants a .Z suffix)
    script = f"""
set -euo pipefail
FAMILY={family} DISTRO_FAMILY=debian CODENAME=trixie DEBARCH=amd64
ELVER=9 RPMARCH=x86_64
curl() {{
    case "${{!#}}" in
        */{name}) cat {shlex.quote(str(data))} ;;
        *) return 22 ;;
    esac
}}
zcat() {{ gzip -dc; }}
. {shlex.quote(str(SCRIPT))}
resolve_org_version mainline
"""
    return subprocess.run(["bash", "-c", script], capture_output=True,
                          text=True, timeout=30)


@pytest.mark.parametrize("family,version", [
    ("deb", "1.31.10-1~bookworm"),
    ("rpm", "1.31.10-1.el9.ngx"),
])
def test_plain_version(tmp_path, family, version):
    p = resolve(tmp_path, family, version)
    assert (p.returncode, p.stdout) == (0, f"{version} 1.31.10\n"), p.stderr


@pytest.mark.parametrize("family", ["deb", "rpm"])
@pytest.mark.parametrize("version", [
    "1.31.10-1%(id)",
    "1.31.10-1$(id)",
    "1.31.10-1/../x",
    "1.31.10",
    "1.31-1",
    "",
])
def test_other_version_refused(tmp_path, family, version):
    p = resolve(tmp_path, family, version)
    assert p.returncode != 0
    assert p.stdout == ""
