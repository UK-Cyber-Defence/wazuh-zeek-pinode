#!/usr/bin/python3 -I
"""
UK Cyber Defence - Zeek Pi node: synthetic ICS bundles for the installer's tests.

Usage: make-test-bundles.py OUTDIR PACKAGES_CONF ZEEK_VERSION OS ARCH

Writes one well-formed bundle (good.tar.gz) and one for each thing
zeek-pinode-ics-install must refuse. They hold no parser code: the "plugins"
are a few bytes each. tests/ics-install-tests.sh uses them.
"""
import io
import os
import sys
import tarfile

out, conf, ver, system, arch = sys.argv[1:6]
with open(conf, encoding="utf-8") as f:
    pk = [line.split()[:2] for line in f if line.strip() and not line.startswith("#")]


def add(tar, name, data=b"", mode=0o644, kind=tarfile.REGTYPE, link=""):
    ti = tarfile.TarInfo(name)
    ti.type, ti.mode, ti.linkname = kind, mode, link
    ti.size = len(data) if kind == tarfile.REGTYPE else 0
    tar.addfile(ti, io.BytesIO(data) if kind == tarfile.REGTYPE else None)


def build(name, mutate=None, manifest=None, packages=None):
    with tarfile.open(os.path.join(out, name), "w:gz") as tar:
        add(tar, "MANIFEST", (manifest or "zeek_version=%s\nos=%s\narch=%s\n" % (ver, system, arch)).encode())
        add(tar, "ics-installed",
            "".join("%s %s\n" % tuple(p) for p in (packages if packages is not None else pk)).encode())
        for d in ("plugins", "plugins/packages", "site", "site/packages"):
            add(tar, d, kind=tarfile.DIRTYPE, mode=0o755)
        add(tar, "site/packages/__load__.zeek", "".join("@load ./%s\n" % p[0] for p in pk).encode())
        for p, _ in pk:
            add(tar, "site/packages/%s" % p, kind=tarfile.DIRTYPE, mode=0o755)
            add(tar, "site/packages/%s/__load__.zeek" % p, b"# test\n")
            add(tar, "plugins/packages/%s" % p, kind=tarfile.DIRTYPE, mode=0o755)
            # Setuid in the archive: the installer must drop the bit.
            add(tar, "plugins/packages/%s/lib/plugin.so" % p, b"\x7fELF-not-really", mode=0o4755)
            add(tar, "plugins/packages/%s/spicy-modules" % p, kind=tarfile.SYMTYPE, link=".")
        if mutate:
            mutate(tar)


build("good.tar.gz")
build("traversal.tar.gz", lambda t: add(t, "plugins/packages/../../evil", b"x"))
build("outside.tar.gz", lambda t: add(t, "etc/cron.d/evil", b"x"))
build("abs-link.tar.gz", lambda t: add(t, "plugins/packages/l", kind=tarfile.SYMTYPE, link="/etc/passwd"))
build("escape-link.tar.gz", lambda t: add(t, "site/packages/l", kind=tarfile.SYMTYPE, link="../../../etc"))
build("device.tar.gz", lambda t: add(t, "plugins/packages/dev", kind=tarfile.CHRTYPE))
build("hardlink.tar.gz", lambda t: add(t, "plugins/packages/h", kind=tarfile.LNKTYPE, link="MANIFEST"))
build("wrong-zeek.tar.gz", manifest="zeek_version=1.2.3\nos=%s\narch=%s\n" % (system, arch))
build("wrong-arch.tar.gz", manifest="zeek_version=%s\nos=%s\narch=riscv\n" % (ver, system))
build("wrong-packages.tar.gz", packages=pk[:-1])
with open(os.path.join(out, "not-a-tar.tar.gz"), "wb") as f:
    f.write(b"hello")
