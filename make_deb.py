#!/usr/bin/env python3
"""Builds cleoprobe.deb (no dpkg needed). usage: make_deb.py <dylib> <out.deb> <version> <executable-name-of-the-game>"""
import io, sys, tarfile, gzip, time, plistlib

dylib, out, version, exe = sys.argv[1:5]

def tar_gz(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as t:
        for name, data, mode, isdir in entries:
            ti = tarfile.TarInfo(name)
            ti.mtime = int(time.time()); ti.uid = ti.gid = 0; ti.uname = ti.gname = "root"
            if isdir:
                ti.type = tarfile.DIRTYPE; ti.mode = 0o755; t.addfile(ti)
            else:
                ti.size = len(data); ti.mode = mode; t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()

dyl = open(dylib, "rb").read()
filt = plistlib.dumps({"Filter": {"Executables": [exe]}}, fmt=plistlib.FMT_XML)
data = tar_gz([
    ("./", b"", 0, True),
    ("./Library/", b"", 0, True),
    ("./Library/MobileSubstrate/", b"", 0, True),
    ("./Library/MobileSubstrate/DynamicLibraries/", b"", 0, True),
    ("./Library/MobileSubstrate/DynamicLibraries/CleoProbe.dylib", dyl, 0o755, False),
    ("./Library/MobileSubstrate/DynamicLibraries/CleoProbe.plist", filt, 0o644, False),
])
control = (
    "Package: com.cleoprobe.loader\n"
    "Name: CleoProbe (CLEO loader for GTA SA iOS)\n"
    f"Version: {version}\n"
    "Architecture: iphoneos-arm\n"
    "Description: Script loader (.csa / .lua) for GTA San Andreas iOS\n"
    "Maintainer: local\n"
    "Section: Tweaks\n"
    "Depends: mobilesubstrate\n"
).encode()
ctrl = tar_gz([("./", b"", 0, True), ("./control", control, 0o644, False)])

def ar_member(name, payload):
    hdr = (name.ljust(16) + str(int(time.time())).ljust(12) + "0".ljust(6) + "0".ljust(6) +
           "100644".ljust(8) + str(len(payload)).ljust(10) + "`\n").encode()
    assert len(hdr) == 60
    return hdr + payload + (b"\n" if len(payload) % 2 else b"")

with open(out, "wb") as f:
    f.write(b"!<arch>\n")
    f.write(ar_member("debian-binary", b"2.0\n"))
    f.write(ar_member("control.tar.gz", ctrl))
    f.write(ar_member("data.tar.gz", data))
print("wrote", out)
