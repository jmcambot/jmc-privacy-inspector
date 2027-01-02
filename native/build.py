"""Build the universal macOS viewer without contacting Apple or running a scan."""
import argparse
import datetime
import hashlib
from pathlib import Path
import plistlib
import re
import shutil
import subprocess as sp
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "native"
NAME = "JMC Privacy Inspector"
SCRIPT = ROOT / "JMC-Privacy-Inspector.command"


def run(*args):
    sp.run([str(x) for x in args], check=True)


def build(dest, preview=False):
    version = re.search(rb"VERSION_DIAG => '([0-9.]+)'", SCRIPT.read_bytes()).group(1).decode()
    app = dest.resolve() / (NAME + ".app")
    if app.exists() or app.is_symlink():
        raise SystemExit("Choose an empty output folder.")
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        stage = Path(tmp)
        root = stage / app.name / "Contents"
        res = root / "Resources"
        exe = root / "MacOS" / "Inspector"
        res.mkdir(parents=True)
        exe.parent.mkdir()
        (res / "Inspector.pl").write_bytes(SCRIPT.read_bytes())
        for lang in ("fr", "en"):
            (res / (lang + ".lproj")).mkdir()
            (res / (lang + ".lproj") / "InfoPlist.strings").write_text('CFBundleDisplayName = "JMC Privacy Inspector";\n')
            shutil.copyfile(ROOT / "examples" / ("report." + lang + ".txt"), res / ("Example-" + lang + ".txt"))
        shutil.copyfile(ROOT / "LICENSE", res / "LICENSE")
        shutil.copyfile(NATIVE / "About.jpg", res / "About.jpg")
        info = dict(InspectorBuildDate=datetime.datetime.combine(datetime.date.today(),datetime.time()),
                    CFBundleName=NAME, CFBundleDisplayName=NAME, CFBundleDevelopmentRegion="en",
                    CFBundleIdentifier="com.jmcambot.privacy-inspector", CFBundleExecutable=exe.name,
                    CFBundlePackageType="APPL", CFBundleInfoDictionaryVersion="6.0", CFBundleIconFile="AppIcon",
                    CFBundleShortVersionString=version, CFBundleVersion="175", CFBundleLocalizations=["en","fr"],
                    LSMinimumSystemVersion="13.0", NSHighResolutionCapable=True, NSPrincipalClass="NSApplication",
                    NSHumanReadableCopyright="© Jean-Michel Cambot · MIT",
                    InspectorSHA256=hashlib.sha256(SCRIPT.read_bytes()).hexdigest())
        (root / "Info.plist").write_bytes(plistlib.dumps(info))
        icons = stage / "AppIcon.iconset"
        icons.mkdir()
        run("xcrun","swift",NATIVE / "Icon.swift",icons)
        run("/usr/bin/iconutil","-c","icns",icons,"-o",res / "AppIcon.icns")
        binaries = []
        for arch in (["arm64"] if preview else ["arm64","x86_64"]):
            binary = stage / arch
            run("xcrun","swiftc","-swift-version","5","-parse-as-library","-target",arch+"-apple-macosx13.0",
                *(["-D","PREVIEW"] if preview else ["-O"]), NATIVE / "Inspector.swift","-o",binary)
            binaries.append(binary)
        run("xcrun","lipo","-create",*binaries,"-output",exe)
        run("/usr/bin/codesign","--force","--sign","-","--options","runtime",root.parent)
        root.parent.rename(app)
    print(app)


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--preview",action="store_true",help="Render synthetic test screens only, Apple silicon")
    args=parser.parse_args()
    build(args.output, args.preview)
