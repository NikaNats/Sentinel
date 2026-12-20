"""Run the built suite with the centrally pinned collector, including on raw VSTest."""
import os
from pathlib import Path
import subprocess
import sys
from xml.etree import ElementTree

dll, output = map(Path, sys.argv[1:])
versions = ElementTree.parse("Directory.Packages.props")
version = versions.find(".//PackageVersion[@Include='coverlet.collector']").attrib["Version"]
cache = Path(os.environ.get("NUGET_PACKAGES", Path.home() / ".nuget/packages"))
adapter = cache / "coverlet.collector" / version / "build/net11.0"
if not (adapter / "coverlet.collector.dll").is_file():
    subprocess.run(["dotnet", "restore", "tests/Sentinel.Tests.Unit", "--locked-mode"], check=True)
if not (adapter / "coverlet.collector.dll").is_file() or output.exists():
    raise ValueError("Expected the pinned collector and a fresh output path")
subprocess.run(["dotnet", "vstest", str(dll), "--Settings:tests/ci.runsettings",
                f"--TestAdapterPath:{adapter}", "--logger:console;verbosity=detailed",
                "--collect:XPlat Code Coverage", f"--ResultsDirectory:{output}"], check=True)
report, = output.rglob("coverage.cobertura.xml")
if ElementTree.parse(report).find(".//line") is None:
    raise ValueError(f"Collector returned an empty report for {dll}")
print(report)
