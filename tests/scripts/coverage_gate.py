"""Merge executed source lines across suites without counting shared code twice."""
import argparse
from pathlib import Path
from xml.etree import ElementTree

SUITES = {"Unit", "Integration", "Security", "DPoP", "Session", "SSF", "Contracts"}
CRITICAL = {"DpopProofValidator.cs", "AesGcmEncryptionService.cs", "SsfEventProcessor.cs",
            "SdJwtPresenter.cs", "RarValidator.cs", "RedisJtiReplayCache.cs"}


def measure(root):
    modules = {p.stem for p in Path("src").glob("*/*.csproj")}
    lines = {}
    for suite in sorted(SUITES):
        report, = (root / suite).rglob("coverage.cobertura.xml")
        count = 0
        for package in ElementTree.parse(report).iter("package"):
            module = package.attrib["name"]
            if module not in modules:
                continue
            for cls in package.findall("classes/class"):
                path = cls.attrib["filename"].replace("\\", "/")
                if "/obj/" in path or path.endswith(".g.cs"):
                    continue
                relative = path.split(f"{module}/", 1)[-1]
                for line in cls.findall("lines/line"):
                    key = module, relative, int(line.attrib["number"])
                    lines[key] = lines.get(key, False) or int(line.attrib["hits"]) > 0
                    count += 1
        if not count:
            raise ValueError(f"No product lines in {report}")
    missing = modules - {key[0] for key in lines}
    if missing:
        raise ValueError(f"Missing coverage for {sorted(missing)}")
    return lines


def above(label, hits, target):
    if not hits:
        raise ValueError(f"Missing coverage for {label}")
    print(f"{label}  {sum(hits)}/{len(hits)}  {sum(hits)/len(hits):.2%}  target >{target}%")
    return sum(hits) * 100 > target * len(hits)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--enforce", action="store_true")
    args = parser.parse_args()
    data = measure(args.root)
    passed = above("Global", list(data.values()), 80)
    for critical in sorted(CRITICAL):
        passed &= above(critical, [v for (_, path, _), v in data.items()
                                  if Path(path).name == critical], 90)
    if not passed:
        print("Coverage targets unmet. Release blocked.")
        if args.enforce:
            raise SystemExit(1)
