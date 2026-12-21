"""Print the release checks that must have passed for the commit behind a Git ref."""
import sys

from release_packages import is_preview_tag

# Required for every release.
ALWAYS = ("chaos-gate.yml", "contract-validation.yml", "migration-gate.yml")
# Required for a stable release. A preview states in its README that these may not have run.
STABLE_ONLY = ("pentest-gate.yml", "fapi-conformance-gate.yml", "dast-release-gate.yml", "sre-load-gate.yml")


def required(ref):
    return ALWAYS if is_preview_tag(ref) else STABLE_ONLY + ALWAYS


if __name__ == "__main__":
    ref, = sys.argv[1:]
    print(*required(ref), sep="\n")
