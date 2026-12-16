"""Check the temporary NU8 SDK pin and third-party review coverage in CI."""

from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SDK = "https://github.com/zcash/librustzcash"


def read_toml(path):
    with (ROOT / path).open("rb") as source:
        return tomllib.load(source)


deps = read_toml("Cargo.toml")["workspace"]["dependencies"]
revision = deps["zcash_client_backend"]["rev"]
if not re.fullmatch("[0-9a-f]{40}", revision):
    raise SystemExit("The wallet backend must use a full Git revision")

source = f"git+{SDK}?rev={revision}#{revision}"
policy = read_toml("supply-chain/config.toml")["policy"]
packages = read_toml("Cargo.lock")["package"]
pinned = {name for name, spec in deps.items() if isinstance(spec, dict) and "git" in spec}
for name in pinned:
    if deps[name]["git"] != SDK or deps[name].get("rev") != revision:
        raise SystemExit(f"{name} must use the pinned wallet SDK revision")

for package in packages:
    name = package["name"]
    origin = package.get("source", "")
    if name in pinned or origin.startswith("git+"):
        if origin != source:
            raise SystemExit(f"{name} has a different lockfile source from the wallet SDK")
        if policy.get(name, {}).get("audit-as-crates-io") is not True:
            raise SystemExit(f"{name} must be reviewed as a third-party dependency")
