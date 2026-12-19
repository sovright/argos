"""Check the temporary NU8 SDK pin and third-party review coverage in CI."""

from pathlib import Path
import hashlib
import re
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SDK = "https://github.com/zcash/librustzcash"


def read_toml(path):
    with (ROOT / path).open("rb") as source:
        return tomllib.load(source)


manifest = read_toml("Cargo.toml")
deps = manifest["workspace"]["dependencies"]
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


def check_sqlite_backport():
    """Verify the archived wrapper even though Cargo treats a path patch as local."""
    root = ROOT / "vendor/rusqlite"
    patch = manifest.get("patch", {}).get("crates-io", {}).get("rusqlite")
    if patch != {"path": "vendor/rusqlite"} or root.resolve() != root:
        raise SystemExit("Expected the verified local rusqlite patch")
    tree = hashlib.sha256()
    for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        if path.is_symlink():
            raise SystemExit(f"Unexpected symlink in SQLite wrapper: {path}")
        if not path.is_file():
            continue
        name = path.relative_to(root).as_posix()
        if name == "README.argos.md":
            continue
        data = path.read_bytes()
        if name in ("Cargo.toml", "Cargo.toml.orig"):
            patched = b'version = "=0.39.1"'
            if data.count(patched) != 1:
                raise SystemExit(f"Unexpected SQLite dependency in {name}")
            data = data.replace(patched, b'version = "0.35.0"')
        tree.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
    if tree.hexdigest() != "668a69ea193789e1591f24097e664681ff9749cc74ebec082adf97cb68259d0d":
        raise SystemExit("Vendored rusqlite differs from the verified 0.37.0 archive")

    wrappers = [p for p in packages if p["name"] == "rusqlite"]
    native = [p for p in packages if p["name"] == "libsqlite3-sys"]
    if len(wrappers) != 1 or wrappers[0]["version"] != "0.37.0" or "source" in wrappers[0]:
        raise SystemExit("Expected the patched rusqlite 0.37.0 wrapper")
    if (
        len(native) != 1
        or native[0]["version"] != "0.39.1"
        or native[0].get("checksum")
        != "14a5f01b87b92705d07b433c06f96cbc764637d81a0bffb5734ce17cf0f9a2b3"
    ):
        raise SystemExit("Expected a single verified libsqlite3-sys 0.39.1 dependency")


check_sqlite_backport()
