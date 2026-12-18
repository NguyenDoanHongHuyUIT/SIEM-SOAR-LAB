"""Launch a local design-only Shuffle instance. Secrets stay outside the checkout."""
import argparse
import os
import secrets
import subprocess
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HOME = Path(os.getenv("LOCALAPPDATA", Path.home())) / "dacn-shadow"
ENV = HOME / "shuffle.env"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["up", "stop", "ps"])
    args = parser.parse_args()
    HOME.mkdir(mode=0o700, exist_ok=True)
    if not ENV.exists():
        with os.fdopen(os.open(ENV, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            for name in ("SEARCH_PASSWORD", "SHUFFLE_PASSWORD", "ENCRYPTION"):
                print(f"DACN_{name}=Q7a!{secrets.token_hex(26)}", file=f)
            print(f"DACN_SHUFFLE_KEY={uuid.uuid4()}", file=f)
    cmd = ["docker", "compose", "--env-file", str(ENV), "-f", str(ROOT / "compose.yaml"), args.action]
    if args.action == "up":
        cmd += ["-d", "--wait", "--wait-timeout", "300"]
    subprocess.run(cmd, check=True)


if __name__ == "__main__":
    main()
