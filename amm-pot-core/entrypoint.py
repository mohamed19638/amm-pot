#!/usr/local/bin/python
"""Materialize per-instance FTP credentials in tmpfs before starting Conpot."""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path


SOURCE = Path("/usr/local/lib/python3.14/site-packages/conpot/templates/oil_pump_station")
RUNTIME = Path("/tmp/ammpot-runtime/oil_pump_station")


def credential(name: str, limit: int) -> str:
    value = os.environ.get(name, "")
    if not value or len(value) > limit or any(char in value for char in "\r\n\x00"):
        raise SystemExit(f"{name} must be set and contain no line breaks")
    return value


def main() -> None:
    username = credential("HONEY_TOKEN_USER", 64)
    password = credential("HONEY_TOKEN_PASSWORD", 128)
    RUNTIME.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if RUNTIME.exists():
        shutil.rmtree(RUNTIME)
    shutil.copytree(SOURCE, RUNTIME)

    ftp_config = RUNTIME / "ftp.toml"
    text = ftp_config.read_text(encoding="utf-8")
    text = text.replace('"__AMM_HONEY_TOKEN_USER__"', json.dumps(username, ensure_ascii=False))
    text = text.replace('"__AMM_HONEY_TOKEN_PASSWORD__"', json.dumps(password, ensure_ascii=False))
    text = text.replace(
        '"/usr/local/lib/python3.14/site-packages/conpot/templates/oil_pump_station/ftp"',
        json.dumps(str(RUNTIME / "ftp"), ensure_ascii=False),
    )
    if "__AMM_HONEY_TOKEN_" in text:
        raise SystemExit("FTP configuration credential template was not fully rendered")
    ftp_config.write_text(text, encoding="utf-8")

    credential_file = RUNTIME / "ftp" / "scada_service_creds.env"
    text = credential_file.read_text(encoding="utf-8")
    text = text.replace("__AMM_HONEY_TOKEN_USER__", username)
    text = text.replace("__AMM_HONEY_TOKEN_PASSWORD__", password)
    if "__AMM_HONEY_TOKEN_" in text:
        raise SystemExit("FTP credential file template was not fully rendered")
    credential_file.write_text(text, encoding="utf-8")
    credential_file.chmod(0o640)

    os.execv(sys.executable, [sys.executable, "-m", "conpot", *sys.argv[1:]])


if __name__ == "__main__":
    main()
