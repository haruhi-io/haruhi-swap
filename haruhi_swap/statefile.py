"""Swap state and one-time BTC key files under data/swaps, encrypted at rest.

Same sealed format and passphrase source as haruhi-wallet (haruhi_wallet.keyfile):
the file named in HARUHI_PASSPHRASE_FILE, else a prompt when stdin is a terminal.
The passphrase is asked for at most once per run and used for every file.

Writing: with a passphrase, files are written sealed, and a plaintext file is
sealed the next time it is saved. Without one, a swap on Bitcoin mainnet or
Haruhi mainnet asks for one and refuses to write plaintext; test networks still
write plaintext, as before. Every file is written owner-only (0600), through a
temporary file and a rename.
"""

from __future__ import annotations

import json
from pathlib import Path

from haruhi_wallet import keyfile, network
from haruhi_wallet.keyfile import KeyfileError

_passphrase: str | None = None
_sealers: dict[Path, keyfile.Sealer] = {}  # one per file: keeps its salt, so a re-save costs no second scrypt


def real_money(btc_network: str | None) -> bool:
    return btc_network == "mainnet" or network.current().name == "mainnet"


def _get_passphrase(what: Path, *, needed: bool, confirm: bool) -> str | None:
    """The run's passphrase: from the environment, an earlier prompt, or (if needed) a new prompt."""
    global _passphrase
    if _passphrase is None:
        _passphrase = keyfile.passphrase_from_env()
    if _passphrase is None and needed:
        _passphrase = keyfile.prompt_passphrase(str(what), confirm=confirm)
    return _passphrase


def _sealer(path: Path, passphrase: str) -> keyfile.Sealer:
    if path not in _sealers:
        _sealers[path] = keyfile.Sealer(passphrase)
    return _sealers[path]


def read(path: Path) -> dict:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not keyfile.is_sealed(raw):
        return raw
    pw = _get_passphrase(path, needed=True, confirm=False)
    if pw is None:
        raise KeyfileError(f"{path} is encrypted: set {keyfile.ENV_FILE} or run in a terminal to type the passphrase")
    return _sealer(path, pw).open(raw)


def write(path: Path, content: dict, *, btc_network: str | None) -> None:
    sealed_on_disk = path.exists() and keyfile.is_sealed(json.loads(path.read_text(encoding="utf-8")))
    must = sealed_on_disk or real_money(btc_network)
    pw = _get_passphrase(path, needed=must, confirm=not sealed_on_disk)
    if pw is None and must:
        raise KeyfileError(f"{path} holds swap keys for real money and must be encrypted: "
                           f"set {keyfile.ENV_FILE} or run in a terminal to type a passphrase")
    keyfile.write_json(path, content, _sealer(path, pw) if pw else None)  # refuses plaintext on Haruhi mainnet


def encrypt_all(root: Path, new_passphrase: str | None = None) -> list[Path]:
    """Seal every state and key file under `root` (plaintext ones with the run's passphrase),
    or re-seal all of them with `new_passphrase`. Returns the files written."""
    files = sorted(list(root.glob("*.seller.json")) + list(root.glob("*.buyer.json"))
                   + list((root / "keys").glob("*.json")))
    target = new_passphrase or _get_passphrase(root, needed=True, confirm=True)
    if target is None:
        raise KeyfileError(f"no passphrase: set {keyfile.ENV_FILE} or run in a terminal")
    keyfile.Sealer(target)  # refuses a too-short passphrase before anything is touched
    written = []
    for path in files:
        was_sealed = keyfile.is_sealed(json.loads(path.read_text(encoding="utf-8")))
        content = read(path)  # a file sealed with another passphrase stops the run here
        if was_sealed and new_passphrase is None:
            continue
        _sealers[path] = keyfile.Sealer(target)
        keyfile.write_json(path, content, _sealers[path])
        written.append(path)
    return written


def _reset() -> None:
    """Forget the run's passphrase and sealers (tests)."""
    global _passphrase
    _passphrase = None
    _sealers.clear()
