"""Bitcoin Core for this project: verified install + regtest/signet nodes.

    python scripts/bitcoin_core.py install            # download, verify, extract to tools/bitcoin-core/
    python scripts/bitcoin_core.py install --zip PATH # use an already-downloaded release archive
    python scripts/bitcoin_core.py start regtest      # private test network, instant blocks
    python scripts/bitcoin_core.py start signet       # public signet, pruned (~1 GB), syncs first
    python scripts/bitcoin_core.py status signet
    python scripts/bitcoin_core.py stop signet

Install refuses to extract anything unless BOTH hold:
  * the archive's SHA-256 matches the release's SHA256SUMS, and
  * SHA256SUMS carries >= MIN_GOOD_SIGS good signatures from Bitcoin Core's
    builder keys (bitcoin-core/guix.sigs) and no bad ones.

Nodes bind RPC to 127.0.0.1 only, with a random password stored in
data/bitcoin/<network>/rpc.json. The swap tool uses that node automatically
(haruhi_swap/btc.py `backend()`), so watched addresses never go to a third party.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools" / "bitcoin-core"
DATA = ROOT / "data" / "bitcoin"
VERSION = os.getenv("BITCOIN_CORE_VERSION", "31.2")
BASE_URL = f"https://bitcoincore.org/bin/bitcoin-core-{VERSION}"
BUILDER_KEYS_API = "https://api.github.com/repos/bitcoin-core/guix.sigs/contents/builder-keys"
MIN_GOOD_SIGS = 3
RPC_PORTS = {"regtest": 18443, "signet": 38332}


# ------------------------------------------------------------------ install


def asset_name() -> str:
    system, machine = platform.system(), platform.machine().lower()
    if system == "Windows":
        return f"bitcoin-{VERSION}-win64.zip"
    arch = "aarch64" if machine in ("arm64", "aarch64") else "x86_64"
    if system == "Darwin":
        return f"bitcoin-{VERSION}-{'arm64' if arch == 'aarch64' else 'x86_64'}-apple-darwin.tar.gz"
    return f"bitcoin-{VERSION}-{arch}-linux-gnu.tar.gz"


def _download(url: str, dest: Path) -> None:
    with httpx.stream("GET", url, timeout=600, follow_redirects=True) as r:
        r.raise_for_status()
        with dest.open("wb") as f:
            for chunk in r.iter_bytes(1 << 20):
                f.write(chunk)


def _gpg() -> tuple[str, bool]:
    """(gpg path, is_msys). Prefer a native GnuPG; Git's MSYS gpg needs /c/... paths."""
    candidates = [os.getenv("GPG", "")]
    if os.name == "nt":
        candidates += [
            str(Path(os.getenv("LOCALAPPDATA", "")) / "Programs/GnuPG/bin/gpg.exe"),
            r"C:\Program Files\GnuPG\bin\gpg.exe",
            r"C:\Program Files (x86)\GnuPG\bin\gpg.exe",
        ]
    candidates.append(shutil.which("gpg") or "")
    for c in candidates:
        if c and Path(c).exists():
            return c, "\\usr\\bin\\" in c.replace("/", "\\").lower()
    raise SystemExit("gpg not found; install GnuPG to verify the release signatures")


def _gpg_path(p: Path, msys: bool) -> str:
    s = str(p.resolve())
    if msys and len(s) > 2 and s[1] == ":":
        return "/" + s[0].lower() + s[2:].replace("\\", "/")
    return s


def verify_signatures(sums: Path, asc: Path, workdir: Path) -> list[str]:
    """Returns builder names with good signatures. Raises on any bad signature."""
    gpg, msys = _gpg()
    home = workdir / "gnupg"
    home.mkdir(parents=True, exist_ok=True)
    keys_dir = workdir / "builder-keys"
    keys_dir.mkdir(exist_ok=True)
    listing = httpx.get(BUILDER_KEYS_API, timeout=30).json()
    for item in listing:
        if item.get("name", "").endswith(".gpg"):
            (keys_dir / item["name"]).write_bytes(httpx.get(item["download_url"], timeout=30).content)
    env = {**os.environ, "GNUPGHOME": _gpg_path(home, msys)}
    for key in keys_dir.glob("*.gpg"):
        subprocess.run([gpg, "--batch", "--quiet", "--import", _gpg_path(key, msys)], env=env,
                       capture_output=True)
    out = subprocess.run([gpg, "--batch", "--status-fd", "1", "--verify", _gpg_path(asc, msys),
                          _gpg_path(sums, msys)], env=env, capture_output=True, text=True)
    status = out.stdout.splitlines()
    if any(line.startswith("[GNUPG:] BADSIG") for line in status):
        raise SystemExit("BAD signature on SHA256SUMS: refusing to install")
    return sorted({line.split(" ", 3)[3] for line in status if line.startswith("[GNUPG:] GOODSIG")})


def install(zip_path: str | None) -> Path:
    name = asset_name()
    target = TOOLS / f"bitcoin-{VERSION}"
    if (target / "bin").exists():
        print(f"already installed: {target}")
        return target
    TOOLS.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=TOOLS) as tmp:
        work = Path(tmp)
        archive = Path(zip_path) if zip_path else work / name
        if not zip_path:
            print(f"downloading {name} ...")
            _download(f"{BASE_URL}/{name}", archive)
        sums, asc = work / "SHA256SUMS", work / "SHA256SUMS.asc"
        _download(f"{BASE_URL}/SHA256SUMS", sums)
        _download(f"{BASE_URL}/SHA256SUMS.asc", asc)

        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        listed = {ln.split()[1].lstrip("*"): ln.split()[0] for ln in sums.read_text().splitlines() if ln.strip()}
        if listed.get(name) != digest:
            raise SystemExit(f"SHA-256 mismatch for {name}: refusing to install")
        print(f"sha256 ok: {digest}")
        good = verify_signatures(sums, asc, work)
        if len(good) < MIN_GOOD_SIGS:
            raise SystemExit(f"only {len(good)} good builder signatures (need {MIN_GOOD_SIGS}): refusing")
        print(f"{len(good)} good builder signatures, 0 bad: {', '.join(g.split('<')[0].strip() for g in good)}")

        if name.endswith(".zip"):
            with zipfile.ZipFile(archive) as z:
                z.extractall(TOOLS)
        else:
            with tarfile.open(archive) as t:
                t.extractall(TOOLS, filter="data")
    (TOOLS / "INSTALLED.json").write_text(json.dumps(
        {"version": VERSION, "asset": name, "sha256": digest, "good_signatures": good,
         "installed_at": int(time.time())}, indent=2), encoding="utf-8")
    print(f"installed to {target}")
    return target


# -------------------------------------------------------------------- nodes


def binary(name: str) -> Path:
    exe = name + (".exe" if os.name == "nt" else "")
    p = TOOLS / f"bitcoin-{VERSION}" / "bin" / exe
    if not p.exists():
        raise SystemExit("Bitcoin Core is not installed: python scripts/bitcoin_core.py install")
    return p


def rpc_config(network: str) -> dict | None:
    path = DATA / network / "rpc.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def rpc_url(network: str) -> str | None:
    cfg = rpc_config(network)
    if not cfg:
        return None
    return f"http://{cfg['user']}:{cfg['password']}@127.0.0.1:{cfg['port']}"


def rpc(network: str, method: str, *params):
    url = rpc_url(network)
    if url is None:
        raise SystemExit(f"no {network} node configured: python scripts/bitcoin_core.py start {network}")
    r = httpx.post(url, json={"jsonrpc": "1.0", "id": "bc", "method": method, "params": list(params)}, timeout=60)
    body = r.json()
    if body.get("error"):
        raise RuntimeError(body["error"])
    return body["result"]


def start(network: str, prune_mb: int) -> None:
    datadir = DATA / network
    datadir.mkdir(parents=True, exist_ok=True)
    cfg = rpc_config(network) or {"user": "haruhi", "password": secrets.token_hex(16), "port": RPC_PORTS[network]}
    (datadir / "rpc.json").write_text(json.dumps(cfg), encoding="utf-8")
    args = [
        str(binary("bitcoind")), f"-{network}", f"-datadir={datadir}", f"-rpcuser={cfg['user']}",
        f"-rpcpassword={cfg['password']}", f"-rpcport={cfg['port']}", "-rpcbind=127.0.0.1",
        "-rpcallowip=127.0.0.1", "-printtoconsole=0", "-fallbackfee=0.0002",
    ]
    if network == "regtest":
        args += ["-listen=0", "-txindex=1"]
    else:
        args += ["-listen=0", f"-prune={prune_mb}"]  # outbound peers only; keeps disk small
    flags = (subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS) if os.name == "nt" else 0
    kw = {} if os.name == "nt" else {"start_new_session": True}
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags, **kw)
    (datadir / "pid").write_text(str(proc.pid))
    for _ in range(60):
        try:
            info = rpc(network, "getblockchaininfo")
            print(f"{network} node up (pid {proc.pid}, rpc 127.0.0.1:{cfg['port']}), "
                  f"blocks {info['blocks']}/{info['headers']}")
            return
        except Exception:  # noqa: BLE001
            time.sleep(1)
    raise SystemExit(f"node did not answer; see {datadir / network if network != 'regtest' else datadir}/debug.log")


def status(network: str) -> None:
    try:
        info = rpc(network, "getblockchaininfo")
    except Exception as exc:  # noqa: BLE001
        print(f"{network}: not running ({exc})")
        return
    print(f"{network}: blocks {info['blocks']}/{info['headers']}, "
          f"synced {info['verificationprogress'] * 100:.1f}%, pruned={info.get('pruned')}")


def stop(network: str) -> None:
    try:
        print(rpc(network, "stop"))
    except Exception as exc:  # noqa: BLE001
        print(f"{network}: not running ({exc})")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("install")
    i.add_argument("--zip", default=None, help="use an already-downloaded release archive")
    for name in ("start", "status", "stop"):
        s = sub.add_parser(name)
        s.add_argument("network", choices=sorted(RPC_PORTS))
        if name == "start":
            s.add_argument("--prune-mb", type=int, default=1000)
    a = p.parse_args()
    if a.cmd == "install":
        install(a.zip)
    elif a.cmd == "start":
        start(a.network, a.prune_mb)
    elif a.cmd == "status":
        status(a.network)
    else:
        stop(a.network)
    return 0


if __name__ == "__main__":
    sys.exit(main())
