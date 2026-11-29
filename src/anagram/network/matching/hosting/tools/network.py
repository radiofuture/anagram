"""The keys and public pins of an enclave matching network (`gcp-cs` or `simulated`).

    anagram enclave network init --dir DIR --network NET --origin ORIGIN

makes, in DIR:

    pins.json     the public pins: network ID, roster key, log origin and key,
                  the three witnesses (two keys each and the flags), the
                  release key, the rebuilders, and (on `simulated` only) the
                  development root. Nodes and apps read only this file.
    keys/SERVICE/key.json   one key file for each service (`--keys DIR`
                  puts them in DIR/SERVICE/key.json):
                    log        log
                    roster     roster
                    enclave    dev-root (`simulated` profile only; omitted on `gcp-cs`)
                    operator   release, rebuild-ci, rebuild-ext
                    witness-N  witness-N-cosign, witness-N-entry (N = 1, 2, 3)

A process started with `--key FILE` reads only that file, so a deployment
gives each service its own key file and nothing else. In a multi-party
consortium, independent witnesses 2 and 3 run on partner institutions' hosts
so each partner holds its own key file exclusively (see docs/consortium.md).

Witness 1 is the operator's (not independent), witness 2 a partner
institution's and witness 3 a second independent partner or public witness
network (both independent). Witnesses 1 and 2 read entries
(spec/enclave-trust.md 2.4).
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from pathlib import Path

from anagram.core.canonical import canonical_json
from anagram.core.crypto.signing import SigningKey
from anagram.core.files import atomic_write
from anagram.network.matching.trust.pins import Pins, WitnessPin
from anagram.network.matching.trust.profiles.gcp import PROFILE as GCP_PROFILE
from anagram.network.matching.trust.profiles.simulated import PROFILE as SIMULATED_PROFILE
from anagram.proofs.log.note import ALG_COSIGNATURE_V1, NoteSigner

INIT_PROFILES = (SIMULATED_PROFILE, GCP_PROFILE)

WITNESSES = (  # (number, independent, reads entries)
    (1, False, True),
    (2, True, True),
    (3, True, False),
)
KEYS_SCHEMA = "anagram.enclave.network-keys.v1"
KEY_FILE = "key.json"
SERVICE_KEYS: dict[str, tuple[str, ...]] = {
    "log": ("log",),
    "roster": ("roster",),
    "enclave": ("dev-root",),
    "operator": ("release", "rebuild-ci", "rebuild-ext"),
    **{f"witness-{n}": (f"witness-{n}-cosign", f"witness-{n}-entry") for n, _, _ in WITNESSES},
}


def witness_name(network: str, n: int) -> str:
    return f"witness-{n}.{network}"


def service_of(key: str) -> str:
    """The service whose key file holds the key `key`."""
    for service, names in SERVICE_KEYS.items():
        if key in names:
            return service
    raise KeyError(f"no network key {key!r}")


@dataclass(frozen=True)
class NetworkDir:
    """An enclave network directory. With `key_file` (`--key FILE`) the
    process reads its keys from that file only; else from the key file of
    each key's service under `keys` (default DIR/keys)."""

    dir: Path
    key_file: Path | None = None
    keys: Path | None = None

    @property
    def pins_path(self) -> Path:
        return self.dir / "pins.json"

    @property
    def keys_dir(self) -> Path:
        return self.keys or self.dir / "keys"

    def pins(self) -> Pins:
        return Pins.read(self.pins_path)

    def key(self, name: str) -> SigningKey:
        path = self.key_file or self.keys_dir / service_of(name) / KEY_FILE
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise FileNotFoundError(f"network key file missing: {path}") from None
        seed = doc.get("keys", {}).get(name) if doc.get("schema") == KEYS_SCHEMA else None
        if not isinstance(seed, str):
            raise FileNotFoundError(f"network key {name} is not in {path}")
        return SigningKey.from_seed(bytes.fromhex(seed))

    def log_signer(self) -> NoteSigner:
        return NoteSigner(self.pins().origin, self.key("log"))

    def witness_keys(self, n: int) -> tuple[SigningKey, SigningKey]:
        """(cosignature/v1 key, entry key) of witness `n`."""
        return self.key(f"witness-{n}-cosign"), self.key(f"witness-{n}-entry")


def init_network(
    directory: str | Path,
    network: str,
    origin: str,
    keys: str | Path | None = None,
    *,
    profile: str = GCP_PROFILE,
) -> NetworkDir:
    """Make the key files of the services and `pins.json`. Refuse a directory
    that already has a network.

    Defaults to `profile="gcp-cs"` (no `dev_root` and no `enclave` key file).
    Pass `profile="simulated"` explicitly for local development and tests.
    """
    if profile not in INIT_PROFILES:
        raise ValueError(f"unsupported profile {profile!r}; expected one of {INIT_PROFILES}")
    net = NetworkDir(Path(directory), keys=Path(keys) if keys is not None else None)
    if net.pins_path.exists():
        raise FileExistsError(f"a network already exists in {net.dir}")
    net.dir.mkdir(parents=True, exist_ok=True)
    for service, names in SERVICE_KEYS.items():
        if profile != SIMULATED_PROFILE and service == "enclave":
            continue
        folder = net.keys_dir / service
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        doc = {
            "keys": {name: secrets.token_bytes(32).hex() for name in names},
            "schema": KEYS_SCHEMA,
            "service": service,
        }
        atomic_write(folder / KEY_FILE, canonical_json(doc))
    witnesses = []
    for n, independent, reads in WITNESSES:
        cosign, entry = net.witness_keys(n)
        name = witness_name(network, n)
        verifier = NoteSigner(name, cosign, ALG_COSIGNATURE_V1).verifier
        witnesses.append(
            WitnessPin(name, verifier.vkey(), entry.public_bytes().hex(), independent, reads)
        )
    dev_root = net.key("dev-root").public_bytes().hex() if profile == SIMULATED_PROFILE else None
    pins = Pins(
        profile=profile,
        network=network,
        roster_key=net.key("roster").public_bytes().hex(),
        origin=origin,
        log_key=NoteSigner(origin, net.key("log")).verifier.vkey(),
        witnesses=tuple(witnesses),
        release_key=net.key("release").public_bytes().hex(),
        rebuilders=tuple(
            sorted(net.key(k).public_bytes().hex() for k in ("rebuild-ci", "rebuild-ext"))
        ),
        dev_root=dev_root,
    )
    Pins.from_json(pins.to_json())  # validate before writing
    text = json.dumps(pins.to_json(), indent=2, sort_keys=True) + "\n"
    atomic_write(net.pins_path, text.encode(), mode=0o644)  # public: the pins
    Pins.read(net.pins_path)  # the file reads back
    return net
