"""Vérification de la signature des releases Ohana.

L'empreinte que GitHub donne pour un fichier suit ce fichier : elle révèle une
corruption, pas une release remplacée par quelqu'un qui aurait pris la main sur le
compte. ``SHA256SUMS`` est donc signé sur le PC de développement, avec une clé que
GitHub ne connaît pas, et la signature désigne le dépôt et le tag exacts.

Copie identique dans Ohana-Installer et Ohana-Katsuyu.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterable
from pathlib import Path

IDENTITY = "ohana-release"
SUMS_FILENAME = "SHA256SUMS"
SIGNATURE_FILENAME = "SHA256SUMS.sig"
_SUM_LINE = re.compile(r"([0-9a-f]{64}) [ *]([^\s/\\]+)")


class SignatureError(ValueError):
    """Release non signée, ou signature refusée."""


def find_ssh_keygen() -> str:
    """Trouver OpenSSH, de préférence celui de Windows, relié à son agent."""

    windows = Path(os.environ.get("SYSTEMROOT", ""), "System32", "OpenSSH")
    if os.name == "nt" and (windows / "ssh-keygen.exe").is_file():
        return str(windows / "ssh-keygen.exe")
    found = shutil.which("ssh-keygen")
    if found is None:
        raise SignatureError("ssh-keygen est introuvable : installez OpenSSH.")
    return found


def signature_namespace(repository: str, release_tag: str) -> str:
    """Une signature ne vaut que pour un dépôt et un tag."""

    return f"{repository}@{release_tag}"


def allowed_signers(keys: Iterable[str]) -> str:
    return "".join(f"{IDENTITY} {key}\n" for key in keys)


def signed_sums(
    sums: bytes,
    signature: bytes,
    *,
    repository: str,
    release_tag: str,
    keys: Iterable[str],
) -> dict[str, str]:
    """Rendre l'empreinte de chaque fichier si la signature est valable."""

    release = signature_namespace(repository, release_tag)
    signers = allowed_signers(keys)
    if not signers:
        raise SignatureError("Aucune clé de signature n'est connue de ce programme.")
    with tempfile.TemporaryDirectory(prefix="ohana-signature-") as directory:
        signers_path = Path(directory, "signers")
        signature_path = Path(directory, "signature")
        signers_path.write_text(signers, encoding="ascii", newline="\n")
        signature_path.write_bytes(signature)
        command = [find_ssh_keygen(), "-Y", "verify", "-f", str(signers_path)]
        command += ["-I", IDENTITY, "-n", release, "-s", str(signature_path)]
        try:
            result = subprocess.run(
                command,
                input=sums,
                capture_output=True,
                check=False,
                timeout=30,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SignatureError(f"Signature non vérifiable : {error}") from error
    if result.returncode != 0:
        raise SignatureError(f"La signature de {release} est refusée.")
    return parse_sums(sums)


def parse_sums(sums: bytes) -> dict[str, str]:
    """Lire un ``SHA256SUMS`` sans rien tolérer d'inattendu."""

    digests: dict[str, str] = {}
    for line in sums.decode("utf-8", "replace").splitlines():
        match = _SUM_LINE.fullmatch(line)
        if match is None or match[2] in digests:
            raise SignatureError(f"{SUMS_FILENAME} contient une ligne invalide.")
        digests[match[2]] = match[1]
    if not digests:
        raise SignatureError(f"{SUMS_FILENAME} est vide.")
    return digests
