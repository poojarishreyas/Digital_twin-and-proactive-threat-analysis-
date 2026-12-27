"""Replaces real secrets with dummies, so no real credential enters the twin.

Looks in settings, command lines and mounted config files. A weak password is replaced
by a different weak one, so the weakness survives. The same real value always becomes
the same dummy, so services can still log in to each other.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from urllib.parse import unquote

from .blueprint import Blueprint, Mount

SECRET_KEY = re.compile(r"PASS(WORD|WD|PHRASE)?($|_)|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|"
                        r"ACCESS_?KEY|ENCRYPTION_?KEY|SIGNING_?KEY|CREDENTIAL|_PWD$", re.I)
NOT_SECRET = re.compile(r"_(FILE|TTL|EXPIRY|EXPIRES\w*|URL|PATH|LENGTH|ALGORITHM|ALG|NAME)$|"
                        r"TOKENS$|TOKENIZER", re.I)
URL_PASSWORD = re.compile(r"(://[^\s:/@]*:)([^\s/@]+)(@)")
FLAG = re.compile(r"(--?([A-Za-z][\w-]*)[ =])([^\s\"']+)")
# Matches config lines, minified JSON and connection strings such as "Host=db;Password=x".
ASSIGNMENT = re.compile(r"""(?:^|(?<=[{,;\s]))(["']?([\w.-]+)["']?[ \t]*[:=][ \t]*)"""
                        r"""("[^"\n]*"|'[^'\n]*'|[^\s"',;}]+)""", re.M)
SQL_PASSWORD = re.compile(r"((?:PASSWORD|IDENTIFIED\s+BY)\s+)'([^'\n]+)'", re.I)
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
CONFIG_SUFFIXES = {".env", ".ini", ".cfg", ".conf", ".cnf", ".toml", ".yml", ".yaml", ".json",
                   ".properties"}
KEYSTORES = {".p12", ".pfx", ".jks", ".keystore", ".kdbx"}
MAX_MOUNT_BYTES = 20_000_000

WEAK_POOL = ["password1", "admin123", "letmein1", "qwerty12", "welcome1", "changeme"]
FLAGS = {"", "0", "1", "true", "false", "yes", "no", "on", "off", "null"}  # switches, not secrets
COMMON = {*WEAK_POOL, "password", "admin", "root", "postgres", "secret", "test", "guest",
          "123456", "12345678", "qwerty", "letmein", "example", "default", "toor", "pass"}


def is_weak(value: str) -> bool:
    return len(value) < 8 or value.lower() in COMMON


def is_secret_name(name: str) -> bool:
    name = re.sub(r"[-.]", "_", name)
    return bool(SECRET_KEY.search(name)) and not NOT_SECRET.search(name)


def mounted_files(mount: Mount) -> list[Path] | None:
    """Files behind a mount, or None if it cannot be copied (missing, special or too large)."""
    source = Path(mount.source)
    if not mount.source or not (source.is_file() or source.is_dir()):
        return None
    files = [source] if source.is_file() else sorted(
        p for p in source.rglob("*") if p.is_file() and not p.is_symlink())
    return files if sum(p.stat().st_size for p in files) <= MAX_MOUNT_BYTES else None


class Sanitizer:
    def __init__(self, twin_name: str):
        self.twin_name = twin_name
        self.mapping: dict[str, str] = {}
        self.weak: list[str] = []
        self.notes: list[str] = []

    def dummy(self, value: str, location: str) -> str:
        if value.lower() in FLAGS or value.startswith(("$", "<", "{{")):  # a switch or a reference
            return value
        if value.startswith("twin-dummy-"):  # already replaced
            return value
        if is_weak(value) and location not in self.weak:
            self.weak.append(location)
        if value not in self.mapping:
            if is_weak(value):
                used = set(self.mapping.values()) | {value}
                pool = WEAK_POOL + [f"pass{n}" for n in range(1000)]
                self.mapping[value] = next(p for p in pool if p not in used)
            else:
                # Derived from the location only, never from the real value.
                digest = hashlib.sha256(f"{self.twin_name}/{location}".encode()).hexdigest()
                self.mapping[value] = f"twin-dummy-{digest[:40]}"
        return self.mapping[value]

    def blueprint(self, original: Blueprint) -> Blueprint:
        clean = original.model_copy(deep=True)
        services = sorted(clean.services.items())
        for name, service in services:
            for key, value in service.environment.items():
                if is_secret_name(key):
                    service.environment[key] = self.dummy(value, f"{name}.{key}")
                else:
                    service.environment[key] = self._embedded(value, f"{name}.{key}")
            for field in ("command", "entrypoint"):
                if getattr(service, field):
                    setattr(service, field, self._arguments(getattr(service, field), name))
        # Read every file once before cleaning any, so a secret first seen in one is also
        # recognised in the others.
        for _, service in services:
            for mount in service.mounts:
                self._digest(mount)
        self.notes.clear()
        for name, service in services:
            for mount in service.mounts:
                mount.digest = self._digest(mount)
            # A last pass catches strong secrets repeated under innocent names.
            service.environment = {k: self.text(v) for k, v in service.environment.items()}
            for field in ("command", "entrypoint"):
                if getattr(service, field):
                    setattr(service, field, [self.text(p) for p in getattr(service, field)])
            if service.healthcheck and isinstance(service.healthcheck.get("test"), list):
                service.healthcheck["test"] = [
                    self.text(p) for p in self._arguments(service.healthcheck["test"], name)]
        clean.weak_secrets = sorted(self.weak)
        return clean

    def _embedded(self, value: str, location: str) -> str:
        """Secrets inside a longer value: URLs, connection strings, JSON."""
        value = URL_PASSWORD.sub(
            lambda m: m[1] + self.dummy(unquote(m[2]), location) + m[3], value)
        return ASSIGNMENT.sub(lambda m: self._assignment(m, location), value)

    def _arguments(self, parts: list[str], name: str) -> list[str]:
        """Handles ["--password", "x"], ["--password=x"] and "sh -c 'app --password x'"."""
        out: list[str] = []
        for part in parts:
            before = out[-1] if out else ""
            if (re.fullmatch(r"--?[A-Za-z][\w-]*", before) and is_secret_name(before.lstrip("-"))
                    and not part.startswith("-")):
                out.append(self.dummy(part, f"{name}.{before}"))
                continue
            part = FLAG.sub(lambda m: m[1] + self.dummy(m[3], f"{name}.--{m[2]}")
                            if is_secret_name(m[2]) and not m[3].startswith("-") else m[0], part)
            out.append(URL_PASSWORD.sub(
                lambda m: m[1] + self.dummy(unquote(m[2]), f"{name}.command") + m[3], part))
        return out

    def text(self, content: str) -> str:
        """Weak values are skipped here: replacing a word like 'postgres' would break things."""
        for real in sorted(self.mapping, key=len, reverse=True):
            if not is_weak(real):
                content = content.replace(real, self.mapping[real])
                content = content.replace(real.replace("$$", "$"), self.mapping[real])
        return content

    def file(self, path: Path, secret: bool = False) -> bytes | None:
        """The file as the twin may see it, or None if it must stay out entirely."""
        if path.suffix.lower() in KEYSTORES:
            self.notes.append(f"{path.name}: key store left out, because it may hold real keys")
            return None
        data = path.read_bytes()
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            return data
        if PRIVATE_KEY.search(content):
            self.notes.append(f"{path.name}: private key removed, so a server that needs it "
                              "will not start")
            content = PRIVATE_KEY.sub("private key removed by the twin", content)
        elif secret:
            return self.dummy(content.strip(), f"file.{path.name}").encode()
        if path.suffix.lower() in CONFIG_SUFFIXES or path.name.startswith(".env"):
            content = self._embedded(content, path.name)
        elif path.suffix.lower() == ".sql":
            content = SQL_PASSWORD.sub(
                lambda m: f"{m[1]}'{self.dummy(m[2], f'{path.name}.PASSWORD')}'", content)
        return self.text(content).encode("utf-8")

    def _assignment(self, match: re.Match, location: str) -> str:
        start, key, value = match.groups()
        if not is_secret_name(key):
            return match[0]
        quote = value[0] if value[0] in "\"'" else ""
        inner = value[1:-1] if quote else value
        return f"{start}{quote}{self.dummy(inner, f'{location}.{key}')}{quote}"

    def _digest(self, mount: Mount) -> str:
        files = mounted_files(mount) if mount.kind in ("bind", "secret") else None
        if files is None:
            return ""
        total = hashlib.sha256()
        for path in files:
            total.update(str(path).encode() + b"\0" + (self.file(path, mount.kind == "secret") or b""))
        return total.hexdigest()
