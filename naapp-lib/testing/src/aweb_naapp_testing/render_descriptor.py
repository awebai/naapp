"""A hosted service's Render descriptor (its ``render.yaml``), read as its tests
and the image smoke use it: the build fields, the custom domains, and the
environment, where a ``sync: false`` setting is the operator's to supply and
every credential is a secret file Render mounts at ``/etc/secrets/<name>``.

``environment`` makes the settings a service starts from out of its
descriptor, with throwaway files in place of the operator's secret files.

It reads the one shape those descriptors are written in (one web service; scalar
fields, an ``image`` with its ``url``, a ``domains`` list and an ``envVars``
list), and refuses any other line.
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path

SECRET_FILES = "/etc/secrets/"

_SCALAR = re.compile(r"^    ([A-Za-z]+): ?(.*)$")
_LIST_ITEM = re.compile(r"^      - (\S.*)$")
_IMAGE_URL = re.compile(r"^      url: (\S+)$")
_ENV_KEY = re.compile(r"^      - key: ([A-Z][A-Z0-9_]*)$")
_ENV_FIELD = re.compile(r"^        (value|sync): (.*)$")
_SECRET_FILE = re.compile(r"/etc/secrets/([a-z0-9][a-z0-9-]*)")


def _scalar(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1]
    return text


@dataclass(frozen=True)
class RenderService:
    fields: dict[str, str]
    domains: tuple[str, ...]
    # A value, or None for a ``sync: false`` setting the operator supplies.
    env: dict[str, str | None]

    @classmethod
    def load(cls, path: Path) -> RenderService:
        lines = [
            line
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        if lines[:2] != ["services:", "  - type: web"]:
            raise ValueError(f"{path}: not one web service")
        fields: dict[str, str] = {"type": "web"}
        domains: list[str] = []
        env: dict[str, str | None] = {}
        section = ""
        key = ""
        for line in lines[2:]:
            scalar = _SCALAR.match(line)
            if scalar:
                name, value = scalar.groups()
                if name in fields or (name in ("image", "domains", "envVars") and value):
                    raise ValueError(f"{path}: {line!r}")
                section = name if name in ("image", "domains", "envVars") else ""
                if not section:
                    fields[name] = _scalar(value)
                continue
            if section == "image" and "image" not in fields and (url := _IMAGE_URL.match(line)):
                fields["image"] = url.group(1)
                continue
            if section == "domains" and (item := _LIST_ITEM.match(line)):
                domains.append(_scalar(item.group(1)))
                continue
            if section == "envVars" and (entry := _ENV_KEY.match(line)):
                key = entry.group(1)
                if key in env:
                    raise ValueError(f"{path}: {key} is listed twice")
                env[key] = None
                continue
            if section == "envVars" and key and (setting := _ENV_FIELD.match(line)):
                kind, value = setting.groups()
                if kind == "sync" and value == "false":
                    key = ""
                    continue
                if kind == "value":
                    env[key] = _scalar(value)
                    key = ""
                    continue
            raise ValueError(f"{path}: {line!r}")
        return cls(fields=fields, domains=tuple(domains), env=env)

    def secret_files(self) -> dict[str, list[str]]:
        """Each secret file the settings name, with the settings that name it."""
        named: dict[str, list[str]] = {}
        for key, value in self.env.items():
            for name in _SECRET_FILE.findall(value or ""):
                named.setdefault(name, []).append(key)
        return named

    def operator_settings(self) -> list[str]:
        return [key for key, value in self.env.items() if value is None]


@dataclass
class ThrowawayFiles:
    """Stand-ins for the operator's secret files, written into ``directory``:
    ``contents`` by file name; any other file named by a key setting (a
    ``*_KEY_FILE`` or ``*_KEY_FILES`` path) gets its own random 64-hex seed, and
    the rest a random token."""

    directory: Path
    contents: dict[str, str] = field(default_factory=dict)

    def write(self, service: RenderService) -> None:
        self.directory.chmod(0o755)
        for name, keys in service.secret_files().items():
            if name in self.contents:
                text = self.contents[name]
            elif any(key.endswith(("_KEY_FILE", "_KEY_FILES")) for key in keys):
                text = secrets.token_hex(32)
            else:
                text = secrets.token_urlsafe(32)
            path = self.directory / name
            path.write_text(text + "\n", encoding="utf-8")
            # Readable by the image's user, writable by no one else: the
            # mounted-file and key-file readers refuse a writable file.
            path.chmod(0o444)


def environment(
    service: RenderService,
    *,
    operator: dict[str, str],
    files: Path | None = None,
) -> dict[str, str]:
    """The service's settings: its descriptor's values, ``operator``'s for its
    ``sync: false`` ones (exactly those), and, when ``files`` is given, its
    secret-file paths moved into that directory."""
    if set(operator) != set(service.operator_settings()):
        raise ValueError(
            f"the operator supplies exactly {sorted(service.operator_settings())},"
            f" not {sorted(operator)}"
        )
    settings: dict[str, str] = {}
    for key, value in service.env.items():
        if value is None:
            settings[key] = operator[key]
        elif files is not None:
            settings[key] = value.replace(SECRET_FILES, f"{files}/")
        else:
            settings[key] = value
    return settings


def env_file(settings: dict[str, str]) -> str:
    """``settings`` as a ``docker run --env-file``, one literal value a line."""
    lines = []
    for key, value in settings.items():
        if "\n" in value:
            raise ValueError(f"{key} spans lines")
        lines.append(f"{key}={value}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    """``python -m aweb_naapp_testing.render_descriptor <render.yaml> <dir>
    <operator.json> <contents.json>``: writes the throwaway secret files into
    ``<dir>`` and prints the service's settings, with ``/etc/secrets`` paths
    kept, as an env file."""
    import sys

    descriptor, directory, operator, contents = argv if argv is not None else sys.argv[1:]
    service = RenderService.load(Path(descriptor))
    ThrowawayFiles(Path(directory), json.loads(contents)).write(service)
    sys.stdout.write(env_file(environment(service, operator=json.loads(operator))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
