from __future__ import annotations

import ast


FREETURN_RELEASES = {
    "minimum": {
        "version": "v4.1.2",
        "sha256": "91fcea2aa5558d019431da31aa1f32baa0ffb943600529810e073ffa22f83100",
    },
    "compatibility": (
        {
            "version": "v4.2.1",
            "sha256": "e17725c29237d344c1607d1391c91d977521834508640dc158f9b21c06414916",
        },
        {
            "version": "v5.0.0",
            "sha256": "970c2a6dda802bc2ba58be8ad94e66e2d602fb0248c4c00003eba7b77eefe14b",
        },
    ),
    "fallback": {
        "version": "v5.1.0",
        "sha256": "970c2a6dda802bc2ba58be8ad94e66e2d602fb0248c4c00003eba7b77eefe14b",
    },
}

XRAY_RELEASES = {
    "minimum": {
        "version": "v26.10.31",
    },
    "recommended": {
        "version": "v26.12.22",
        "sha256": {
            "64": "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e",
            "arm64-v8a": "8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6",
            "arm32-v7a": "e3cc6a228c80c19083cb5a4499d84c060bfa27f8273af22ef88a74ca0aa3cfe6",
            "arm32-v6": "9fcaa38616a6fa695bccca2d915039ff7e9d900c9c9be6cb26fa9bed990e55ef",
            "32": "7278989980b02dabd7935bfa43de8a970b5f3cd5695df80b69dbf20953bdb774",
            "s390x": "8f9bcce0c3a49109c66043328b7658ddbd9c82db8f7efde489145e7601f2b7a8",
            "riscv64": "76ad57b5226476d5fd03f93fdd0dc48d7cf789e8bbb856f7030074e601b845ff",
        },
    },
}


def _version_tuple(tag: str) -> tuple[int, ...]:
    value = str(tag or "").strip()
    if value.startswith("v"):
        value = value[1:]
    return tuple(int(part) for part in value.split("."))


def _freeturn_entries() -> tuple[dict[str, str], ...]:
    return (
        FREETURN_RELEASES["minimum"],
        *FREETURN_RELEASES["compatibility"],
        FREETURN_RELEASES["fallback"],
    )


FREETURN_MIN_VERSION = FREETURN_RELEASES["minimum"]["version"]
FREETURN_FALLBACK_VERSION = FREETURN_RELEASES["fallback"]["version"]
FREETURN_COMPATIBILITY_VERSIONS = tuple(item["version"] for item in FREETURN_RELEASES["compatibility"])
FREETURN_PINNED_SCRIPT_SHA256 = {item["version"]: item["sha256"] for item in _freeturn_entries()}
FREETURN_APPROVED_VERSIONS = frozenset(FREETURN_PINNED_SCRIPT_SHA256)

XRAY_MINIMUM_VERSION = XRAY_RELEASES["minimum"]["version"]
XRAY_MIN_CORE = _version_tuple(XRAY_MINIMUM_VERSION)
XRAY_RECOMMENDED_VERSION = XRAY_RELEASES["recommended"]["version"]
XRAY_PINNED_SHA256 = dict(XRAY_RELEASES["recommended"]["sha256"])


def agent_config(integration: str) -> dict[str, object]:
    if integration == "freeturn":
        return {
            "min_version": FREETURN_MIN_VERSION,
            "fallback_version": FREETURN_FALLBACK_VERSION,
            "script_sha256": dict(FREETURN_PINNED_SCRIPT_SHA256),
        }
    if integration == "xray":
        return {
            "min_core_tag": XRAY_MINIMUM_VERSION,
            "min_core": XRAY_MIN_CORE,
            "recommended_version": XRAY_RECOMMENDED_VERSION,
            "digests": dict(XRAY_PINNED_SHA256),
        }
    raise ValueError("unknown release integration")


def embed_agent_config(integration: str, source: str) -> str:
    config = agent_config(integration)
    config_line = "_OBHOD_RELEASE_CONFIG = %r\n" % config
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return config_line + source

    insert_after = 0
    for index, node in enumerate(tree.body):
        is_module_docstring = (
            index == 0
            and isinstance(node, ast.Expr)
            and isinstance(node.value, (ast.Str, ast.Constant))
            and isinstance(getattr(node.value, "value", None), str)
        )
        if is_module_docstring or (isinstance(node, ast.ImportFrom) and node.module == "__future__"):
            insert_after = int(getattr(node, "end_lineno", node.lineno))
            continue
        break

    offset = sum(len(line) for line in source.splitlines(keepends=True)[:insert_after])
    return source[:offset] + config_line + source[offset:]
