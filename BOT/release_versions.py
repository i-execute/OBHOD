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
        "version": "v26.11.9",
        "sha256": {
            "64": "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
            "arm64-v8a": "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
            "arm32-v7a": "19c51e08a6562705fb1cb032a84fd87df21d7e27b194f035be7e754dbe3a97b3",
            "arm32-v6": "955be2b84854ba566b2afc6c20186967e5a0ce7b2078e0f4e9a99e3aac662f38",
            "32": "225343a01db48e23c1d3091e7fa45971b0d12c20943927846a4a87da374e384d",
            "s390x": "5657912fbd7429d8a0202dccd8815a297fe49d009216a5359af238ebb6f0db4c",
            "riscv64": "296884b8601ee95dba31e6664c6121d80e33697382a1f564f05b028e61601a84",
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
