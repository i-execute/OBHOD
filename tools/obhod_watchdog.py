from __future__ import annotations

import ast
import base64
import gzip
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "tools" / "obhod_protection.baseline.json"

PROTECTED = (
    "BOT/antiddos.py",
    "BOT/app.py",
    "BOT/bootstrap.py",
    "BOT/telegram.py",
    "BOT/telegram_payloads.py",
    "BOT/rich.py",
    "BOT/ui.py",
    "BOT/network_input.py",
    "BOT/network_panel.py",
    "BOT/network_reconcile.py",
    "BOT/network_screens.py",
    "BOT/ftnetwork.py",
    "BOT/update_supervisor.py",
    "BOT/dbg.py",
    "BOT/debug_panel/ddos_actions.py",
    "BOT/debug_panel/ddos_policy.py",
    "BOT/debug_panel/rkn_sources.py",
    "BOT/config.py",
    "BOT/freeturn.py",
    "BOT/ftpanel.py",
    "BOT/main.py",
    "BOT/panel.py",
    "BOT/socks5.py",
    "BOT/egress_probe.py",
    "BOT/proxy_health.py",
    "BOT/proxy_health_runtime.py",
    "BOT/sub_names.py",
    "BOT/subs.py",
    "BOT/store.py",
    "BOT/private_fs.py",
    "BOT/xray.py",
    "BOT/xrayrpc.py",
    "BOT/cloudflared.py",
    "BOT/audit.py",
    "BOT/guard.py",
    "BOT/inline.py",
    "BOT/ratelimit.py",
    "BOT/releases.py",
    "BOT/release_versions.py",
    "BOT/rkn_live.py",
    "BOT/rkn_protected.py",
    "BOT/rkn_seed.py",
    "BOT/rkn_update.py",
    "BOT/rkn_transaction.py",
    "BOT/fwguard.py",
    "BOT/portguard.py",
    "BOT/turnscan.py",
    "BOT/seclog.py",
    "BOT/shell.py",
    "BOT/update.py",
    "BOT/vkcalls.py",
    "Storage/remote/cloudflared_agent.py",
    "Storage/remote/ddos_agent.py",
    "Storage/remote/fail2ban_agent.py",
    "Storage/remote/freeturn_agent.py",
    "Storage/remote/freeturn_install.b64",
    "Storage/remote/rkn_upstream_agent.py",
    "Storage/remote/ssh_agent.py",
    "Storage/remote/sub_server.py",
    "Storage/remote/xray_agent.py",
    "Storage/obhod_install.sh",
    "Storage/obhod.service",
    "Storage/obhod_setup.py",
    "requirements.txt",
    "get.sh",
    "run.sh",
    "tools/obhod_watchdog.py",
)

SCANNED = ("BOT", "Storage/remote")

FORBIDDEN_CALLS = (
    r"shell\s*=\s*True",
    r"\bos\.system\(",
    r"\bos\.popen\(",
    r"(?<![A-Za-z0-9_.])eval\(",
    r"(?<![A-Za-z0-9_.])exec\(",
    r"pickle\.loads",
    r"yaml\.load\(",
)

IPTABLES_FORBIDDEN = (
    ('"-P"', "a default policy must never be changed"),
    ("'--policy'", "a default policy must never be changed"),
    ('"-F", "INPUT"', "the INPUT chain must never be flushed"),
    ('"-X", "INPUT"', "the INPUT chain must never be deleted"),
    ('"INPUT", "-j", "DROP"', "INPUT must never get a blanket drop"),
    ('"INPUT", "-j", "ACCEPT"', "INPUT must never get a blanket accept"),
    ("-F INPUT", "the INPUT chain must never be flushed"),
    ("-P INPUT", "a default policy must never be changed"),
)


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def digest(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def python_files() -> list[Path]:
    out: list[Path] = []
    for entry in SCANNED:
        base = ROOT / entry
        if base.is_file():
            out.append(base)
            continue
        if not base.is_dir():
            continue
        out.extend(sorted(p for p in base.rglob("*.py") if p.is_file() and "__pycache__" not in p.parts))
    return out


def check_no_dangerous_calls() -> list[str]:
    problems: list[str] = []
    for path in python_files():
        body = read(path)
        for pattern in FORBIDDEN_CALLS:
            match = re.search(pattern, body)
            if match:
                problems.append("%s uses %s" % (path.relative_to(ROOT), match.group(0)))
    return problems


def check_firewall_is_untouched() -> list[str]:
    body = read(ROOT / "Storage" / "remote" / "fail2ban_agent.py")
    problems = []
    for token, reason in IPTABLES_FORBIDDEN:
        if token in body:
            problems.append("fail2ban_agent.py contains %s: %s" % (token, reason))
    return problems


def check_subscription_secrets() -> list[str]:
    body = read(ROOT / "Storage" / "remote" / "sub_server.py")
    problems = []
    if "hmac.compare_digest" not in body:
        problems.append("sub_server.py must compare subscription keys in constant time")
    if '"0" * 64' not in body:
        problems.append("sub_server.py must answer a miss with a dummy comparison")
    if "islink" not in body:
        problems.append("sub_server.py must refuse a linked registry file")
    return problems


def check_owner_gate() -> list[str]:
    body = read(ROOT / "BOT" / "app.py")
    problems = []
    for token, reason in (
        ("who == self.admin_id", "the inline query must be answered only to the owner"),
        ("is_personal=True", "inline results must stay private to one user"),
        ("cache_time=0", "inline results must never be cached by telegram"),
        ("self.admin_id", "the direct message path must keep the admin gate"),
    ):
        if token not in body:
            problems.append("app.py is missing %s: %s" % (token, reason))
    return problems


def check_inline_gate() -> list[str]:
    body = read(ROOT / "BOT" / "inline.py")
    problems = []
    if "hmac.new(" not in body:
        problems.append("inline.py must derive tokens with hmac")
    if "os.urandom(32)" not in body:
        problems.append("inline.py must fall back to a random secret")
    if "MARKER" not in body:
        problems.append("inline.py must keep the delete marker")
    return problems


def check_key_injection() -> list[str]:
    body = read(ROOT / "Storage" / "remote" / "ssh_agent.py")
    problems = []
    if "def clean_public_key" not in body:
        problems.append("ssh_agent.py must validate a public key before writing it")
    if "O_NOFOLLOW" not in body:
        problems.append("ssh_agent.py must not write the key file through a link")
    if "CONTROL" not in body:
        problems.append("ssh_agent.py must refuse control characters in a key")
    return problems


def check_release_allowlist() -> list[str]:
    body = read(ROOT / "Storage" / "remote" / "xray_agent.py")
    problems = []
    if "ALLOWED_HOSTS" not in body or "github.com" not in body:
        problems.append("xray_agent.py must keep the release host allowlist")
    if 'parsed.scheme != "https"' not in body:
        problems.append("xray_agent.py must refuse a release that is not https")
    if "MAX_REDIRECTS" not in body:
        problems.append("xray_agent.py must cap redirects")
    return problems


def literal(name: str, body: str):
    try:
        tree = ast.parse(body)
    except SyntaxError:
        return None
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name) and target.id == name:
                try:
                    return ast.literal_eval(node.value)
                except (ValueError, SyntaxError):
                    return None
    return None


HEX64 = re.compile(r"^[0-9a-f]{64}$")
VERSION_TAG = re.compile(r"^v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$")


def check_release_pins() -> list[str]:
    problems: list[str] = []
    registry = read(ROOT / "BOT" / "release_versions.py")
    freeturn_releases = literal("FREETURN_RELEASES", registry) or {}
    xray_releases = literal("XRAY_RELEASES", registry) or {}
    turn = read(ROOT / "Storage" / "remote" / "freeturn_agent.py")
    xray_agent = read(ROOT / "Storage" / "remote" / "xray_agent.py")
    bot = read(ROOT / "BOT" / "freeturn.py")
    xrayrpc = read(ROOT / "BOT" / "xrayrpc.py")
    dpi = read(ROOT / "BOT" / "dpi.py")

    if not isinstance(freeturn_releases, dict):
        problems.append("release_versions.py must define the FreeTurn release registry")
        freeturn_releases = {}
    if not isinstance(xray_releases, dict):
        problems.append("release_versions.py must define the Xray release registry")
        xray_releases = {}
    if set(freeturn_releases) != {"minimum", "compatibility", "fallback"}:
        problems.append("release_versions.py must define approved FreeTurn minimum, compatibility, and fallback releases")

    minimum_release = freeturn_releases.get("minimum")
    fallback_release = freeturn_releases.get("fallback")
    compatibility_releases = freeturn_releases.get("compatibility")
    if not isinstance(minimum_release, dict) or not isinstance(fallback_release, dict):
        problems.append("release_versions.py must pin FreeTurn minimum and fallback releases")
        minimum_release = minimum_release if isinstance(minimum_release, dict) else {}
        fallback_release = fallback_release if isinstance(fallback_release, dict) else {}
    if not isinstance(compatibility_releases, (list, tuple)):
        problems.append("release_versions.py must list approved FreeTurn compatibility releases")
        compatibility_releases = ()

    entries = [minimum_release, *compatibility_releases, fallback_release]
    freeturn_pins: dict[str, str] = {}
    for item in entries:
        if not isinstance(item, dict):
            problems.append("release_versions.py contains an invalid FreeTurn release entry")
            continue
        version = str(item.get("version", "") or "")
        value = str(item.get("sha256", "") or "")
        if not VERSION_TAG.fullmatch(version):
            problems.append("release_versions.py contains an invalid FreeTurn release version")
        if not HEX64.fullmatch(value):
            problems.append("release_versions.py has no valid FreeTurn installer digest for %s" % (version or "an approved release"))
        if version in freeturn_pins:
            problems.append("release_versions.py contains a duplicate FreeTurn version: %s" % version)
        freeturn_pins[version] = value
    fallback = str(fallback_release.get("version", "") or "")
    freeturn_minimum = str(minimum_release.get("version", "") or "")
    if not fallback or fallback not in freeturn_pins:
        problems.append("release_versions.py must pin the FreeTurn fallback installer digest")
    if not freeturn_minimum or freeturn_minimum not in freeturn_pins:
        problems.append("release_versions.py must keep the FreeTurn minimum version pinned")
    if VERSION_TAG.fullmatch(fallback) and VERSION_TAG.fullmatch(freeturn_minimum):
        fallback_tuple = tuple(int(part) for part in fallback[1:].split("."))
        freeturn_minimum_tuple = tuple(int(part) for part in freeturn_minimum[1:].split("."))
        if fallback_tuple < freeturn_minimum_tuple:
            problems.append("the FreeTurn fallback must not be below its protected minimum")

    xray_minimum_release = xray_releases.get("minimum")
    xray_recommended_release = xray_releases.get("recommended")
    if (
        set(xray_releases) != {"minimum", "recommended"}
        or not isinstance(xray_minimum_release, dict)
        or not isinstance(xray_recommended_release, dict)
    ):
        problems.append("release_versions.py must define the Xray minimum and recommended releases")
        xray_minimum_release = xray_minimum_release if isinstance(xray_minimum_release, dict) else {}
        xray_recommended_release = xray_recommended_release if isinstance(xray_recommended_release, dict) else {}
    xray_minimum = str(xray_minimum_release.get("version", "") or "")
    xray_pinned = str(xray_recommended_release.get("version", "") or "")
    xray_digests = xray_recommended_release.get("sha256", {})
    if not VERSION_TAG.fullmatch(xray_minimum):
        problems.append("release_versions.py must keep a valid Xray minimum version")
    if not VERSION_TAG.fullmatch(xray_pinned):
        problems.append("release_versions.py must keep a valid recommended Xray version")
    if VERSION_TAG.fullmatch(xray_minimum) and VERSION_TAG.fullmatch(xray_pinned):
        minimum_tuple = tuple(int(part) for part in xray_minimum[1:].split("."))
        pinned_tuple = tuple(int(part) for part in xray_pinned[1:].split("."))
        if pinned_tuple < minimum_tuple:
            problems.append("the recommended Xray release must not be below its protected minimum")
    assets = literal("ASSETS", xray_agent) or {}
    if not isinstance(assets, dict):
        problems.append("xray_agent.py must keep its architecture-to-asset map")
        assets = {}
    if not isinstance(xray_digests, dict):
        problems.append("release_versions.py must include recommended Xray release digests")
        xray_digests = {}
    for asset in sorted(set(assets.values())):
        value = str(xray_digests.get(asset, "") or "")
        if not HEX64.fullmatch(value):
            problems.append("release_versions.py has no pinned Xray digest for the %s asset" % asset)

    if 'return release_versions.agent_config("freeturn")' not in turn:
        problems.append("freeturn agent must load its versions from the central release registry")
    if 'return release_versions.agent_config("xray")' not in xray_agent:
        problems.append("xray agent must load its versions from the central release registry")
    if 'MIN_VERSION = release_versions.FREETURN_MIN_VERSION' not in bot:
        problems.append("freeturn.py must read its minimum version from release_versions.py")
    if 'FALLBACK_VERSION = release_versions.FREETURN_FALLBACK_VERSION' not in bot:
        problems.append("freeturn.py must read its fallback version from release_versions.py")
    if 'PINNED_SCRIPT_SHA256 = dict(release_versions.FREETURN_PINNED_SCRIPT_SHA256)' not in bot:
        problems.append("freeturn.py must read its installer pins from release_versions.py")
    if 'MIN_VERSION = _RELEASE_CONFIG["min_version"]' not in turn or 'FALLBACK_VERSION = _RELEASE_CONFIG["fallback_version"]' not in turn:
        problems.append("freeturn_agent.py must use the embedded central minimum and fallback versions")
    if 'SCRIPT_SHA256 = dict(_RELEASE_CONFIG["script_sha256"])' not in turn:
        problems.append("freeturn_agent.py must use the embedded central installer pins")
    if 'embed_agent_config("freeturn", source)' not in bot:
        problems.append("freeturn.py must embed the central release registry in its standalone agent")
    if 'RECOMMENDED_VERSION = release_versions.XRAY_RECOMMENDED_VERSION' not in xrayrpc:
        problems.append("xrayrpc.py must read its recommended version from release_versions.py")
    if 'PINNED_SHA256 = dict(release_versions.XRAY_PINNED_SHA256)' not in xrayrpc:
        problems.append("xrayrpc.py must read its release digests from release_versions.py")
    if 'MIN_CORE_TAG = release_versions.XRAY_MINIMUM_VERSION' not in dpi or 'MIN_CORE = release_versions.XRAY_MIN_CORE' not in dpi:
        problems.append("dpi.py must keep Xray's minimum-version protection connected to release_versions.py")
    if 'MIN_CORE = tuple(_RELEASE_CONFIG["min_core"])' not in xray_agent or 'MIN_CORE_TAG = _RELEASE_CONFIG["min_core_tag"]' not in xray_agent:
        problems.append("xray_agent.py must use the embedded central minimum-version protection")
    if 'PINNED = _RELEASE_CONFIG["recommended_version"]' not in xray_agent or 'DIGESTS = dict(_RELEASE_CONFIG["digests"])' not in xray_agent:
        problems.append("xray_agent.py must use the embedded recommended version and digest pins")
    if 'embed_agent_config("xray", source)' not in xrayrpc:
        problems.append("xrayrpc.py must embed the central release registry in its standalone agent")
    if "if not expected:" not in turn:
        problems.append("freeturn_agent.py must refuse an install script without a published digest")
    if "checksums.txt" not in turn or "https://github.com" not in turn:
        problems.append("freeturn_agent.py must read the release checksums from github")
    if "checksums.txt" not in bot:
        problems.append("freeturn.py must read the release checksums of a newer tag")

    release_tags = set(freeturn_pins) | {xray_minimum, xray_pinned}
    for version in release_tags:
        for label, source in (
            ("freeturn.py", bot),
            ("freeturn_agent.py", turn),
            ("xrayrpc.py", xrayrpc),
            ("xray_agent.py", xray_agent),
            ("dpi.py", dpi),
        ):
            if version and version in source:
                problems.append("%s duplicates release version %s instead of reading release_versions.py" % (label, version))
    bundle_pin = str(literal("BUNDLED_INSTALL_SHA256", turn) or "")
    bundle_path = ROOT / "Storage" / "remote" / "freeturn_install.b64"
    if not HEX64.match(bundle_pin):
        problems.append("freeturn_agent.py must pin its hardened bundled installer")
    else:
        try:
            packed = "".join(bundle_path.read_text(encoding="ascii").split())
            bundle = gzip.decompress(base64.b64decode(packed, validate=True))
        except (OSError, ValueError):
            bundle = b""
            problems.append("freeturn bundled installer is not valid gzip base64")
        if bundle:
            if hashlib.sha256(bundle).hexdigest() != bundle_pin:
                problems.append("freeturn bundled installer digest does not match its pin")
            if b"RPC_COMMANDS" not in bundle:
                problems.append("freeturn bundled installer is not an RPC installer")
            markers = (
                b"ufw " + b"allow ",
                b"ufw " + b"insert ",
                b"--add" + b"-port=",
                b"--add" + b"-rich-rule=",
                b"iptables -I" + b" INPUT ",
                b"iptables -A" + b" INPUT ",
                b"nft add" + b" rule",
                b"nft insert" + b" rule",
                b"ufw delete" + b" allow",
                b"ufw --force" + b" delete",
                b"--remove" + b"-port=",
                b"--remove" + b"-rich-rule=",
                b"iptables -D" + b" INPUT ",
                b"nft delete" + b" rule",
            )
            if any(marker in bundle for marker in markers):
                problems.append("freeturn bundled installer must not mutate inbound firewall port rules")
    cloudflared = read(ROOT / "Storage" / "remote" / "cloudflared_agent.py")
    cloudflared_version = str(literal("PINNED_VERSION", cloudflared) or "")
    cloudflared_digests = literal("PINNED_SHA256", cloudflared) or {}
    if not re.match(r"^\d{4}\.\d{1,2}\.\d{1,2}$", cloudflared_version):
        problems.append("cloudflared_agent.py must keep a pinned fallback version")
    for arch in ("amd64", "arm64"):
        if not HEX64.match(str(cloudflared_digests.get(arch, "") or "")):
            problems.append("cloudflared_agent.py has no pinned digest for %s" % arch)
    if "https://api.github.com" not in cloudflared or "https://github.com" not in cloudflared:
        problems.append("cloudflared_agent.py must use only verified github release metadata")
    if "clean_local_url" not in cloudflared or "--no-autoupdate" not in cloudflared:
        problems.append("cloudflared_agent.py must restrict quick tunnels to a local managed endpoint")
    core = read(ROOT / "BOT" / "xray.py")
    if "VERSION_CHOICES = (XRAY_VERSION, LATEST_CHOICE)" not in core:
        problems.append("xray.py must offer the single pinned version and latest, nothing else")
    if "version: str = LATEST_CHOICE" not in core:
        problems.append("xray.py must install the latest release by default")
    return problems


def check_release_api() -> list[str]:
    body = read(ROOT / "BOT" / "releases.py")
    problems: list[str] = []
    if "https://api.github.com" not in body:
        problems.append("releases.py must talk to the github api over https")
    for token in ("Authorization", "token ", "GITHUB_TOKEN", "Bearer"):
        if token in body:
            problems.append("releases.py must hold no credential, %s found" % token.strip())
    if "X-RateLimit-Remaining" not in body:
        problems.append("releases.py must recognise a rate limited answer")
    return problems


def check_rate_limits() -> list[str]:
    body = read(ROOT / "BOT" / "ratelimit.py")
    app = read(ROOT / "BOT" / "app.py")
    problems = []
    if "def allow" not in body:
        problems.append("ratelimit.py must keep the allow entry point")
    for limit in ("self.message_limit", "self.callback_limit", "self.inline_limit"):
        if limit not in app:
            problems.append("app.py must keep %s" % limit)
    return problems


def check_no_credentials() -> list[str]:
    problems: list[str] = []
    for path in python_files():
        body = read(path)
        for token in ("ssh_password", "ssh_sudo", "password_authentication=\"yes\" and False"):
            if token in body and path.name != "ssh_agent.py":
                problems.append("%s mentions %s, the bot must hold no credential" % (path.relative_to(ROOT), token))
    store = read(ROOT / "BOT" / "store.py")
    if "0o600" not in store:
        problems.append("store.py must write the state file with mode 0600")
    if "os.replace" not in store:
        problems.append("store.py must replace the state file atomically")
    return problems


def check_subscription_path() -> list[str]:
    body = read(ROOT / "BOT" / "xray.py")
    problems = []
    if "SUB_SEGMENT_LEN" not in body:
        problems.append("xray.py must keep the subscription segment length")
    if "secrets.choice" not in body:
        problems.append("xray.py must draw subscription secrets from secrets")
    if "/sub/" in body:
        problems.append("xray.py must never reuse the 3x-ui subscription path")
    return problems


def check_audit_trail() -> list[str]:
    body = read(ROOT / "BOT" / "audit.py")
    problems = []
    if "SECRET" not in body.upper():
        problems.append("audit.py must keep the secret markers")
    seclog = read(ROOT / "BOT" / "seclog.py")
    if "islink" not in seclog:
        problems.append("seclog.py must refuse a linked log file")
    return problems


def check_telegram_transport() -> list[str]:
    problems = []
    requirements = read(ROOT / "requirements.txt").lower().splitlines()
    if not any(line.strip() == "telethon==1.46.0" for line in requirements):
        problems.append("requirements.txt must pin the reviewed Telethon native-rich transport")
    packages = {"telethon", "cryptg", "qrcode"}
    for line in requirements:
        spec = line.partition("#")[0].strip()
        if spec and re.split(r"[\[<>=!~;@\s]", spec, maxsplit=1)[0] not in packages:
            problems.append("requirements.txt contains an unreviewed runtime dependency")
    allowed = sys.stdlib_module_names | packages | {"BOT", "PIL"}
    for path in python_files():
        try:
            tree = ast.parse(read(path))
        except SyntaxError:
            problems.append("%s cannot be parsed" % path.relative_to(ROOT))
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [item.name for item in node.names]
            elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
                modules = [node.module]
            else:
                continue
            for module in modules:
                if module.partition(".")[0] not in allowed:
                    problems.append("%s imports unreviewed module %s" % (path.relative_to(ROOT), module))
    transport = read(ROOT / "BOT" / "telegram.py")
    try:
        calls = [node for node in ast.walk(ast.parse(transport)) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "SetInlineBotResultsRequest"]
        if not calls:
            problems.append("native Telegram inline transport must be present")
        for call in calls:
            values = {item.arg: item.value.value for item in call.keywords if isinstance(item.value, ast.Constant)}
            if values.get("private") is not True or type(values.get("cache_time")) is not int or values["cache_time"] != 0:
                problems.append("native inline responses must be private and never cached")
    except SyntaxError:
        problems.append("native Telegram transport must be valid Python")
    if "O_NOFOLLOW" not in transport or "0o600" not in transport or "0o700" not in transport:
        problems.append("Telegram session files must keep private no-follow storage")
    return problems


def check_scoped_freeturn_egress() -> list[str]:
    body = read(ROOT / "Storage" / "remote" / "freeturn_agent.py")
    problems = []
    if literal("FT_PROXY_NFT_TABLE", body) != "obhod_ftproxy" or literal("FT_PROXY_LOCK_TABLE", body) != "obhod_ftlock":
        problems.append("FreeTurn transparent routing must use its dedicated tables, not global protection tables")
    patterns = (
        (r"[\"']nft[\"']\s*,\s*[\"']flush[\"']\s*,\s*[\"']ruleset[\"']|\bnft\s+flush\s+ruleset\b", "global nftables flush is forbidden"),
        (r"[\"']conntrack[\"']\s*,\s*[\"'](?:-F|--flush)[\"']|\bconntrack\s+(?:-F|--flush)(?:\s|$)", "global connection-state flush is forbidden"),
    )
    for pattern, reason in patterns:
        if re.search(pattern, body):
            problems.append(reason)
    try:
        tree = ast.parse(body)
    except SyntaxError:
        return problems + ["FreeTurn agent must be valid Python"]
    for node in ast.walk(tree):
        if not isinstance(node, (ast.List, ast.Tuple)) or not node.elts:
            continue
        values = [value.value if isinstance(value, ast.Constant) and isinstance(value.value, str) else None for value in node.elts]
        if values[0] == "conntrack" and ("-D" in values or "--delete" in values):
            if not any(flag in values for flag in ("-s", "--orig-src", "--dport", "--orig-port-dst")):
                problems.append("connection deletion must be constrained to selected source or port")
    return problems


POLICIES = (
    ("dangerous_calls", check_no_dangerous_calls),
    ("firewall_untouched", check_firewall_is_untouched),
    ("subscription_secrets", check_subscription_secrets),
    ("owner_gate", check_owner_gate),
    ("inline_gate", check_inline_gate),
    ("key_injection", check_key_injection),
    ("release_allowlist", check_release_allowlist),
    ("release_pins", check_release_pins),
    ("release_api", check_release_api),
    ("rate_limits", check_rate_limits),
    ("no_credentials", check_no_credentials),
    ("subscription_path", check_subscription_path),
    ("audit_trail", check_audit_trail),
    ("telegram_transport", check_telegram_transport),
    ("freeturn_egress_scope", check_scoped_freeturn_egress),
)


def policy_report() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name, func in POLICIES:
        try:
            problems = func()
        except Exception as exc:
            problems = ["the check crashed: %s" % type(exc).__name__]
        if problems:
            out[name] = problems
    return out


def snapshot() -> dict[str, str]:
    files: dict[str, str] = {}
    for name in PROTECTED:
        path = ROOT / name
        if path.is_file():
            files[name] = digest(path)
    return files


def seal(path: Path | None = None) -> dict[str, object]:
    target = Path(path) if path else BASELINE
    payload = {
        "version": 1,
        "policy": [name for name, _func in POLICIES],
        "files": snapshot(),
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return payload


def load(path: Path | None = None) -> dict[str, object]:
    target = Path(path) if path else BASELINE
    try:
        body = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return body if isinstance(body, dict) else {}


def verify(path: Path | None = None) -> list[str]:
    findings: list[str] = []
    for name, problems in policy_report().items():
        for problem in problems:
            findings.append("policy %s: %s" % (name, problem))
    body = load(path)
    if not body:
        findings.append("the baseline is missing or unreadable, run seal")
        return findings
    saved = body.get("files")
    if not isinstance(saved, dict):
        findings.append("the baseline carries no file map")
        return findings
    current = snapshot()
    for name in PROTECTED:
        if name not in current:
            findings.append("%s is missing" % name)
        elif name not in saved:
            findings.append("%s is not in the baseline" % name)
        elif saved[name] != current[name]:
            findings.append("%s changed since the baseline was sealed" % name)
    for name in sorted(set(saved) - set(PROTECTED)):
        findings.append("%s is no longer protected" % name)
    saved_policy = body.get("policy") or []
    if sorted(saved_policy) != sorted(name for name, _func in POLICIES):
        findings.append("the policy list changed since the baseline was sealed")
    return findings


def main(argv: list[str]) -> int:
    command = argv[0] if argv else "verify"
    if command == "seal":
        payload = seal()
        print("sealed %d files" % len(payload["files"]))
        return 0
    if command == "policy":
        report = policy_report()
        for name, problems in report.items():
            for problem in problems:
                print("%s: %s" % (name, problem))
        print("policy checks %s" % ("failed" if report else "passed"))
        return 1 if report else 0
    if command == "verify":
        findings = verify()
        for item in findings:
            print(item)
        print("protection %s" % ("drifted" if findings else "intact"))
        return 1 if findings else 0
    print("usage: obhod_watchdog.py [verify|seal|policy]")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
