from __future__ import annotations

import json
import re
import string

import pytest

from BOT.xray import (
    API_PORT,
    API_LISTEN,
    inbound_daemon_config,
    socks5_outbound_tag,
    API_SERVICES,
    API_TAG,
    DEFAULT_ACCESS_LOG,
    DEFAULT_ERROR_LOG,
    DEFAULT_METRICS,
    DNS_TAG,
    DNS_OUTBOUND_TAG,
    FINGERPRINTS,
    NETWORKS,
    PROTOCOLS,
    SECURITIES,
    SUB_ALPHABET,
    SUB_SEGMENT_LEN,
    VLESS_CLIENT_MODES,
    VLESS_COMBOS,
    VLESS_HANDSHAKE,
    VLESS_MODES,
    VISION_FLOW,
    DEFAULT_NETWORK,
    VlessEncryption,
    XrayError,
    XrayInbound,
    XrayState,
    client_config,
    config_json,
    config_text,
    inbound_link,
    gen_sub_segment,
    link_for,
    links_for,
    new_inbound,
    parse_link,
    relevant_fields,
    subscription_payload,
    summary,
    valid_email,
    valid_padding,
    valid_short_id,
    valid_sub_segment,
    vless_link,
    x25519,
    x25519_keypair,
)
from BOT.socks5 import Socks5Config


def applyable(inbound):
    inbound.enable = True
    if inbound.security == "reality":
        inbound.dest = "www.example.com:443"
        inbound.sni = "www.example.com"
    return inbound


def test_protocol_surface_is_post_quantum_only() -> None:
    assert PROTOCOLS == ("vless",)
    assert NETWORKS == ("raw", "grpc", "xhttp")
    assert SECURITIES == ("reality", "tls", "none")
    assert VLESS_HANDSHAKE == "mlkem768x25519plus"
    assert VLESS_MODES == ("native", "xorpub", "random")
    assert VLESS_CLIENT_MODES == ("0rtt", "1rtt")
    assert "chrome" in FINGERPRINTS


def test_sub_segment_is_64_url_safe_chars() -> None:
    seen = set()
    for _ in range(200):
        value = gen_sub_segment()
        assert len(value) == SUB_SEGMENT_LEN == 64
        assert set(value) <= set(SUB_ALPHABET)
        assert "/" not in value and "+" not in value and "=" not in value
        seen.add(value)
    assert len(seen) == 200
    assert set(SUB_ALPHABET) == set(string.ascii_letters + string.digits + "-_")
    assert valid_sub_segment("a" * 64) == "a" * 64
    with pytest.raises(XrayError):
        valid_sub_segment("a" * 63)
    with pytest.raises(XrayError):
        valid_sub_segment("/" * 64)
    with pytest.raises(XrayError):
        valid_sub_segment("a" * 63 + "=")


def test_sub_path_has_two_64_char_segments() -> None:
    inbound = new_inbound("vless", 443, "raw", "reality")
    client = inbound.make_client("owner")
    sub_id, sub_key = client.ensure_subscription()
    assert len(sub_id) == len(sub_key) == 64
    assert client.sub_path() == "/" + sub_id + "/" + sub_key
    assert len(client.sub_path()) == 130


def test_x25519_exchanges_the_same_secret() -> None:
    private_one, public_one = x25519_keypair()
    private_two, public_two = x25519_keypair()
    from BOT.xray import _b64url, _unb64url

    first = x25519(_unb64url(private_one), _unb64url(public_two))
    second = x25519(_unb64url(private_two), _unb64url(public_one))
    assert first == second
    assert len(_b64url(first)) == 43
    scalar = bytes([1] + [0] * 31)
    point = bytes([9] + [0] * 31)
    assert len(x25519(scalar, point)) == 32
    with pytest.raises(XrayError):
        x25519(b"short", point)


def test_encryption_strings_use_the_post_quantum_handshake() -> None:
    lock = VlessEncryption(mode="native", ticket="600s").generate()
    assert lock.decryption().startswith(VLESS_HANDSHAKE + ".native.600s.")
    assert lock.encryption("0rtt").startswith(VLESS_HANDSHAKE + ".native.0rtt.")
    assert lock.private_key and lock.public_key
    with pytest.raises(XrayError):
        VlessEncryption(mode="rc4").generate()
    with pytest.raises(XrayError):
        lock.encryption("2rtt")


def test_inbound_without_keys_refuses_to_render_settings() -> None:
    inbound = new_inbound("vless", 443, "raw", "reality")
    inbound.encryption.private_key = ""
    with pytest.raises(XrayError):
        inbound.settings()


def test_new_inbound_networks_and_securities() -> None:
    for network in NETWORKS:
        for security in SECURITIES:
            inbound = applyable(new_inbound("vless", 8443, network, security))
            data = inbound.to_json()
            assert data["protocol"] == "vless"
            assert data["streamSettings"]["network"] in {"tcp", "grpc", "xhttp"}
            assert data["streamSettings"]["security"] in {"reality", "tls", "none"}
            assert data["settings"]["decryption"].startswith(VLESS_HANDSHAKE)
    with pytest.raises(XrayError):
        new_inbound("vmess", 443, "raw", "reality")
    with pytest.raises(XrayError):
        new_inbound("vless", 443, "ws", "reality")
    with pytest.raises(XrayError):
        new_inbound("vless", 443, "raw", "xtls")


def test_config_json_is_valid_and_post_quantum_only() -> None:
    inbound = applyable(new_inbound("vless", 443, "grpc", "reality"))
    inbound.make_client("owner")
    config = config_json([inbound])
    entries = [item for item in config["inbounds"] if item.get("protocol") == "vless"]
    assert entries[0]["settings"]["clients"][0]["id"]
    text = config_text([inbound])
    assert json.loads(text) == config
    assert "mlkem768x25519plus" in text
    for name in ("vmess", "trojan", "shadowsocks", "kcp", "httpupgrade"):
        assert f'"{name}"' not in text


def test_default_profile_is_encrypted_and_does_not_disable_tls_verification() -> None:
    inbound = applyable(new_inbound())
    assert DEFAULT_NETWORK == "xhttp"
    assert inbound.network == DEFAULT_NETWORK
    assert new_inbound().enable is False
    assert new_inbound().dest == new_inbound().sni == ""
    config = config_json([inbound])
    client = inbound.ensure_credential()
    client_json = client_config(inbound, client, "203.0.113.10")
    link = inbound_link(inbound, "203.0.113.10")

    assert inbound.network == DEFAULT_NETWORK
    assert inbound.security == "reality"
    assert inbound.post_quantum()
    assert inbound.effective_flow(client) == VISION_FLOW
    assert "allowInsecure" not in json.dumps(config)
    assert "allowInsecure" not in json.dumps(client_json)
    assert "security=reality" in link
    assert "encryption=mlkem768x25519plus" in link

    tls_inbound = applyable(new_inbound("vless", 443, "raw", "tls"))
    tls_client = tls_inbound.make_client("tls-owner")
    tls_json = client_config(tls_inbound, tls_client, "203.0.113.10")
    tls_settings = tls_json["outbounds"][0]["streamSettings"]["tlsSettings"]
    assert tls_settings["serverName"] == tls_inbound.sni
    assert "allowInsecure" not in json.dumps(tls_json)


def test_legacy_profile_without_network_restores_as_raw() -> None:
    legacy = XrayInbound.from_dict({"id": 7, "port": 443, "remark": "legacy"})
    saved_raw = XrayInbound.from_dict({"id": 8, "port": 8443, "network": "raw"})
    assert legacy.network == saved_raw.network == "raw"


def test_xhttp_new_inbounds_are_ready_with_random_path_encryption_vision_and_xray_defaults() -> None:
    inbound = applyable(new_inbound("vless", 443, "xhttp", "reality"))
    client = inbound.ensure_credential()
    server_json = inbound.to_json()
    client_json = client_config(inbound, client, "203.0.113.10")
    server_xhttp = server_json["streamSettings"]["xhttpSettings"]
    client_outbound = client_json["outbounds"][0]
    client_xhttp = client_outbound["streamSettings"]["xhttpSettings"]

    assert re.fullmatch(r"/[A-Za-z0-9_-]{32}", inbound.path)
    assert inbound.xhttp_mode == "auto"
    assert inbound.post_quantum()
    assert inbound.effective_flow(client) == VISION_FLOW
    assert server_json["settings"]["clients"][0]["flow"] == VISION_FLOW
    assert server_xhttp["path"] == client_xhttp["path"] == inbound.path
    assert server_xhttp["mode"] == client_xhttp["mode"] == "auto"
    assert "extra" not in server_xhttp and "extra" not in client_xhttp
    assert client_outbound["settings"]["address"] == "203.0.113.10"
    assert client_outbound["settings"]["id"] == client.ident
    assert client_outbound["settings"]["flow"] == VISION_FLOW
    assert "vnext" not in client_outbound["settings"]
    assert "mux" not in client_outbound


def test_xhttp_vision_is_refused_without_vless_encryption() -> None:
    inbound = new_inbound("vless", 443, "xhttp", "reality")
    client = inbound.make_client("owner")
    client.flow = VISION_FLOW
    inbound.encryption = VlessEncryption()

    assert inbound.supports_vision() is False
    assert inbound.effective_flow(client) == ""


@pytest.mark.parametrize(
    ("network", "security", "flow", "expected"),
    [
        ("raw", "reality", VISION_FLOW, VISION_FLOW),
        ("raw", "tls", VISION_FLOW, VISION_FLOW),
        ("xhttp", "reality", VISION_FLOW, VISION_FLOW),
        ("grpc", "reality", VISION_FLOW, ""),
        ("raw", "none", VISION_FLOW, ""),
        ("raw", "reality", "unsupported-flow", ""),
    ],
)
def test_profile_serialization_drops_incompatible_or_unknown_flows(
    network: str, security: str, flow: str, expected: str
) -> None:
    inbound = applyable(new_inbound("vless", 443, network, security))
    client = inbound.make_client("owner")
    client.flow = flow

    server_entry = inbound.to_json()["settings"]["clients"][0]
    client_json = client_config(inbound, client, "203.0.113.10")
    user_settings = client_json["outbounds"][0]["settings"]
    link = link_for(inbound, client, "203.0.113.10")

    assert server_entry.get("flow", "") == expected
    assert user_settings.get("flow", "") == expected
    assert "vnext" not in user_settings
    if expected:
        assert "flow=" + expected in link
    else:
        assert "flow=" not in link


def test_reality_stream_carries_server_names_and_keys() -> None:
    inbound = new_inbound("vless", 443, "raw", "reality")
    stream = inbound.stream()
    assert stream["security"] == "reality"
    assert stream["realitySettings"]["serverNames"] == [inbound.sni]
    assert stream["realitySettings"]["privateKey"]
    assert stream["realitySettings"]["shortIds"]


def test_mldsa65_seed_is_optional_and_gated() -> None:
    inbound = new_inbound("vless", 443, "raw", "reality")
    assert "mldsa65Seed" not in inbound.stream()["realitySettings"]
    inbound.mldsa65_seed = "SEED"
    assert inbound.stream()["realitySettings"]["mldsa65Seed"] == "SEED"
    plain = new_inbound("vless", 443, "raw", "tls")
    plain.mldsa65_seed = "SEED"
    assert "mldsa65Seed" not in json.dumps(plain.stream())


def test_relevant_fields_follow_security_and_network() -> None:
    assert "mldsa65" in relevant_fields("reality", "raw")
    assert "service" in relevant_fields("reality", "grpc")
    assert "path" in relevant_fields("reality", "xhttp")
    assert "cert_file" in relevant_fields("tls", "raw")
    assert relevant_fields("none", "raw") == ()
    assert "service" in relevant_fields("none", "grpc")
    assert "mldsa65" not in relevant_fields("tls", "raw")


def test_vless_link_carries_pq_parameters() -> None:
    inbound = applyable(new_inbound("vless", 443, "raw", "reality"))
    client = inbound.make_client("owner")
    link = vless_link(inbound, client, "example.com", 443)
    assert link.startswith("vless://")
    assert "security=reality" in link
    assert "pbk=" in link
    assert "encryption=mlkem768x25519plus" in link
    assert "type=tcp" in link
    assert "flow=xtls-rprx-vision" in link
    parsed = parse_link(link)
    assert parsed["protocol"] == "vless"
    assert parsed["params"]["security"] == "reality"
    assert parsed["encryption"].startswith(VLESS_HANDSHAKE)
    assert parsed["post_quantum"] is True


def test_parse_link_rejects_other_protocols_and_empty_encryption() -> None:
    with pytest.raises(XrayError):
        parse_link("vmess://abcdef")
    with pytest.raises(XrayError):
        parse_link("vless://uuid@host:443?security=tls&type=tcp&encryption=none")
    with pytest.raises(XrayError):
        parse_link("")
    inbound = new_inbound("vless", 443, "xhttp", "tls")
    client = inbound.make_client("owner")
    link = link_for(inbound, client, "example.com", 443)
    assert "path=" in link
    assert "type=xhttp" in link


def test_subscription_payload_is_base64_of_links() -> None:
    inbound = applyable(new_inbound("vless", 443, "raw", "reality"))
    inbound.make_client("owner")
    inbound.make_client("phone")
    links = [link for _name, link in links_for(inbound, "example.com", 443)]
    payload = subscription_payload(links)
    import base64

    body = base64.b64decode(payload.encode("ascii")).decode("utf-8")
    assert body.count("vless://") == 2


def test_state_registry_uses_sub_id_as_key() -> None:
    state = XrayState()
    inbound = applyable(new_inbound("vless", 443, "raw", "reality"))
    inbound.make_client("owner")
    state.add(inbound)
    client = inbound.client("owner")
    registry = state.sub_registry("203.0.113.10")
    assert registry["port"] == 2096
    entry = registry["entries"][client.sub_id]
    assert entry["key"] == client.sub_key
    assert entry["path"] == "/" + client.sub_id + "/" + client.sub_key
    assert len(entry["key"]) == 64
    assert entry["links"] and entry["links"][0].startswith("vless://")


def test_state_crud_and_helpers() -> None:
    state = XrayState()
    first = new_inbound("vless", 443, "raw", "reality")
    second = new_inbound("vless", 8443, "xhttp", "tls")
    state.add(first)
    state.add(second)
    assert first.enable is False
    assert state.ports() == [443, 8443]
    assert state.enabled() == []
    first.enable = True
    assert state.enabled() == [first]
    assert state.inbound(first.id).port == 443
    assert state.by_remark(first.remark) is first
    assert state.remove(first.id) is True
    assert state.inbound(first.id) is None


def test_adopt_scan_sets_target() -> None:
    state = XrayState()
    inbound = new_inbound("vless", 443, "raw", "reality")
    state.add(inbound)
    state.adopt_scan(inbound.id, "www.microsoft.com", "www.microsoft.com", 443)
    assert inbound.dest == "www.microsoft.com:443"
    assert inbound.sni == "www.microsoft.com"
    with pytest.raises(XrayError):
        state.adopt_scan(9999, "a", "a", 443)


def test_ml_dsa_helpers_gate_security() -> None:
    state = XrayState()
    inbound = new_inbound("vless", 443, "raw", "reality")
    state.add(inbound)
    with pytest.raises(XrayError):
        state.set_mldsa65(inbound.id, "", "VERIFY")
    state.set_mldsa65(inbound.id, "SEED", "VERIFY")
    assert inbound.mldsa65_seed == "SEED"
    state.clear_mldsa65(inbound.id)
    assert inbound.mldsa65_seed == ""
    plain = new_inbound("vless", 8443, "raw", "none")
    state.add(plain)
    with pytest.raises(XrayError):
        state.set_reality_keys(plain.id, "a", "b")


def test_summary_rows_are_readable() -> None:
    inbound = new_inbound("vless", 443, "raw", "reality")
    rows = summary(inbound)
    keys = [row[1] for row in rows]
    assert all(row[0] for row in rows)
    assert all(len(row) == 3 for row in rows)
    assert "protocol" in keys
    assert "network" in keys
    assert "security" in keys


def test_validators() -> None:
    assert valid_email("phone-1") == "phone-1"
    with pytest.raises(XrayError):
        valid_email("bad name")
    assert valid_short_id("") == ""
    with pytest.raises(XrayError):
        valid_short_id("zzzz")
    assert valid_padding("") == ""
    assert valid_padding("60-40-0") == "60-40-0"
    with pytest.raises(XrayError):
        valid_padding("60")
    assert re.fullmatch(r"[0-9a-f]{8}", valid_short_id("abcdef12"))


def test_config_matches_the_reference_sections() -> None:
    inbound = applyable(new_inbound("vless", 443, "raw", "reality"))
    inbound.make_client("owner")
    config = config_json([inbound])
    assert config["log"]["access"] == DEFAULT_ACCESS_LOG
    assert config["log"]["error"] == DEFAULT_ERROR_LOG
    assert config["log"]["dnsLog"] is False
    assert config["log"]["maskAddress"] == "half"
    assert config["stats"] == {}
    assert config["api"]["tag"] == API_TAG
    assert config["api"]["services"] == list(API_SERVICES)
    assert config["policy"]["levels"]["0"]["statsUserUplink"] is True
    assert config["policy"]["levels"]["0"]["statsUserDownlink"] is True
    assert config["policy"]["levels"]["0"]["statsUserOnline"] is True
    assert config["policy"]["system"]["statsInboundUplink"] is True
    assert config["policy"]["system"]["statsOutboundUplink"] is False
    assert config["routing"]["domainStrategy"] == "AsIs"
    assert config["routing"]["rules"][0] == {"type": "field", "inboundTag": [API_TAG], "outboundTag": API_TAG}
    assert {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"} in config["routing"]["rules"]
    assert {"type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked"} in config["routing"]["rules"]
    assert config["outbounds"][0]["tag"] == "direct"
    assert config["outbounds"][0]["settings"]["finalRules"][0] == {"action": "block", "ip": ["geoip:private"]}
    assert config["outbounds"][1] == {"protocol": "blackhole", "settings": {}, "tag": "blocked"}
    assert config["metrics"]["listen"] == DEFAULT_METRICS


def test_config_api_inbound_is_local() -> None:
    inbound = applyable(new_inbound("vless", 8443, "grpc", "reality"))
    inbound.make_client("owner")
    config = config_json([inbound], api_port=62790)
    api = config["inbounds"][0]
    assert api["tag"] == API_TAG
    assert api["listen"] == API_LISTEN
    assert api["port"] == 62790
    assert api["protocol"] == "tunnel"
    assert api["settings"]["rewriteAddress"] == API_LISTEN
    assert config["inbounds"][1]["port"] == 8443


def test_config_can_disable_api_and_metrics() -> None:
    inbound = new_inbound("vless", 443, "raw", "tls")
    inbound.enable = True
    inbound.make_client("owner")
    config = config_json([inbound], api_enabled=False, metrics="")
    assert "api" not in config
    assert "metrics" not in config
    assert len(config["inbounds"]) == 1


def test_config_dns_block_is_optional() -> None:
    inbound = applyable(new_inbound("vless", 443, "raw", "reality"))
    inbound.make_client("owner")
    plain = config_json([inbound])
    assert "dns" not in plain
    with_dns = config_json([inbound], dns_servers=["1.1.1.1", "8.8.8.8"])
    assert with_dns["dns"]["servers"] == ["1.1.1.1", "8.8.8.8"]
    assert with_dns["dns"]["queryStrategy"] == "UseIP"
    assert with_dns["outbounds"][-1] == {"tag": DNS_OUTBOUND_TAG, "protocol": "freedom", "settings": {}}
    assert with_dns["routing"]["rules"][1] == {"type": "field", "inboundTag": [DNS_TAG], "outboundTag": DNS_OUTBOUND_TAG}


def test_state_config_uses_its_own_settings() -> None:
    state = XrayState()
    state.inbounds.append(applyable(new_inbound("vless", 443, "raw", "reality")))
    state.inbounds[0].make_client("owner")
    state.api_port = 63000
    state.metrics = ""
    state.dns_servers = ["9.9.9.9"]
    state.access_log = "/tmp/access.log"
    config = json.loads(state.to_config())
    assert config["log"]["access"] == "/tmp/access.log"
    assert config["inbounds"][0]["port"] == 63000
    assert config["inbounds"][1]["port"] == 443
    assert "metrics" not in config
    assert config["dns"]["servers"] == ["9.9.9.9"]


def test_state_candidates_helpers() -> None:
    state = XrayState()
    assert state.candidates() == []
    assert state.candidates_csv() == ""
    state.scan_candidates = ["a:443"]
    assert state.candidates() == ["a:443"]
    state.dns_servers = ["1.1.1.1", "9.9.9.9"]
    assert state.dns_csv() == "1.1.1.1, 9.9.9.9"


def test_the_system_config_has_every_3xui_section() -> None:
    inbound = applyable(new_inbound("vless", 443, "raw", "reality"))
    inbound.make_client("owner")
    config = config_json([inbound])
    assert set(config) == {"log", "inbounds", "outbounds", "routing", "policy", "stats", "api", "metrics"}
    assert set(config["log"]) == {"loglevel", "access", "error", "dnsLog", "maskAddress"}
    assert set(config["policy"]) == {"levels", "system"}
    assert config["inbounds"][0] == {
        "listen": API_LISTEN,
        "port": API_PORT,
        "protocol": "tunnel",
        "settings": {"rewriteAddress": API_LISTEN},
        "tag": API_TAG,
    }
    assert [item["tag"] for item in config["outbounds"]] == ["direct", "blocked"]


def test_every_created_inbound_lands_in_the_config() -> None:
    raw = applyable(new_inbound("vless", 443, "raw", "reality"))
    raw.remark = "reality-443"
    raw.make_client("owner")
    raw.make_client("phone")
    grpc = new_inbound("vless", 8443, "grpc", "tls")
    grpc.enable = True
    grpc.remark = "grpc-8443"
    grpc.make_client("laptop")
    xhttp = applyable(new_inbound("vless", 2053, "xhttp", "reality"))
    xhttp.remark = "xhttp-2053"
    xhttp.make_client("tablet")
    config = config_json([raw, grpc, xhttp], dns_servers=["1.1.1.1", "8.8.8.8"])
    inbounds = config["inbounds"]
    assert len(inbounds) == 4
    assert [item["port"] for item in inbounds] == [API_PORT, 443, 8443, 2053]
    ports = {item["port"]: item for item in inbounds[1:]}
    assert [client["email"] for client in ports[443]["settings"]["clients"]] == ["owner", "phone"]
    assert ports[8443]["settings"]["clients"][0]["email"] == "laptop"
    assert ports[2053]["settings"]["clients"][0]["email"] == "tablet"
    assert ports[443]["streamSettings"]["security"] == "reality"
    assert ports[8443]["streamSettings"]["security"] == "tls"
    assert ports[2053]["streamSettings"]["network"] == "xhttp"
    assert set(config) == {"log", "inbounds", "outbounds", "routing", "policy", "stats", "api", "metrics", "dns"}
    assert config["dns"]["servers"] == ["1.1.1.1", "8.8.8.8"]
    assert json.loads(config_text([raw, grpc, xhttp]))["inbounds"] == inbounds[:1] + [item for item in inbounds[1:4]]


def test_resolve_ports_moves_the_busy_api_and_sub_ports() -> None:
    st = XrayState()
    st.add(new_inbound("vless", 443, "raw", "reality"))
    moves = st.resolve_ports([2096, 62789])
    assert moves == [("api", 62789, 62790), ("sub", 2096, 2097)]
    assert st.api_port == 62790
    assert st.sub_port == 2097


def test_resolve_ports_is_idempotent() -> None:
    st = XrayState()
    st.add(new_inbound("vless", 443, "raw", "reality"))
    st.resolve_ports([2096, 62789])
    assert st.resolve_ports([2096, 62789]) == []


def test_resolve_ports_keeps_free_ports() -> None:
    st = XrayState()
    st.add(new_inbound("vless", 443, "raw", "reality"))
    assert st.resolve_ports([8080]) == []
    assert st.api_port == 62789
    assert st.sub_port == 2096


def test_resolve_ports_never_lands_on_an_inbound_port() -> None:
    st = XrayState()
    st.add(new_inbound("vless", 2097, "raw", "reality"))
    st.add(new_inbound("vless", 62790, "raw", "reality"))
    moves = st.resolve_ports([2096, 62789])
    assert [item[2] for item in moves] == [62791, 2098]


def test_the_vless_encryption_has_six_kinds() -> None:
    assert VLESS_COMBOS == ("native/x25519", "native/mlkem768", "xorpub/x25519", "xorpub/mlkem768", "random/x25519", "random/mlkem768")


def test_the_auth_kind_follows_the_key_length() -> None:
    short = VlessEncryption(private_key="k" * 43)
    long = VlessEncryption(private_key="k" * 400)
    assert short.auth_kind() == "x25519"
    assert long.auth_kind() == "mlkem768"
    assert VlessEncryption(private_key="k" * 43, auth="mlkem768").auth_kind() == "mlkem768"


def test_set_pair_reads_a_decryption_line() -> None:
    item = VlessEncryption().set_pair({"decryption": "mlkem768x25519plus.random.300-600s.100-111-1111." + "z" * 400, "encryption": "mlkem768x25519plus.random.0rtt.x"})
    assert item.mode == "random"
    assert item.ticket == "300-600s"
    assert item.padding == "100-111-1111"
    assert item.private_key == "z" * 400
    assert item.auth_kind() == "mlkem768"
    assert item.label() == "mlkem768x25519plus.random.mlkem768"


def test_every_kind_shows_up_in_the_label() -> None:
    labels = set()
    for combo in VLESS_COMBOS:
        mode, auth = combo.split("/")
        labels.add(VlessEncryption(mode=mode, auth=auth, private_key="k" * 400).label())
    assert labels == {"mlkem768x25519plus.%s.%s" % (mode, auth) for mode in VLESS_MODES for auth in ("x25519", "mlkem768")}


def test_the_whole_subnet_lands_in_the_config() -> None:
    from BOT import scan

    hosts = scan.enumerate_cidr("203.0.113.0/29")
    assert len(hosts) == 8
    st = XrayState()
    for index, host in enumerate(hosts):
        inbound = new_inbound("vless", 20000 + index, "raw", "reality")
        inbound.enable = True
        inbound.make_client("owner")
        st.add(inbound)
        st.adopt_scan(inbound.id, host, "www.cloudflare.com", 443)
    config = json.loads(st.to_config())
    assert len(config["inbounds"]) >= 8
    ports = sorted(item["port"] for item in config["inbounds"] if item["protocol"] == "vless")
    assert ports == [20000 + index for index in range(8)]
    for inbound in st.inbounds:
        assert inbound.dest == "203.0.113.%d:443" % (inbound.port - 20000)
        assert inbound.sni == "www.cloudflare.com"


def test_socks5_config_is_persisted_but_routed_only_by_its_inbound_tag() -> None:
    proxied = applyable(new_inbound("vless", 31443, "xhttp", "reality"))
    proxied.id = 7
    proxied.socks5 = Socks5Config(True, "proxy.example.com", 1080, "edge-user", "unit-test-secret")
    direct = applyable(new_inbound("vless", 32443, "raw", "reality"))
    direct.id = 8
    state = XrayState(inbounds=[proxied, direct])

    config = json.loads(state.to_config())
    outbounds = {item["tag"]: item for item in config["outbounds"]}
    route_rules = config["routing"]["rules"]
    socks = outbounds["obhod-socks5-7"]
    assert socks == {
        "protocol": "socks",
        "settings": {"address": "proxy.example.com", "port": 1080, "user": "edge-user", "pass": "unit-test-secret"},
        "tag": "obhod-socks5-7",
    }
    assert any(rule.get("inboundTag") == [proxied.tag] and rule.get("outboundTag") == "obhod-socks5-7" for rule in route_rules)
    assert {"type": "field", "inboundTag": [direct.tag], "outboundTag": "direct"} in route_rules
    assert {"type": "field", "inboundTag": [proxied.tag], "ip": ["::/0"], "outboundTag": "blocked"} in route_rules
    assert not any(rule.get("inboundTag") == [direct.tag] and rule.get("ip") == ["::/0"] for rule in route_rules)
    assert config["outbounds"][0]["tag"] == "blocked"
    proxy_rule = next(index for index, rule in enumerate(route_rules) if rule.get("inboundTag") == [proxied.tag])
    assert all(rule["outboundTag"] == "blocked" for rule in route_rules[1:proxy_rule])
    assert config["api"]["tag"] == API_TAG
    assert config["stats"] == {}
    assert "unit-test-secret" not in repr(proxied)

    one = json.loads(inbound_daemon_config(proxied))
    assert any(rule.get("inboundTag") == [proxied.tag] and rule.get("outboundTag") == "obhod-socks5-7" for rule in one["routing"]["rules"])
    assert "obhod-socks5-8" not in {item["tag"] for item in one["outbounds"]}
    restored = XrayState.from_dict(state.to_dict()).inbound(7)
    assert restored is not None
    assert restored.socks5.password == "unit-test-secret"
    assert socks5_outbound_tag(restored.id) == "obhod-socks5-7"


@pytest.mark.parametrize("network", ("raw", "grpc", "xhttp"))
def test_egress_does_not_change_existing_client_exports(network: str) -> None:
    inbound = applyable(new_inbound("vless", 34100, network, "reality"))
    inbound.id = 19
    client = inbound.ensure_credential()
    host = "203.0.113.8"
    original_json = client_config(inbound, client, host)
    original_uri = inbound_link(inbound, host)
    original_inbound = inbound.to_json()
    inbound.socks5 = Socks5Config(True, "198.51.100.10", 1080)
    assert client_config(inbound, client, host) == original_json
    assert inbound_link(inbound, host) == original_uri
    assert inbound.to_json() == original_inbound
    proxied = json.loads(inbound_daemon_config(inbound))
    assert proxied["outbounds"][0]["tag"] == "blocked"
    assert proxied["outbounds"][-1]["settings"] == {"address": "198.51.100.10", "port": 1080}
    inbound.socks5.enabled = False
    direct = json.loads(inbound_daemon_config(inbound))
    assert [item["tag"] for item in direct["outbounds"]] == ["direct", "blocked"]
    assert not any(inbound.tag in rule.get("inboundTag", []) for rule in direct["routing"]["rules"])
    assert client_config(inbound, client, host) == original_json
    assert inbound_link(inbound, host) == original_uri


@pytest.mark.parametrize("collision", ("same-tag", "same-id", "same-id-direct", "reserved-api", "reserved-dns"))
def test_proxy_route_rejects_ambiguous_identity(collision: str) -> None:
    one = applyable(new_inbound("vless", 34101, "raw", "reality"))
    two = applyable(new_inbound("vless", 34102, "raw", "reality"))
    one.id, two.id = 21, 22
    one.socks5 = Socks5Config(True, "198.51.100.10", 1080)
    two.socks5 = Socks5Config(True, "198.51.100.11", 1080)
    if collision == "same-tag":
        two.tag = one.tag
    elif collision in {"same-id", "same-id-direct"}:
        two.id = one.id
        if collision == "same-id-direct":
            two.socks5.enabled = False
    elif collision == "reserved-api":
        one.tag = API_TAG
    else:
        one.tag = DNS_TAG
    with pytest.raises(XrayError):
        config_json([one, two])


def test_proxy_route_udp_disabled_and_dns_priority() -> None:
    inbound = applyable(new_inbound("vless", 34103, "raw", "reality"))
    inbound.id = 23
    inbound.socks5 = Socks5Config(True, "198.51.100.10", 1080, udp_supported=False)
    config = json.loads(inbound_daemon_config(inbound, dns_servers=["127.0.0.1"]))
    rules = config["routing"]["rules"]
    assert [rule["outboundTag"] for rule in rules] == [API_TAG, DNS_OUTBOUND_TAG, "blocked", "blocked", "blocked", "blocked", "obhod-socks5-23"]
    assert rules[-3] == {"type": "field", "inboundTag": [inbound.tag], "ip": ["::/0"], "outboundTag": "blocked"}
    assert rules[-2] == {"type": "field", "inboundTag": [inbound.tag], "network": "udp", "outboundTag": "blocked"}


@pytest.mark.parametrize("raw", (None, {}, [], "invalid", {"enabled": "true"}))
def test_explicit_malformed_socks_state_fails_closed(raw) -> None:
    inbound = applyable(new_inbound("vless", 34104, "raw", "reality"))
    inbound.id = 24
    body = inbound.to_dict()
    body["socks5"] = raw
    restored = XrayInbound.from_dict(body)
    assert restored.socks5.enabled
    with pytest.raises(XrayError):
        inbound_daemon_config(restored)
    del body["socks5"]
    assert XrayInbound.from_dict(body).socks5.enabled is False


def test_legacy_raw_migration_preserves_configured_proxy() -> None:
    inbound = applyable(new_inbound("vless", 34105, "raw", "reality"))
    inbound.id = 25
    inbound.remark = "default"
    inbound.make_client("owner")
    inbound.socks5 = Socks5Config(True, "198.51.100.10", 1080)
    state = XrayState.from_dict({"inbounds": [inbound.to_dict()], "manual_schema": 0})
    assert state.inbound(25).socks5.enabled



def test_daemon_config_keeps_newly_created_client_credentials() -> None:
    inbound = new_inbound("vless", 34106, "raw", "none")
    inbound.id = 26
    assert not inbound.clients and not inbound.enable
    body = json.loads(inbound_daemon_config(inbound))
    assert not inbound.enable
    assert inbound.clients
    assert body["inbounds"][1]["settings"]["clients"][0]["id"] == inbound.clients[0].ident
    inbound.socks5 = Socks5Config(True, "198.51.100.10", 1080)
    proxied = json.loads(inbound_daemon_config(inbound))
    assert proxied["inbounds"] == body["inbounds"]


@pytest.mark.parametrize("inbounds", (None, {}, ["invalid"], [{"clients": None}], [{"clients": ["invalid"]}], [{"clients": [{"email": "owner", "ident": 123}]}], [{"clients": [{"email": "owner"}]}], [{"encryption": []}], [{"reality_private": ["invalid"]}], [{"short_ids": "abcd"}], [{"enable": "false"}], [{"clients": [{"ident": "uuid", "enable": "false"}]}]))
def test_legacy_state_does_not_silently_discard_or_regenerate_unknown_credentials(inbounds) -> None:
    with pytest.raises(XrayError):
        XrayState.from_dict({"inbounds": inbounds})


def test_legacy_client_id_alias_is_preserved_without_regeneration() -> None:
    inbound = new_inbound("vless", 34128, "raw", "none")
    inbound.id = 48
    client = inbound.make_client("owner")
    body = inbound.to_dict()
    saved = body["clients"][0]
    saved["id"] = saved.pop("ident")
    restored = XrayState.from_dict({"inbounds": [body]}).inbound(48)
    assert restored.clients[0].ident == client.ident
    assert restored.clients[0].sub_key == client.sub_key
    saved["ident"] = "different-identity"
    with pytest.raises(XrayError):
        XrayState.from_dict({"inbounds": [body]})


@pytest.mark.parametrize("tag", (DNS_TAG, DNS_OUTBOUND_TAG))
@pytest.mark.parametrize("dedicated", (False, True))
def test_internal_dns_route_cannot_be_used_as_client_inbound(tag: str, dedicated: bool) -> None:
    inbound = applyable(new_inbound("vless", 34105, "raw", "reality"))
    inbound.tag = tag
    with pytest.raises(XrayError):
        if dedicated:
            inbound_daemon_config(inbound, dns_servers=["127.0.0.2"])
        else:
            config_json([inbound], dns_servers=["127.0.0.2"])
