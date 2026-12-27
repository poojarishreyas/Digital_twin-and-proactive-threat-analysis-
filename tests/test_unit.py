"""Fast tests that need no Docker."""
import pytest

from twin import builder
from twin.adapters.compose import parse
from twin.blueprint import diff
from twin.graph import INTERNET, attack_paths, build, select
from twin.sanitize import Sanitizer

STRONG = "9fKq27xVb1LmZt84Rw"


def app(**extra):
    services = {
        "web": {"image": "web", "networks": {"front": None}, "expose": ["80"],
                "ports": [{"target": 80, "published": "8080", "protocol": "tcp"}]},
        "api": {"image": "api", "networks": {"front": None, "back": None}, "expose": ["9000"],
                "environment": {"DB": f"postgres://u:{STRONG}@db:5432/x", "API_TOKEN": STRONG,
                                "NOTE": f"copy of {STRONG}", "TOKEN_TTL": "3600",
                                "PAY": "https://pay.example.com/v1"},
                "depends_on": {"db": {"condition": "service_healthy"}}},
        "mail": {"image": "mail", "networks": {"front": None}, "expose": ["25"]},
        "db": {"image": "postgres:16", "networks": {"back": None}, "expose": ["5432"],
               "environment": {"POSTGRES_PASSWORD": STRONG, "POSTGRES_USER": "u"}},
    }
    for name, change in extra.items():
        services.setdefault(name, {"image": name}).update(change)
    return parse({"name": "demo", "services": services}, "compose.yml")


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setattr(builder, "STATE", tmp_path / ".twin")


def test_graph_follows_networks_and_published_ports():
    graph = build(app())
    assert graph.has_edge(INTERNET, "web") and not graph.has_edge(INTERNET, "api")
    assert graph.has_edge("api", "db") and not graph.has_edge("web", "db")
    assert attack_paths(app()) == [[INTERNET, "web", "api", "db"]]


def test_loopback_port_is_not_public_unless_labelled():
    port = [{"target": 80, "published": "8080", "host_ip": "127.0.0.1"}]
    assert not build(app(web={"ports": port})).has_edge(INTERNET, "web")
    labelled = app(web={"ports": port, "labels": {"twin.exposure": "public"}})
    assert build(labelled).has_edge(INTERNET, "web")


def test_strong_secrets_vanish_and_stay_consistent():
    clean = Sanitizer("t").blueprint(app())
    assert STRONG not in clean.model_dump_json()
    dummy = clean.services["db"].environment["POSTGRES_PASSWORD"]
    api = clean.services["api"].environment
    assert api["API_TOKEN"] == dummy and f":{dummy}@db" in api["DB"] and dummy in api["NOTE"]
    assert api["TOKEN_TTL"] == "3600"


def test_weak_password_becomes_a_different_weak_one():
    clean = Sanitizer("t").blueprint(app(db={"environment": {
        "POSTGRES_PASSWORD": "postgres", "POSTGRES_USER": "postgres"}}))
    env = clean.services["db"].environment
    assert env["POSTGRES_PASSWORD"] == "password1" and env["POSTGRES_USER"] == "postgres"
    assert "db.POSTGRES_PASSWORD" in clean.weak_secrets


def test_on_off_settings_are_not_mistaken_for_passwords():
    clean = Sanitizer("t").blueprint(app(db={"environment": {"RANDOM_ROOT_PASSWORD": "1"}}))
    assert clean.services["db"].environment["RANDOM_ROOT_PASSWORD"] == "1"
    assert clean.weak_secrets == []


def test_twin_networks_are_closed_and_nothing_is_published():
    definition, _ = builder.render(app(), "t")
    assert all(n["internal"] for n in definition["networks"].values())
    assert not any("ports" in s for s in definition["services"].values())


def test_dangerous_settings_are_reported_not_copied():
    definition, manifest = builder.render(app(api={
        "privileged": True, "cap_add": ["SYS_ADMIN"],
        "volumes": [{"type": "bind", "source": "/var/run/docker.sock", "target": "/s"}]}), "t")
    api = definition["services"]["api"]
    assert not {"privileged", "cap_add", "volumes"} & api.keys()
    assert sum("dangerous" in n for n in manifest.not_copied) == 3


def test_mounted_files_are_copied_and_cleaned(tmp_path):
    source = tmp_path / "app.conf"
    source.write_text(f"key={STRONG}")
    definition, _ = builder.render(app(api={"volumes": [
        {"type": "bind", "source": str(source), "target": "/app.conf"}]}), "t")
    copied = definition["services"]["api"]["volumes"][0]["source"]
    assert copied != str(source) and STRONG not in open(copied).read()
    assert STRONG in source.read_text()


def test_secrets_only_seen_in_files_and_commands_are_replaced(tmp_path):
    only = {"ini": "Hn47sQpL20vb", "json": "Jk58tRqM31wc", "nested": "Lm69uSrN42xd",
            "sql": "Np70vTsP53ye", "flag": "Qr81wUtR64zf", "dsn": "St92xVuS75ag"}
    (tmp_path / "a.ini").write_text(f"debug = true\nsmtp_password = {only['ini']}\nmax_tokens = 4096\n")
    (tmp_path / "b.json").write_text(
        f'{{"api_key":"{only["json"]}","x":{{"password":"{only["nested"]}","port":1}}}}')
    (tmp_path / "c.sql").write_text(f"CREATE USER u WITH PASSWORD '{only['sql']}';")
    (tmp_path / "d.key").write_text("-----BEGIN PRIVATE KEY-----\nREALKEY\n-----END PRIVATE KEY-----")
    (tmp_path / "e.p12").write_bytes(b"REALSTORE")
    definition, manifest = builder.render(app(api={
        "command": ["serve", "--api-token", only["flag"]],
        "environment": {"DSN": f"Host=db;Password={only['dsn']};Port=5432"},
        "volumes": [{"type": "bind", "source": str(tmp_path), "target": "/conf"}]}), "t")
    folder = builder.Path(definition["services"]["api"]["volumes"][0]["source"])
    copied = {p.name: p.read_text() for p in folder.iterdir()}
    everything = str(definition) + manifest.model_dump_json() + str(copied)
    assert not [n for n, s in {**only, "k": "REALKEY", "s": "REALSTORE"}.items() if s in everything]
    assert "debug = true" in copied["a.ini"] and "max_tokens = 4096" in copied["a.ini"]
    import json
    assert json.loads(copied["b.json"])["x"]["port"] == 1
    assert "Port=5432" in definition["services"]["api"]["environment"]["DSN"]
    assert "e.p12" not in copied and sum("key" in n for n in manifest.not_copied) == 2


def test_hardening_is_copied_and_unknown_settings_are_reported():
    definition, manifest = builder.render(app(api={
        "read_only": True, "cap_drop": ["ALL"], "restart": "always",
        "security_opt": ["no-new-privileges:true", "seccomp:unconfined"],
        "extra_hosts": ["old=10.0.0.9"], "deploy": {"replicas": 3}}), "t")
    api = definition["services"]["api"]
    assert api["read_only"] and api["cap_drop"] == ["ALL"] and api["restart"] == "on-failure:10"
    assert api["security_opt"] == ["no-new-privileges:true"]
    notes = " ".join(manifest.not_copied)
    assert "seccomp" in notes and "extra_hosts" in notes and "3 copies" in notes


def test_editing_a_mounted_file_is_a_change(tmp_path):
    conf = tmp_path / "app.conf"
    def read():
        return Sanitizer("t").blueprint(app(api={"volumes": [
            {"type": "bind", "source": str(conf), "target": "/c"}]}))
    conf.write_text("debug=false")
    before = read()
    assert diff(before, read()) == []
    conf.write_text("debug=true")
    assert diff(before, read()) == ["api: mounts changed"]


def test_every_public_service_gets_its_own_route():
    port = [{"target": 5432, "published": "5432"}]
    assert attack_paths(app(db={"ports": port})) == [
        [INTERNET, "db"], [INTERNET, "web", "api", "db"]]


def test_slice_keeps_services_that_share_a_secret():
    key = {"SIGNING_KEY": "Zx81mKq04TnVw72s"}
    blueprint = app(login={"environment": key, "networks": {"front": None}},
                    api={"environment": key})
    assert "login" in select(blueprint, "api").services
    assert "login" in select(blueprint, "api", trust=False).stubs


def test_sharing_only_a_database_password_is_not_trust():
    secret = {"POSTGRES_PASSWORD": STRONG}
    blueprint = app(report={"environment": secret, "networks": {"front": None}},
                    api={"environment": secret})
    assert "report" not in select(blueprint, "api").services


def test_outside_service_gets_a_stub():
    definition, manifest = builder.render(app(), "t")
    stub = definition["services"]["external-pay-example-com"]
    assert stub["networks"]["back"]["aliases"] == ["pay.example.com"]
    assert any("HTTPS" in n for n in manifest.not_copied)


def test_slice_keeps_the_route_and_fakes_the_rest():
    chosen = select(app(), "api")
    assert chosen.services == ["api", "db", "web"] and chosen.stubs == ["mail"]
    assert "mail" in select(app(), "api", slack=1).services


def test_slice_adds_datastores_but_no_other_dependencies():
    blueprint = app(cache={"image": "redis:7", "networks": {"back": None}},
                    web={"depends_on": {"cache": {}, "mail": {}}})
    blueprint.services["db"].critical = True
    chosen = select(blueprint, "web")
    assert "cache" in chosen.services and "mail" in chosen.stubs


def test_diff_names_what_changed():
    old, new = app(), app(api={"image": "api:2"}, extra={})
    assert diff(old, old) == []
    assert diff(old, new) == ["service added: extra", "api: image changed"]


def test_bad_names_are_refused():
    for name in ("../x", "Shop", "", "a b"):
        with pytest.raises(ValueError):
            builder.project_name(name)
    with pytest.raises(ValueError):
        select(app(), "nope")
