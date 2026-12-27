"""End-to-end tests against real containers. Run with: pytest -m docker"""
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

import attacks
from twin import builder, docker, fidelity

pytestmark = pytest.mark.docker
SHOP = Path(__file__).parent.parent / "targets" / "shop"
NAME = "pytest"


@pytest.fixture(scope="module", autouse=True)
def engine(tmp_path_factory):
    if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode:
        pytest.skip("Docker is not running")
    builder.STATE = tmp_path_factory.mktemp("state")
    yield
    builder.STATE = Path(".twin")


@pytest.fixture
def twin():
    yield builder.up(str(SHOP), NAME)
    builder.down(NAME)


def test_twin_matches_is_closed_and_has_every_weakness(twin):
    report = fidelity.verify(NAME)
    assert report.score == 100 and report.closed and report.coverage == 100
    answers = yaml.safe_load((SHOP / "weaknesses.yml").read_text())
    expected = {w["id"] for w in answers if w["exploitable"]}
    assert {k for k, found in attacks.run_all(NAME).items() if found} == expected


def test_checks_notice_a_damaged_twin(twin):
    docker.run("network", "disconnect", "twin-pytest_data", "twin-pytest-orders-1")
    report = fidelity.verify(NAME)
    assert "can reach db:5432" in {c.what for c in report.checks if not c.ok}
    docker.run("stop", "-t", "1", "twin-pytest-users-1")
    assert fidelity.verify(NAME).score < report.score


def test_checks_notice_an_opened_twin(twin):
    docker.run("network", "connect", "bridge", "twin-pytest-orders-1")
    assert not fidelity.verify(NAME).closed


AWKWARD = """
name: awkward
services:
  migrate:
    image: python:3.12-slim
    command: [python, -c, print('done')]
  api:
    image: python:3.12-slim
    command: [sh, -c, "test -f /tmp/seen || { touch /tmp/seen; sleep 1; exit 1; }; exec python -m http.server 9000"]
    restart: always
    expose: ["9000"]
    depends_on: {migrate: {condition: service_completed_successfully}}
  web:
    image: python:3.12-slim
    command: [python, -m, http.server, "8000"]
    read_only: true
    cap_drop: [ALL]
    user: "1000"
    ports: ["127.0.0.1::8000"]
"""


def test_setup_jobs_restarts_and_hardening(tmp_path):
    (tmp_path / "compose.yml").write_text(AWKWARD)
    try:
        assert builder.up(str(tmp_path), NAME).ready
        report = fidelity.verify(NAME)
        assert report.score == 100 and report.closed
    finally:
        builder.down(NAME)


def test_a_service_that_cannot_start_is_reported_with_its_log(tmp_path):
    (tmp_path / "compose.yml").write_text(
        "name: broken\nservices:\n  app:\n    image: python:3.12-slim\n"
        "    command: [python, -c, \"raise SystemExit('no config file')\"]\n")
    try:
        manifest = builder.up(str(tmp_path), NAME)
        assert not manifest.ready and "no config file" in manifest.problems[0]
        assert fidelity.verify(NAME).score < 100
    finally:
        builder.down(NAME)


def test_slice_finds_what_the_full_twin_finds():
    try:
        manifest = builder.up(str(SHOP), NAME, focus="orders")
        assert manifest.stubs == ["payments"] and all(attacks.run_all(NAME).values())
    finally:
        builder.down(NAME)


def test_down_removes_everything():
    builder.up(str(SHOP), NAME, focus="orders")
    builder.down(NAME)
    label = "label=com.docker.compose.project=twin-pytest"
    for kind in (["ps", "-aq"], ["network", "ls", "-q"], ["volume", "ls", "-q"]):
        assert not docker.run(*kind, "--filter", label).strip()
