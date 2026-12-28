"""AuditHub JSON logging at the server entry points."""

import json
import logging
import os
import re
import sys
from io import StringIO
from unittest.mock import patch

import pytest

from audithub_mcp import audit, server
from audithub_mcp.logging_setup import configure_json_logging, json_logging_enabled


@pytest.mark.parametrize("value", ["1", " TRUE ", "Yes", "on"])
def test_agent_flag_enables_json(value: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENABLE_JSON_LOGGING", value)
    assert json_logging_enabled()


@pytest.mark.parametrize("value", [None, "", "0", "false", "no", "off", "unknown"])
def test_json_is_opt_in(value: str | None) -> None:
    with patch.dict(
        os.environ, {} if value is None else {"ENABLE_JSON_LOGGING": value}, clear=True
    ):
        assert not json_logging_enabled()


@pytest.fixture
def json_logging(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    # Isolate pytest's handlers from the server's process-wide configuration.
    caplog.set_level(logging.INFO)
    monkeypatch.setattr(logging.getLogger(), "handlers", [logging.StreamHandler()])
    monkeypatch.setenv("ENABLE_JSON_LOGGING", "1")


@pytest.mark.usefixtures("json_logging")
def test_failed_log_write_does_not_print_raw_diagnostics(
    capsys: pytest.CaptureFixture[str],
) -> None:
    stream = StringIO()
    configure_json_logging(stream)
    stream.close()
    audit.log_call_error("get_projects", "failed", 3.5)
    assert capsys.readouterr() == ("", "")


@pytest.mark.usefixtures("json_logging")
def test_stdio_keeps_stdout_clean(capsys: pytest.CaptureFixture[str]) -> None:
    env = {
        "AUDITHUB_BASE_URL": "https://example.com/api/v1",
        "AUDITHUB_OIDC_CONFIGURATION_URL": "https://issuer/.well-known/openid-configuration",
        "AUDITHUB_OIDC_CLIENT_ID": "test-client",
        "AUDITHUB_OIDC_CLIENT_SECRET": "private-value",
        "AH_ALLOWED_ORG_IDS": "1",
        "AH_ALLOWED_PROJECT_IDS": "10",
        "ENABLE_JSON_LOGGING": "1",
        "CORRELATION_ID": "request-1",
        "TASK_ID": "123",
        "USER_ID": "",
    }

    def run() -> None:
        audit.log_call_start("get_projects", {"organization_id": 1})
        audit.log_call_error("get_projects", "failed", 3.5)

    with (
        patch.dict(os.environ, env, clear=True),
        patch.object(sys, "argv", ["audithub-mcp"]),
        patch.object(server, "_context"),
        patch.object(server, "_allowed_org_ids"),
        patch.object(server, "_allowed_project_ids"),
        patch.object(server.mcp, "run", side_effect=run),
    ):
        server.main()

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "private-value" not in captured.err
    start, error = map(json.loads, captured.err.splitlines())
    assert start["level"] == error["level"] == "DEBUG"
    assert start["severity"] == "INFO"
    assert error["severity"] == "ERROR"
    assert start["msg"] == "tool=get_projects organization_id=1"
    assert "status=error" in error["msg"]
    assert start["logger_name"] == "audithub_mcp.audit"
    assert re.fullmatch(r"audit\.py::log_call_start::\d+", start["caller"])
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", start["timestamp"])
    assert start["task_id"] == "123"
    assert error["correlation_id"] == "request-1"
    assert "user_id" not in start


@pytest.mark.usefixtures("json_logging")
def test_http_uses_json_for_runtime_logs(capsys: pytest.CaptureFixture[str]) -> None:
    with patch.object(server.mcp, "streamable_http_app") as app, patch("uvicorn.run") as run:
        server._run_local_http_server(
            port=8080, shutdown_secret_file=None, parser=server._build_arg_parser()
        )
        run.assert_called_once_with(
            app.return_value, host="0.0.0.0", port=8080, log_config=None, workers=1
        )
        assert app.call_args.kwargs["transport_security"].enable_dns_rebinding_protection
        logging.getLogger("uvicorn.error").warning("first line\nsecond line")
        logging.getLogger("mcp.server").info("started")

    captured = capsys.readouterr()
    assert captured.err == ""
    warning, info = map(json.loads, captured.out.splitlines())
    assert warning["level"] == info["level"] == "DEBUG"
    assert warning["severity"] == "WARNING"
    assert warning["msg"] == "first line\nsecond line"
    assert info["logger_name"] == "mcp.server"
