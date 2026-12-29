"""MCP server for AuditHub backed exclusively by ``audithub-sdk``.

Security model
--------------
This server is read-only by default. Read tools are named ``get_*`` and only
invoke generated SDK methods for HTTP GET endpoints. Mutation tools are
registered only when their narrow opt-in gates are explicitly enabled.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import inspect
import json
import os
import secrets
import signal
import sys
import tempfile
import time
import urllib.request
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Annotated, Literal

import audithub_sdk
from audithub_sdk.api.configuration_api import ConfigurationApi
from audithub_sdk.api.custom_detectors_org_lib_api import CustomDetectorsOrgLibApi
from audithub_sdk.api.custom_detectors_std_lib_api import CustomDetectorsStdLibApi
from audithub_sdk.api.issue_types_api import IssueTypesApi
from audithub_sdk.api.issues_api import IssuesApi
from audithub_sdk.api.project_documents_api import ProjectDocumentsApi
from audithub_sdk.api.projects_api import ProjectsApi
from audithub_sdk.api.tasks_api import TasksApi
from audithub_sdk.api.tools_api import ToolsApi
from audithub_sdk.api.users_api import UsersApi
from audithub_sdk.api.versions_api import VersionsApi
from audithub_sdk.models.custom_detector import CustomDetector
from audithub_sdk.models.env_var import EnvVar
from audithub_sdk.models.fuzzing_blacklist_entry import FuzzingBlacklistEntry
from audithub_sdk.models.hint_ad_hoc import HintAdHoc
from audithub_sdk.models.hint_from_organization_library import HintFromOrganizationLibrary
from audithub_sdk.models.hint_from_standard_library import HintFromStandardLibrary
from audithub_sdk.models.hint_from_version import HintFromVersion
from audithub_sdk.models.id_and_message_response import IdAndMessageResponse
from audithub_sdk.models.input_info import InputInfo
from audithub_sdk.models.issue_info_base_complete import IssueInfoBaseComplete
from audithub_sdk.models.issue_type import IssueType
from audithub_sdk.models.issue_type_info import IssueTypeInfo
from audithub_sdk.models.or_ca_input import OrCaInput
from audithub_sdk.models.or_ca_parameters import OrCaParameters
from audithub_sdk.models.project_dependency import ProjectDependency
from audithub_sdk.models.project_document import ProjectDocument
from audithub_sdk.models.project_info import ProjectInfo
from audithub_sdk.models.root_model_list_union_hint_from_version_hint_from_standard_library_hint_from_organization_library_hint_ad_hoc_inner import (  # noqa: E501
    RootModelListUnionHintFromVersionHintFromStandardLibraryHintFromOrganizationLibraryHintAdHocInner as SdkOrCaHintReference,  # noqa: E501
)
from audithub_sdk.models.root_model_list_union_v_spec_from_version_v_spec_from_standard_library_v_spec_from_organization_library_v_spec_ad_hoc_inner import (  # noqa: E501
    RootModelListUnionVSpecFromVersionVSpecFromStandardLibraryVSpecFromOrganizationLibraryVSpecAdHocInner as SdkOrCaSpecReference,  # noqa: E501
)
from audithub_sdk.models.v_spec_ad_hoc import VSpecAdHoc
from audithub_sdk.models.v_spec_from_organization_library import VSpecFromOrganizationLibrary
from audithub_sdk.models.v_spec_from_standard_library import VSpecFromStandardLibrary
from audithub_sdk.models.v_spec_from_version import VSpecFromVersion
from audithub_sdk_ext import AuthenticatedApiClient, OIDCClientCredentialsContext
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import MCPError
from pydantic import Field, TypeAdapter, ValidationError
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from audithub_mcp import config as server_config
from audithub_mcp import paql, parse_fio_logs, vanguard, versions
from audithub_mcp.audit import log_call_error, log_call_start, log_call_success
from audithub_mcp.logging_setup import configure_json_logging, json_logging_enabled
from audithub_mcp.models import (
    AllTaskFindingsResult,
    Comment,
    CustomDetectorUploadResult,
    DefiVanguardV2DetectorSelectionInput,
    DefiVanguardV2TaskInput,
    DraftIssueInput,
    FindingsParseResult,
    FIOData,
    InlineZipArchive,
    IssueDetails,
    IssueForList,
    IssueTypeReference,
    MyOrganization,
    NonBlankText,
    OrCaAdHocHintReference,
    OrCaAdHocSpecReference,
    OrCaHintReference,
    OrCaOrganizationLibraryHintReference,
    OrCaOrganizationLibrarySpecReference,
    OrCaParametersInput,
    OrCaSpecReference,
    OrCaStandardLibraryHintReference,
    OrCaStandardLibrarySpecReference,
    OrCaTaskInput,
    OrCaVersionHintReference,
    OrCaVersionSpecReference,
    OrganizationLookupItem,
    PaqlValidationResult,
    Project,
    ProjectArchiveSource,
    ProjectLookupItem,
    ProjectPath,
    ProjectSource,
    SourcePath,
    Task,
    TaskArtifact,
    TaskArtifactContent,
    TaskCreation,
    TaskFindings,
    TaskLogsWriteResult,
    TempVersionId,
    Thread,
    Version,
    VersionCreation,
    VersionFromFileInput,
    VersionFromUrlInput,
    VersionLookupItem,
    WaitForTaskCompletionResult,
    _PositiveId,
)

_AhId = server_config._AhId
_ArtifactId = server_config._ArtifactId
_MaxBytes = server_config._MaxBytes
_DEFAULT_ARTIFACT_MAX_BYTES = server_config._DEFAULT_ARTIFACT_MAX_BYTES
_PaqlSource = Annotated[
    str,
    Field(
        min_length=1,
        max_length=1_000_000,
        description="PAQL pattern or Luau query-definition source text to validate.",
    ),
]
AuditHubSdkContext = server_config.AuditHubSdkContext
AuditHubServerConfig = server_config.AuditHubServerConfig
load_config_from_env = server_config.load_config_from_env
validate_startup_config = server_config.validate_startup_config

__all__ = [
    "AuditHubServerConfig",
    "AuditHubSdkContext",
    "OIDCClientCredentialsContext",
    "audithub_sdk",
]

mcp = MCPServer("audithub-mcp")

_shutdown_secret: str | None = None

_VANGUARD_CUSTOM_DETECTOR_DOCS_RESOURCE_URI = "docs://vanguard/custom-detectors"
_VANGUARD_CUSTOM_DETECTOR_DOCS = {
    "Custom Detector Definition": "https://docs.audithub.dev/vanguard/custom-detectors/custom-detector-definition.md",
    "PAQL Reference": "https://docs.audithub.dev/vanguard/custom-detectors/paql.md",
    "Solidity PAQL Dialect": "https://docs.audithub.dev/vanguard/custom-detectors/solidity-dialect.md",
}
_VANGUARD_CUSTOM_DETECTOR_DOCS_CACHE: dict[str, str] | None = None


_context: AuditHubSdkContext | None = None
_allowed_org_ids: frozenset[int] = frozenset()
_writable_org_ids: frozenset[int] = frozenset()
_allowed_project_ids: frozenset[int] = frozenset()
_project_creation_enabled = False
_draft_issue_creation_enabled = False
_task_runs_enabled = False
_version_creation_enabled = False
_edit_custom_detectors_enabled = False

_org_ta = TypeAdapter(list[MyOrganization])
_comment_ta = TypeAdapter(list[Comment])
_fio_data_ta = TypeAdapter(list[FIOData])
_task_list_ta = TypeAdapter(list[Task])
_thread_ta = TypeAdapter(list[Thread])
_issue_list_ta = TypeAdapter(list[IssueForList])
_issue_types_ta = TypeAdapter(list[IssueType])
_project_ta = TypeAdapter(list[Project])
_version_ta = TypeAdapter(list[Version])
_str_list_ta = TypeAdapter(list[str])
_orca_task_creation_ta = TypeAdapter(TaskCreation)
_version_creation_ta = TypeAdapter(VersionCreation)

_SdkOrCaSpecActual = (
    VSpecFromVersion | VSpecFromStandardLibrary | VSpecFromOrganizationLibrary | VSpecAdHoc
)
_SdkOrCaHintActual = (
    HintFromVersion | HintFromStandardLibrary | HintFromOrganizationLibrary | HintAdHoc
)

_WAIT_FOR_TASK_COMPLETION_TOOL_NAME = "wait_for_task_completion"
_TASK_COMPLETION_POLL_INTERVAL_SECONDS = 10.0
_TASKS_PAGE_SIZE = 100
_PENDING_STEP_STATUSES = {"pending", "queued", "running", "started", "in_progress"}
_TERMINAL_TASK_STATUSES = {
    "finished",
    "failed",
    "succeeded",
    "success",
    "completed",
    "cancelled",
    "canceled",
    "skipped",
}


@dataclass(frozen=True)
class RegisteredTool:
    """Name and callable pair for opt-in MCP tools."""

    #: MCP tool name used for registration and deregistration.
    name: str
    #: Callable registered with MCPServer for this tool.
    fn: Callable[..., object]


def _is_tool_registered(tool_name: str) -> bool:
    """Return whether an MCP tool is currently registered."""
    return tool_name in mcp._tool_manager._tools


def _startup_config_env_var_name(field_name: str) -> str | None:
    """Map a startup config field name to its backing environment variable."""
    return {
        "audithub_base_url": "AUDITHUB_BASE_URL",
        "audithub_oidc_configuration_url": "AUDITHUB_OIDC_CONFIGURATION_URL",
        "audithub_oidc_client_id": "AUDITHUB_OIDC_CLIENT_ID",
        "audithub_oidc_client_secret": "AUDITHUB_OIDC_CLIENT_SECRET",
    }.get(field_name)


def _missing_required_env_vars(exc: ValidationError) -> list[str]:
    """Extract missing startup environment variables from a validation error."""
    missing_env_vars: list[str] = []
    for error in exc.errors():
        error_input = error.get("input")
        if error_input != "" and not (
            hasattr(error_input, "get_secret_value") and error_input.get_secret_value() == ""
        ):
            continue
        loc = error.get("loc")
        if not loc:
            continue
        env_var_name = _startup_config_env_var_name(str(loc[0]))
        if env_var_name is not None:
            missing_env_vars.append(env_var_name)
    return sorted(set(missing_env_vars))


def _set_registered_tools_enabled(tools: Sequence[RegisteredTool], enabled: bool) -> None:
    """Register or unregister a group of MCP tools."""
    if enabled:
        for tool in tools:
            if _is_tool_registered(tool.name):
                continue
            mcp.add_tool(tool.fn)
        return
    for tool in tools:
        if _is_tool_registered(tool.name):
            mcp.remove_tool(tool.name)


def _set_draft_issue_creation_enabled(enabled: bool) -> None:
    """Enable or disable the draft-only issue creation tool."""
    global _draft_issue_creation_enabled
    _draft_issue_creation_enabled = enabled
    _set_registered_tools_enabled(_DRAFT_ISSUE_CREATION_TOOLS, enabled)


def _set_task_runs_enabled(enabled: bool) -> None:
    """Enable or disable opt-in task-run MCP tools."""
    global _task_runs_enabled
    _task_runs_enabled = enabled
    _set_registered_tools_enabled(_TASK_RUN_TOOLS, enabled)


def _set_project_creation_enabled(enabled: bool) -> None:
    """Enable or disable the project creation tool."""
    global _project_creation_enabled
    _project_creation_enabled = enabled
    _set_registered_tools_enabled(_PROJECT_CREATION_TOOLS, enabled)


def _set_version_creation_enabled(enabled: bool) -> None:
    """Enable or disable opt-in version-creation MCP tools."""
    global _version_creation_enabled
    _version_creation_enabled = enabled
    _set_registered_tools_enabled(_VERSION_CREATION_TOOLS, enabled)


def _set_edit_custom_detectors_enabled(enabled: bool) -> None:
    """Enable or disable opt-in custom-detector upload MCP tools."""
    global _edit_custom_detectors_enabled
    _edit_custom_detectors_enabled = enabled
    _set_registered_tools_enabled(_CUSTOM_DETECTOR_UPLOAD_TOOLS, enabled)


def _reset_vanguard_custom_detector_docs_cache() -> None:
    """Clear the cached Vanguard custom detector documentation."""
    global _VANGUARD_CUSTOM_DETECTOR_DOCS_CACHE
    _VANGUARD_CUSTOM_DETECTOR_DOCS_CACHE = None


def _assert_task_runs_enabled() -> None:
    """Raise unless mutating AuditHub task runs are enabled."""
    if not _task_runs_enabled:
        raise RuntimeError(
            "AuditHub task runs are disabled. Restart the server with "
            "--enable-task-runs or AH_ENABLE_TASK_RUNS=1 to enable task runs."
        )


def _assert_project_creation_enabled() -> None:
    """Raise unless AuditHub project creation is enabled."""
    if not _project_creation_enabled:
        raise RuntimeError("AuditHub project creation is disabled.")


def _assert_version_creation_enabled() -> None:
    """Raise unless mutating AuditHub version creation is enabled."""
    if not _version_creation_enabled:
        raise RuntimeError(
            "AuditHub version creation is disabled. Restart the server with "
            "--enable-version-creation or AH_ENABLE_VERSION_CREATION=1 to enable "
            "create_version_from_file and create_version_from_url."
        )


def _assert_edit_custom_detectors_enabled() -> None:
    """Raise unless custom detector uploads are enabled."""
    if not _edit_custom_detectors_enabled:
        raise RuntimeError(
            "AuditHub custom detector uploads are disabled. Restart the server with "
            "--enable-edit-custom-detectors or "
            "capabilities.edit_custom_detectors: true in the config file to enable "
            "upload_custom_detector."
        )


def _load_startup_config() -> AuditHubServerConfig:
    """Load startup config and translate validation errors into a user-friendly message."""
    try:
        return load_config_from_env()
    except ValidationError as exc:
        missing_env_vars = _missing_required_env_vars(exc)
        if missing_env_vars:
            raise RuntimeError(
                "Missing required configuration values; please set the following "
                "environment variables: " + ", ".join(missing_env_vars)
            ) from None
        raise RuntimeError("AuditHub startup configuration is invalid.") from None


def _build_context() -> AuditHubSdkContext:
    """Build SDK context from environment-backed config input."""
    return _load_startup_config().context


def _load_settings_from_cli_args(args: argparse.Namespace) -> AuditHubServerConfig:
    """Load settings from CLI-selected sources and translate startup failures."""
    try:
        if args.config is None:
            return _load_startup_config()
        return server_config.load_config_from_path(
            Path(args.config), override_from_env_vars=not args.no_env_config
        )
    except server_config.StartupConfigError as exc:
        raise RuntimeError(str(exc)) from None


def _build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI parser for the AuditHub MCP server."""
    parser = argparse.ArgumentParser(
        description="AuditHub MCP server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--config",
        metavar="PATH",
        help="Load settings from the specified JSON or YAML file",
    )
    parser.add_argument(
        "--allowed-org-ids",
        metavar="IDS",
        help=(
            "Comma-separated organization IDs the server may access (overrides AH_ALLOWED_ORG_IDS)."
        ),
    )
    parser.add_argument(
        "--writable-org-ids",
        metavar="IDS",
        help="Comma-separated allowed organization IDs approved for project creation and Scout.",
    )
    parser.add_argument(
        "--allowed-project-ids",
        metavar="IDS",
        help=(
            "Comma-separated project IDs the server may access (overrides AH_ALLOWED_PROJECT_IDS)."
        ),
    )
    parser.add_argument(
        "--no-env-config",
        action="store_true",
        help="Do not allow environment variables to override config file settings",
    )
    parser.add_argument(
        "--enable-draft-issue-creation",
        action="store_true",
        help="Register the opt-in tool that creates draft issues only.",
    )
    parser.add_argument(
        "--enable-project-creation",
        action="store_true",
        help="Register the tool that creates AuditHub projects.",
    )
    parser.add_argument(
        "--enable-task-runs",
        action="store_true",
        help="Register opt-in mutation tools that can start AuditHub tasks.",
    )
    parser.add_argument(
        "--enable-version-creation",
        action="store_true",
        help="Register opt-in mutation tools that can create AuditHub project versions.",
    )
    parser.add_argument(
        "--enable-edit-custom-detectors",
        action="store_true",
        help="Register the opt-in tool that can create or update custom detectors.",
    )
    parser.add_argument(
        "--list-tools",
        action="store_true",
        help="List all registered MCP tools and their schemas, then exit.",
    )
    parser.add_argument(
        "--local-http-server",
        action="store_true",
        help="Run a local Streamable HTTP server instead of using stdio.",
    )
    parser.add_argument(
        "--local-http-port",
        type=int,
        help="Port for the local Streamable HTTP server.",
    )
    parser.add_argument(
        "--shutdown-secret-file",
        metavar="PATH",
        help=(
            "Generate a shutdown secret at PATH and enable POST /shutdown; "
            "valid only in local HTTP mode."
        ),
    )
    return parser


def _write_shutdown_secret(path: Path, secret: str) -> None:
    """Atomically write a process shutdown secret with owner-only permissions."""
    if not path.parent.is_dir():
        raise RuntimeError(f"Shutdown secret directory does not exist: {path.parent}")

    file_descriptor, temporary_path_text = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
    )
    temporary_path = Path(temporary_path_text)
    try:
        os.fchmod(file_descriptor, 0o600)
        output_file = os.fdopen(file_descriptor, "w", encoding="utf-8")
        file_descriptor = -1
        with output_file:
            output_file.write(f"{secret}\n")
            output_file.flush()
            os.fsync(output_file.fileno())
        temporary_path.replace(path)
    except Exception:
        if file_descriptor >= 0:
            os.close(file_descriptor)
        temporary_path.unlink(missing_ok=True)
        raise


def _terminate_server() -> None:
    """Ask the current process to follow its normal SIGTERM shutdown path."""
    os.kill(os.getpid(), signal.SIGTERM)


async def _shutdown_server(request: Request) -> Response:
    """Authenticate and schedule graceful shutdown of the HTTP server process."""
    if _shutdown_secret is None:
        return JSONResponse({"detail": "Not found"}, status_code=404)

    authorization = request.headers.get("authorization", "")
    scheme, separator, supplied_secret = authorization.partition(" ")
    if (
        separator == ""
        or scheme.casefold() != "bearer"
        or not secrets.compare_digest(supplied_secret, _shutdown_secret)
    ):
        return JSONResponse({"detail": "Unauthorized"}, status_code=401)

    return JSONResponse(
        {"status": "shutting_down"},
        status_code=202,
        background=BackgroundTask(_terminate_server),
    )


mcp.custom_route("/shutdown", methods=["POST"], include_in_schema=False)(_shutdown_server)


def _run_local_http_server(
    *,
    port: int,
    shutdown_secret_file: str | None,
    parser: argparse.ArgumentParser,
) -> None:
    """Configure and run the local HTTP transport and optional shutdown endpoint."""
    global _shutdown_secret

    host = "0.0.0.0"
    transport_security = TransportSecuritySettings(
        allowed_hosts=["127.0.0.1:*", "localhost:*", "host.docker.internal:*"],
        allowed_origins=["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"],
    )

    if shutdown_secret_file is not None:
        shutdown_secret = secrets.token_urlsafe(32)
        try:
            _write_shutdown_secret(Path(shutdown_secret_file), shutdown_secret)
        except (OSError, RuntimeError) as exc:
            parser.error(str(exc))
        _shutdown_secret = shutdown_secret

    try:
        if json_logging_enabled():
            import uvicorn

            # MCPServer.run installs Uvicorn's plain-text handlers unconditionally.
            configure_json_logging(sys.stdout)
            app = mcp.streamable_http_app(host=host, transport_security=transport_security)
            uvicorn.run(app, host=host, port=port, log_config=None, workers=1)
            return
        mcp.run(
            transport="streamable-http",
            host=host,
            port=port,
            transport_security=transport_security,
        )
    finally:
        _shutdown_secret = None


def _apply_cli_args_to_config(
    config: AuditHubServerConfig, args: argparse.Namespace
) -> AuditHubServerConfig:
    """Overlay parsed CLI arguments onto environment-backed server config."""
    allowed_org_ids = (
        config.allowed_org_ids
        if args.allowed_org_ids is None
        else server_config._parse_id_list(
            args.allowed_org_ids, "--allowed-org-ids / AH_ALLOWED_ORG_IDS"
        )
    )
    allowed_project_ids = (
        config.allowed_project_ids
        if args.allowed_project_ids is None
        else server_config._parse_id_list(
            args.allowed_project_ids, "--allowed-project-ids / AH_ALLOWED_PROJECT_IDS"
        )
    )
    return AuditHubServerConfig(
        draft_issue_creation_enabled=(
            config.draft_issue_creation_enabled or args.enable_draft_issue_creation
        ),
        context=config.context,
        allowed_org_ids=allowed_org_ids,
        writable_org_ids=(
            config.writable_org_ids
            if args.writable_org_ids is None
            else server_config._parse_id_list(args.writable_org_ids, "--writable-org-ids")
        ),
        allowed_project_ids=allowed_project_ids,
        project_creation_enabled=config.project_creation_enabled or args.enable_project_creation,
        task_runs_enabled=config.task_runs_enabled or args.enable_task_runs,
        version_creation_enabled=config.version_creation_enabled or args.enable_version_creation,
        edit_custom_detectors_enabled=(
            config.edit_custom_detectors_enabled or args.enable_edit_custom_detectors
        ),
    )


async def _list_tools() -> None:
    """Print the registered MCP tools and their schemas, then exit."""
    tools = await mcp.list_tools()
    print(
        json.dumps(
            [tool.model_dump(mode="json", by_alias=True) for tool in tools],
            indent=2,
            sort_keys=True,
        )
    )


@mcp.resource(
    _VANGUARD_CUSTOM_DETECTOR_DOCS_RESOURCE_URI,
    name="vanguard_custom_detector_docs",
    title="Vanguard custom detector docs",
    description="Markdown documentation for AuditHub custom detectors",
    mime_type="application/json",
)
def get_vanguard_custom_detector_docs() -> dict[str, str]:
    """Return markdown documentation for AuditHub custom detectors."""
    global _VANGUARD_CUSTOM_DETECTOR_DOCS_CACHE
    if _VANGUARD_CUSTOM_DETECTOR_DOCS_CACHE is None:
        downloaded_docs: dict[str, str] = {}
        for title, url in _VANGUARD_CUSTOM_DETECTOR_DOCS.items():
            with urllib.request.urlopen(url) as response:
                downloaded_docs[title] = response.read().decode(
                    response.headers.get_content_charset() or "utf-8"
                )
        _VANGUARD_CUSTOM_DETECTOR_DOCS_CACHE = downloaded_docs
    return dict(_VANGUARD_CUSTOM_DETECTOR_DOCS_CACHE)


def _ctx() -> AuditHubSdkContext:
    """Return the cached SDK context."""
    if _context is None:
        raise RuntimeError(
            "AuditHub context is not initialised. "
            "Ensure startup configuration has been loaded before starting the server."
        )
    return _context


def _assert_org_allowed(organization_id: int) -> None:
    """Raise if *organization_id* is not allowlisted."""
    if organization_id not in _allowed_org_ids:
        raise RuntimeError(
            f"Organization ID {organization_id} is not in the configured allowlist. "
            "Call get_organizations to find the IDs you have access to."
        )


def _assert_project_allowed(project_id: int) -> None:
    """Raise if *project_id* is not allowlisted."""
    if project_id not in _allowed_project_ids:
        raise RuntimeError(
            f"Project ID {project_id} is not in the configured allowlist. "
            "Use get_projects after finding a valid organization ID."
        )


def _assert_org_writable(organization_id: int) -> None:
    """Require both organization access and an explicit grant for these mutations."""
    _assert_org_allowed(organization_id)
    if organization_id not in _writable_org_ids:
        raise RuntimeError(f"Write access is disabled for organization ID {organization_id}.")


def _build_pagination_params(limit: int | None, offset: int | None) -> dict[str, int] | None:
    """Build a query-params dict from optional limit/offset values."""
    if limit is not None and limit < 0:
        raise ValueError(f"limit must be >= 0, got {limit!r}")
    if offset is not None and offset < 0:
        raise ValueError(f"offset must be >= 0, got {offset!r}")
    params: dict[str, int] = {}
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    return params or None


def _slice_paginated[T](items: Sequence[T], limit: int | None, offset: int | None) -> list[T]:
    """Apply client-side limit/offset slicing."""
    _build_pagination_params(limit, offset)
    start = 0 if offset is None else offset
    end = None if limit is None else start + limit
    return list(items[start:end])


def _normalize_sort_key(name: str) -> str:
    """Normalize a user-visible name into a deterministic case-insensitive sort key."""
    return name.strip().casefold()


def _sanitize_task(task: Task) -> Task:
    """Remove credential-like fields from SDK task objects before returning them."""
    if task.artifacts is not None:
        for artifact in task.artifacts:
            artifact.presigned_url = None
    return task


def _task_artifacts(task: Task) -> list[TaskArtifact]:
    """Return sanitized task artifact metadata."""
    if task.artifacts is None:
        return []
    return [
        TaskArtifact.model_validate(artifact, from_attributes=True) for artifact in task.artifacts
    ]


def _task_has_pending_steps(task: Task) -> bool:
    """Return whether *task* still has at least one pending step."""
    if task.steps is None:
        return task.status.casefold() not in _TERMINAL_TASK_STATUSES
    return any(step.status.casefold() in _PENDING_STEP_STATUSES for step in task.steps)


def _response_header(headers: Mapping[str, str] | None, name: str) -> str | None:
    """Read a response header without depending on a concrete header mapping type."""
    if headers is None:
        return None
    folded_name = name.casefold()
    for key, value in headers.items():
        if key.casefold() == folded_name:
            return value
    return None


def _write_output_file(output_file_path: str, contents: str) -> None:
    """Write text content to a local file with a sanitized error message."""
    output_path = Path(output_file_path)
    try:
        output_path.write_text(contents, encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"Failed to write output file {output_path!s}: {exc}") from None


async def _with_api_client[T](fn: Callable[[AuthenticatedApiClient], Awaitable[T]]) -> T:
    """Create an authenticated SDK client for a single tool invocation."""
    ctx = _ctx()
    async with AuthenticatedApiClient(ctx.configuration, auth_context=ctx.auth_context) as client:
        return await fn(client)


def _safe_exception_message(exc: Exception) -> str:
    """Return a sanitized message safe to propagate to MCP callers."""
    status = getattr(exc, "status", None)
    if isinstance(status, int):
        return f"AuditHub API request failed with status {status}."
    return "An internal error occurred."


async def _run_tool[T](
    fn: Callable[[], T | Awaitable[T]],
    *,
    tool_name: str = "",
    safe_args: dict[str, int | float | None] | None = None,
) -> T:
    """Execute a tool function, sanitizing exceptions to prevent secret leakage."""
    if tool_name:
        log_call_start(tool_name, safe_args or {})
    start = time.monotonic()
    sanitized: ToolError | None = None
    try:
        result = fn()
        if inspect.isawaitable(result):
            result = await result
        if tool_name:
            log_call_success(tool_name, (time.monotonic() - start) * 1000)
        return result
    except RuntimeError as exc:
        if tool_name:
            log_call_error(tool_name, str(exc), (time.monotonic() - start) * 1000)
        sanitized = ToolError(str(exc))
    except MCPError as exc:
        if tool_name:
            log_call_error(tool_name, str(exc), (time.monotonic() - start) * 1000)
        raise
    except Exception as exc:
        elapsed_ms = (time.monotonic() - start) * 1000
        safe_message = (
            _safe_exception_message(exc)
            if isinstance(getattr(exc, "status", None), int)
            else "An internal error occurred."
        )
        if tool_name:
            log_call_error(tool_name, safe_message, elapsed_ms)
            sanitized = ToolError(
                "An internal error occurred. Details have been logged."
                if not isinstance(getattr(exc, "status", None), int)
                else safe_message
            )
        else:
            sanitized = ToolError(safe_message)
    raise sanitized


@mcp.tool()
async def get_organizations(
    filter_id: Annotated[
        _AhId | None,
        Field(description="Filter to only the given organization ID."),
    ] = None,
    details: Annotated[
        bool,
        Field(description="Return full organization information in a details field"),
    ] = False,
) -> list[OrganizationLookupItem]:
    """List allowlisted AuditHub organizations."""

    async def _run() -> list[OrganizationLookupItem]:
        if filter_id is not None:
            _assert_org_allowed(filter_id)

        organizations = await _with_api_client(
            lambda client: UsersApi(client).get_organizations_users_myorganizations_get()
        )
        orgs = _org_ta.validate_python(organizations)
        if filter_id is not None:
            orgs = [org for org in orgs if org.id == filter_id]
        orgs = [org for org in orgs if org.id in _allowed_org_ids]
        orgs = sorted(orgs, key=lambda org: (_normalize_sort_key(org.name), org.id))
        return [
            OrganizationLookupItem.model_construct(
                id=org.id,
                name=org.name,
                sort_key=_normalize_sort_key(org.name),
                details=org if details else None,
            )
            for org in orgs
        ]

    return await _run_tool(
        _run,
        tool_name="get_organizations",
        safe_args={"filter_id": filter_id},
    )


@mcp.tool()
async def help_context() -> str:
    """Get resources related to using the audithub-mcp server."""

    return """\
For authoritative information on Vanguard custom detectors, read the markdown at the audithub-mcp
resource: docs://vanguard/custom-detectors.

Custom detector uploads accept either inline `contents` or a local `file_path`. Prefer
`contents` for remote clients. `filename` is required when creating a detector. `update`
selects an existing detector; when updating, `filename` is optional. If both `contents` and
`file_path` are provided, the inline `contents` value is used.

To retrieve the findings of a Vanguard task, use the get_task_logs and parse_findings_from_task_log
tools.
Do not use get_task_artifact to download findings.
Never read any findings.json file directly.
"""


@mcp.tool()
async def validate_paql(
    source: _PaqlSource,
    source_format: Annotated[
        Literal["pattern", "query-def"],
        Field(
            description=(
                "Use 'pattern' for a PAQL query pattern or 'query-def' for a Luau "
                "query-definition file."
            )
        ),
    ] = "pattern",
    typecheck: Annotated[
        bool,
        Field(
            description=(
                "Typecheck against the bundled Solidity dialect spec, or the server's "
                "PAQL_DIALECT_SPEC override, in addition to parsing."
            )
        ),
    ] = False,
) -> PaqlValidationResult:
    """Validate PAQL source without executing a query or contacting AuditHub."""

    async def _run() -> PaqlValidationResult:
        return await paql.validate_source(
            source,
            source_format=source_format,
            typecheck=typecheck,
        )

    return await _run_tool(
        _run,
        tool_name="validate_paql",
        safe_args={"typecheck": typecheck},
    )


@mcp.tool()
async def get_defi_vanguard_detectors(organization_id: _AhId) -> list[str]:
    """List all DeFi Vanguard v2 detectors available to an organization."""

    async def _run() -> list[str]:
        _assert_org_allowed(organization_id)
        builtin_entries, custom_entries = await vanguard.load_vanguard_detector_catalog(
            organization_id,
            fetch_configuration=lambda: _with_api_client(
                lambda client: ConfigurationApi(client).get_configuration_configuration_get()
            ),
            fetch_custom_detectors=lambda org_id: _with_api_client(
                lambda client: CustomDetectorsOrgLibApi(
                    client
                ).get_custom_detectors_organizations_organization_id_custom_detectors_get(  # noqa: E501
                    organization_id=org_id
                )
            ),
            fetch_custom_detectors_library=lambda: _with_api_client(
                lambda client: CustomDetectorsStdLibApi(
                    client
                ).get_custom_detectors_library_custom_detectors_library_get()
            ),
        )
        entries = sorted(
            [*builtin_entries, *custom_entries],
            key=lambda entry: (_normalize_sort_key(entry.display_name), entry.description),
        )
        return [vanguard.format_vanguard_detector_listing_entry(entry) for entry in entries]

    return await _run_tool(
        _run,
        tool_name="get_defi_vanguard_detectors",
        safe_args={"organization_id": organization_id},
    )


@mcp.tool()
async def get_projects(
    organization_id: _AhId,
    filter_id: Annotated[
        _AhId | None,
        Field(description="Filter to only the given project ID"),
    ] = None,
    details: Annotated[
        bool,
        Field(description="Return full project information in a details field"),
    ] = False,
) -> list[ProjectLookupItem]:
    """List allowlisted AuditHub projects for an organization."""

    async def _run() -> list[ProjectLookupItem]:
        _assert_org_allowed(organization_id)
        if filter_id is not None:
            _assert_project_allowed(filter_id)

        projects = await _with_api_client(
            lambda client: ProjectsApi(
                client
            ).get_projects_organizations_organization_id_projects_get(
                organization_id=organization_id,
            )
        )
        project_list = _project_ta.validate_python(projects)
        if filter_id is not None:
            project_list = [project for project in project_list if project.id == filter_id]
        project_list = [project for project in project_list if project.id in _allowed_project_ids]
        project_list = sorted(
            project_list, key=lambda project: (_normalize_sort_key(project.name), project.id)
        )
        return [
            ProjectLookupItem.model_construct(
                id=project.id,
                name=project.name,
                sort_key=_normalize_sort_key(project.name),
                details=project if details else None,
            )
            for project in project_list
        ]

    return await _run_tool(
        _run,
        tool_name="get_projects",
        safe_args={"organization_id": organization_id, "filter_id": filter_id},
    )


async def _fetch_project_documents(
    organization_id: _AhId, project_id: _AhId
) -> list[ProjectDocument]:
    _assert_org_allowed(organization_id)
    _assert_project_allowed(project_id)
    return await _with_api_client(
        lambda client: ProjectDocumentsApi(
            client
        ).get_documents_organizations_organization_id_projects_project_id_documents_get(
            organization_id=organization_id, project_id=project_id
        )
    )


async def _read_project_documents(
    organization_id: _AhId, project_id: _AhId, *, tool_name: str
) -> list[ProjectDocument]:
    return await _run_tool(
        lambda: _fetch_project_documents(organization_id, project_id),
        tool_name=tool_name,
        safe_args={"organization_id": organization_id, "project_id": project_id},
    )


@mcp.tool()
async def get_project_documents(organization_id: _AhId, project_id: _AhId) -> list[ProjectDocument]:
    """List all active AuditHub project documents, including their IDs, names, and text."""

    return await _read_project_documents(
        organization_id, project_id, tool_name="get_project_documents"
    )


@mcp.tool()
async def get_all_project_documents(
    organization_id: _AhId, project_id: _AhId
) -> list[ProjectDocument]:
    """Retrieve all active project documents with their names, IDs, and full text in one call."""
    return await _read_project_documents(
        organization_id, project_id, tool_name="get_all_project_documents"
    )


@mcp.tool()
async def get_project_documents_to_directory(
    organization_id: _AhId,
    project_id: _AhId,
    output_directory: Annotated[str, Field(min_length=1, description="Local server directory")],
) -> list[str]:
    """Save all active project documents under their original filenames and return the paths.

    Create the directory if needed. Existing files and duplicate filenames cause an error.
    """

    async def _run() -> list[str]:
        documents = await _fetch_project_documents(organization_id, project_id)
        directory = Path(output_directory)
        for document in documents:
            name = document.name
            if Path(name).name != name or name in {"", ".", ".."} or "\\" in name or "\x00" in name:
                raise RuntimeError("A project document has an invalid filename.")

        directory.mkdir(parents=True, exist_ok=True)
        paths: list[str] = []
        with ExitStack() as rollback:
            for document in documents:
                path = directory / document.name
                try:
                    stream = path.open("x", encoding="utf-8", newline="")
                except FileExistsError:
                    raise RuntimeError(
                        "A document filename already exists in the output directory."
                    ) from None
                with stream:
                    rollback.callback(path.unlink, missing_ok=True)
                    stream.write(document.data)
                paths.append(str(path))
            rollback.pop_all()
        return paths

    return await _run_tool(
        _run,
        tool_name="get_project_documents_to_directory",
        safe_args={"organization_id": organization_id, "project_id": project_id},
    )


@mcp.tool()
async def get_project_document(
    organization_id: _AhId,
    project_id: _AhId,
    document_ids: Annotated[list[_AhId], Field(min_length=1)],
) -> list[str]:
    """Return the text of each requested project document in the order of document_ids."""

    async def fetch_documents(client: AuthenticatedApiClient) -> list[str]:
        api = ProjectDocumentsApi(client)
        texts = []
        for document_id in document_ids:
            document = await api.get_document_organizations_organization_id_projects_project_id_documents_document_id_get(  # noqa: E501
                organization_id=organization_id, project_id=project_id, document_id=document_id
            )
            texts.append(document.data)
        return texts

    async def _run() -> list[str]:
        _assert_org_allowed(organization_id)
        _assert_project_allowed(project_id)
        return await _with_api_client(fetch_documents)

    return await _run_tool(
        _run,
        tool_name="get_project_document",
        safe_args={
            "organization_id": organization_id,
            "project_id": project_id,
            "document_count": len(document_ids),
        },
    )


@mcp.tool()
async def get_versions(
    organization_id: _AhId,
    project_id: _AhId,
    filter_id: Annotated[
        _AhId | None,
        Field(description="Filter to only the given version ID"),
    ] = None,
    details: Annotated[
        bool,
        Field(description="Return full organization information in a details field"),
    ] = False,
    latest_only: Annotated[
        bool,
        Field(description="Filter to the latest version of the project"),
    ] = False,
) -> list[VersionLookupItem]:
    """List AuditHub versions for a project."""

    async def _run() -> list[VersionLookupItem]:
        _assert_org_allowed(organization_id)
        _assert_project_allowed(project_id)

        latest_version = await _with_api_client(
            lambda client: VersionsApi(
                client
            ).get_latest_version_organizations_organization_id_projects_project_id_versions_latest_get(  # noqa: E501
                organization_id=organization_id,
                project_id=project_id,
            )
        )
        latest_version_model = Version.model_validate(latest_version)
        latest_version_id = latest_version_model.id
        if latest_only:
            if filter_id is not None and filter_id != latest_version_id:
                return []
            return [
                VersionLookupItem.model_construct(
                    id=latest_version_model.id,
                    name=latest_version_model.name,
                    sort_key=_normalize_sort_key(latest_version_model.name),
                    latest=True,
                    details=latest_version_model if details else None,
                )
            ]

        versions = await _with_api_client(
            lambda client: VersionsApi(
                client
            ).get_versions_organizations_organization_id_projects_project_id_versions_get(
                organization_id=organization_id,
                project_id=project_id,
            )
        )
        version_list = _version_ta.validate_python(versions)
        if filter_id is not None:
            version_list = [version for version in version_list if version.id == filter_id]
        version_list = sorted(
            version_list, key=lambda version: (_normalize_sort_key(version.name), version.id)
        )
        latest_version_id_set = latest_version_id
        return [
            VersionLookupItem.model_construct(
                id=version.id,
                name=version.name,
                sort_key=_normalize_sort_key(version.name),
                latest=version.id == latest_version_id_set,
                details=version if details else None,
            )
            for version in version_list
        ]

    return await _run_tool(
        _run,
        tool_name="get_versions",
        safe_args={
            "organization_id": organization_id,
            "project_id": project_id,
            "filter_id": filter_id,
            "latest_only": latest_only,
        },
    )


@mcp.tool()
async def get_tasks(
    organization_id: _AhId,
    project_id: _AhId,
) -> list[Task]:
    """Get all tasks for one AuditHub project."""

    async def _run() -> list[Task]:
        return await _fetch_tasks(organization_id, project_id)

    return await _run_tool(
        _run,
        tool_name="get_tasks",
        safe_args={"organization_id": organization_id, "project_id": project_id},
    )


async def _fetch_tasks(organization_id: _AhId, project_id: _AhId) -> list[Task]:
    """Fetch every page of tasks for one allowed project."""
    _assert_org_allowed(organization_id)
    _assert_project_allowed(project_id)

    tasks: list[Task] = []
    offset = 0
    while True:

        async def _fetch_page(
            client: AuthenticatedApiClient, page_offset: int = offset
        ) -> list[Task]:
            return await TasksApi(client).get_tasks_organizations_organization_id_tasks_get(
                organization_id=organization_id,
                project_id=project_id,
                offset=page_offset,
                limit=_TASKS_PAGE_SIZE,
                order_by="task_id ASC",
            )

        page = await _with_api_client(_fetch_page)
        validated_page = _task_list_ta.validate_python(page)
        tasks.extend(_sanitize_task(task) for task in validated_page)
        if len(validated_page) < _TASKS_PAGE_SIZE:
            break
        offset += len(validated_page)
    return tasks


@mcp.tool()
async def get_task_info(organization_id: _AhId, task_id: _AhId) -> Task:
    """Get status and details for an AuditHub task."""

    async def _run() -> Task:
        _assert_org_allowed(organization_id)
        task = await _with_api_client(
            lambda client: TasksApi(
                client
            ).get_info_organizations_organization_id_tasks_task_id_get(  # noqa: E501
                organization_id=organization_id,
                task_id=task_id,
            )
        )
        return _sanitize_task(Task.model_validate(task))

    return await _run_tool(
        _run,
        tool_name="get_task_info",
        safe_args={"organization_id": organization_id, "task_id": task_id},
    )


@mcp.tool()
async def wait_for_task_completion(
    organization_id: _AhId,
    task_id: _AhId,
    timeout: Annotated[
        float | None,
        Field(
            gt=0,
            description=(
                "Maximum number of seconds to wait before stopping polling. "
                "Set this slightly below the client's tool call timeout and repeat the call "
                "if the task is still pending."
            ),
        ),
    ] = None,
) -> WaitForTaskCompletionResult:
    """Poll an AuditHub task until it has no pending steps left or a timeout is reached, then
    return its current task info.

    This tool can be called repeatedly until the task is complete."""

    async def _wait_for_audithub_task_completion() -> WaitForTaskCompletionResult:
        _assert_org_allowed(organization_id)
        deadline = None if timeout is None else time.monotonic() + timeout
        latest_task: Task | None = None
        while True:
            # Stop immediately once the deadline has passed and return the latest snapshot.
            now = time.monotonic()
            if deadline is not None and now >= deadline:
                if latest_task is None:
                    task = await _with_api_client(
                        lambda client: TasksApi(
                            client
                        ).get_info_organizations_organization_id_tasks_task_id_get(  # noqa: E501
                            organization_id=organization_id,
                            task_id=task_id,
                        )
                    )
                    latest_task = _sanitize_task(Task.model_validate(task))
                return WaitForTaskCompletionResult(task=latest_task, is_completed=False)

            # Fetch the current task state before deciding whether to keep polling.
            task = await _with_api_client(
                lambda client: TasksApi(
                    client
                ).get_info_organizations_organization_id_tasks_task_id_get(  # noqa: E501
                    organization_id=organization_id,
                    task_id=task_id,
                )
            )
            now = time.monotonic()
            validated_task = _sanitize_task(Task.model_validate(task))
            latest_task = validated_task

            # The task is finished, so return the final snapshot immediately.
            if not _task_has_pending_steps(validated_task):
                return WaitForTaskCompletionResult(task=validated_task, is_completed=True)

            # No timeout means a plain polling loop with the configured interval.
            if deadline is None:
                await asyncio.sleep(_TASK_COMPLETION_POLL_INTERVAL_SECONDS)
                continue

            # Sleep only for the remaining time so short timeouts stay precise.
            remaining = deadline - now
            if remaining <= 0:
                return WaitForTaskCompletionResult(task=validated_task, is_completed=False)
            await asyncio.sleep(min(_TASK_COMPLETION_POLL_INTERVAL_SECONDS, remaining))

    return await _run_tool(
        _wait_for_audithub_task_completion,
        tool_name=_WAIT_FOR_TASK_COMPLETION_TOOL_NAME,
        safe_args={"organization_id": organization_id, "task_id": task_id, "timeout": timeout},
    )


@mcp.tool()
async def get_task_artifacts(organization_id: _AhId, task_id: _AhId) -> list[TaskArtifact]:
    """List metadata of all artifacts produced by an AuditHub task."""

    async def _run() -> list[TaskArtifact]:
        _assert_org_allowed(organization_id)
        task = await _with_api_client(
            lambda client: TasksApi(
                client
            ).get_info_organizations_organization_id_tasks_task_id_get(  # noqa: E501
                organization_id=organization_id,
                task_id=task_id,
            )
        )
        return _task_artifacts(Task.model_validate(task))

    return await _run_tool(
        _run,
        tool_name="get_task_artifacts",
        safe_args={"organization_id": organization_id, "task_id": task_id},
    )


@mcp.tool()
async def get_task_artifact(
    organization_id: _AhId,
    task_id: _AhId,
    artifact_id: _ArtifactId,
    max_bytes: _MaxBytes | None = _DEFAULT_ARTIFACT_MAX_BYTES,
) -> TaskArtifactContent:
    """Download the artifact blob of an AuditHub task as base64-encoded content."""

    async def _run() -> TaskArtifactContent:
        _assert_org_allowed(organization_id)
        response = await _with_api_client(
            lambda client: TasksApi(
                client
            ).get_artifact_organizations_organization_id_tasks_task_id_artifacts_artifact_id_get_with_http_info(  # noqa: E501
                organization_id=organization_id,
                task_id=task_id,
                artifact_id=artifact_id,
            )
        )
        raw_data = response.raw_data
        if max_bytes is not None and len(raw_data) > max_bytes:
            raise RuntimeError(
                f"Artifact content is {len(raw_data)} bytes, exceeding max_bytes={max_bytes}."
            )
        return TaskArtifactContent(
            artifact_id=artifact_id,
            content_length=len(raw_data),
            content_base64=base64.b64encode(raw_data).decode("ascii"),
            content_type=_response_header(response.headers, "content-type"),
        )

    return await _run_tool(
        _run,
        tool_name="get_task_artifact",
        safe_args={
            "organization_id": organization_id,
            "task_id": task_id,
            "max_bytes": max_bytes,
        },
    )


@mcp.tool()
async def get_task_logs(
    organization_id: _AhId,
    task_id: _AhId,
    step_codes: Annotated[
        list[str],
        Field(
            min_length=1,
            description=(
                "List of task step codes to fetch logs for. Each step code is paired "
                "with the output path at the same index."
            ),
        ),
    ],
    output_paths: Annotated[
        list[str],
        Field(
            min_length=1,
            description=(
                "List of local absolute output file paths to write the logs to. The number of "
                "output paths must match the number of step codes so each log is "
                "written to a separate file."
            ),
        ),
    ],
) -> TaskLogsWriteResult:
    """Get logs for one or more AuditHub task steps and write each to a file.

    Findings can be parsed from the logs with the parse_findings_from_task_log tool.
    """

    async def _run() -> TaskLogsWriteResult:
        _assert_org_allowed(organization_id)
        if len(step_codes) != len(output_paths):
            raise ValueError("step_codes and output_paths must have the same length.")

        total_logs = 0
        for step_code, output_file_path in zip(step_codes, output_paths, strict=True):

            async def _fetch_logs(client: object, step_code: str = step_code) -> object:
                return await TasksApi(
                    client
                ).get_output_organizations_organization_id_tasks_task_id_step_code_output_get(  # noqa: E501
                    organization_id=organization_id,
                    task_id=task_id,
                    step_code=step_code,
                )

            logs = await _with_api_client(_fetch_logs)
            validated_logs = _str_list_ta.validate_python(logs)
            _write_output_file(
                output_file_path,
                "\n".join(validated_logs) + ("\n" if validated_logs else ""),
            )
            total_logs += len(validated_logs)

        return TaskLogsWriteResult(num_logs=total_logs)

    return await _run_tool(
        _run,
        tool_name="get_task_logs",
        safe_args={"organization_id": organization_id, "task_id": task_id},
    )


@mcp.tool()
async def parse_findings_from_task_log(
    log_file_paths: Annotated[
        list[str],
        Field(
            min_length=1,
            description="Absolute paths to one or more task log files to parse.",
        ),
    ],
    output_file_path: Annotated[
        str,
        Field(min_length=1, description="Absolute path to write the JSON summary to."),
    ],
) -> FindingsParseResult:
    """Parse findings from one or more task log files (as retrieved with get_task_logs)
    and write a JSON summary.
    """

    async def _run() -> FindingsParseResult:
        log_entries: list[tuple[str, str]] = []
        for log_file_path in log_file_paths:
            log_path = Path(log_file_path)
            try:
                log_contents = log_path.read_text(encoding="utf-8")
            except OSError as exc:
                raise RuntimeError(f"Failed to read log file {log_path!s}: {exc}") from None
            log_entries.append((log_file_path, log_contents))

        parsed = parse_fio_logs.parse_logs(log_entries)
        payload = asdict(parsed)
        _write_output_file(
            output_file_path,
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
        return FindingsParseResult(
            num_findings=parsed.num_findings,
            num_findings_by_log_file_path=parsed.num_findings_by_log_file_path,
        )

    return await _run_tool(_run, tool_name="parse_findings_from_task_log")


@mcp.tool()
async def get_task_findings(
    organization_id: _AhId,
    task_id: _AhId,
    output_file_path: Annotated[str, Field(min_length=1)],
) -> FindingsParseResult:
    """Get raw findings data produced by an AuditHub task execution.

    This data is large and should not be read directly."""

    async def _run() -> FindingsParseResult:
        _assert_org_allowed(organization_id)
        validated_findings = await _fetch_task_findings(organization_id, task_id)
        _write_output_file(
            output_file_path,
            json.dumps(
                {"findings": [finding.model_dump(mode="json") for finding in validated_findings]},
                indent=2,
                sort_keys=True,
            )
            + "\n",
        )
        return FindingsParseResult(
            num_findings=len(validated_findings),
            num_findings_by_log_file_path={},
        )

    return await _run_tool(
        _run,
        tool_name="get_task_findings",
        safe_args={"organization_id": organization_id, "task_id": task_id},
    )


async def _fetch_task_findings(organization_id: _AhId, task_id: _AhId) -> list[FIOData]:
    """Fetch and validate the findings for one task."""
    findings = await _with_api_client(
        lambda client: TasksApi(
            client
        ).get_task_findings_organizations_organization_id_tasks_task_id_findings_get(  # noqa: E501
            organization_id=organization_id,
            task_id=task_id,
        )
    )
    return _fio_data_ta.validate_python(findings)


@mcp.tool()
async def get_all_task_findings(
    organization_id: _AhId,
    project_id: _AhId,
) -> AllTaskFindingsResult:
    """Return findings for every task in one AuditHub project, grouped by task ID."""

    async def _run() -> AllTaskFindingsResult:
        tasks = await _fetch_tasks(organization_id, project_id)
        task_results: list[TaskFindings] = []
        counts: dict[int, int] = {}
        for task in tasks:
            findings = await _fetch_task_findings(organization_id, task.id)
            counts[task.id] = len(findings)
            task_results.append(TaskFindings(task_id=task.id, findings=findings))
        return AllTaskFindingsResult(
            tasks=task_results,
            num_tasks=len(tasks),
            num_findings=sum(counts.values()),
            num_findings_by_task_id=counts,
        )

    return await _run_tool(
        _run,
        tool_name="get_all_task_findings",
        safe_args={"organization_id": organization_id, "project_id": project_id},
    )


@mcp.tool()
async def get_version_comments(
    organization_id: _AhId,
    project_id: _AhId,
    version_id: _AhId,
    limit: Annotated[int, Field(ge=0)] | None = 200,
    offset: Annotated[int, Field(ge=0)] | None = 0,
) -> list[Comment]:
    """Get comments for a specific project version. Use this only to aggregate comments
    at the version level, if you are looking for a specific thread id use
    get_thread_comments instead.

    This can return large objects, prefer pagination to avoid truncation by MCP."""

    async def _run() -> list[Comment]:
        _build_pagination_params(limit, offset)
        _assert_org_allowed(organization_id)
        _assert_project_allowed(project_id)
        comments = await _with_api_client(
            lambda client: VersionsApi(
                client
            ).get_version_comments_organizations_organization_id_projects_project_id_versions_version_id_comments_get(  # noqa: E501
                organization_id=organization_id,
                project_id=project_id,
                version_id=version_id,
                limit=limit,
                offset=offset,
            )
        )
        return _comment_ta.validate_python(comments)

    return await _run_tool(
        _run,
        tool_name="get_version_comments",
        safe_args={
            "organization_id": organization_id,
            "project_id": project_id,
            "version_id": version_id,
            "limit": limit,
            "offset": offset,
        },
    )


@mcp.tool()
async def get_version_comment_threads(
    organization_id: _AhId,
    project_id: _AhId,
    version_id: _AhId,
    limit: Annotated[int, Field(ge=0)] | None = 200,
    offset: Annotated[int, Field(ge=0)] | None = 0,
) -> list[Thread]:
    """Get comment threads for a specific project version."""

    async def _run() -> list[Thread]:
        _build_pagination_params(limit, offset)
        _assert_org_allowed(organization_id)
        _assert_project_allowed(project_id)
        threads = await _with_api_client(
            lambda client: VersionsApi(
                client
            ).get_version_comment_threads_organizations_organization_id_projects_project_id_versions_version_id_comment_threads_get(  # noqa: E501
                organization_id=organization_id,
                project_id=project_id,
                version_id=version_id,
            )
        )
        return _slice_paginated(_thread_ta.validate_python(threads), limit, offset)

    return await _run_tool(
        _run,
        tool_name="get_version_comment_threads",
        safe_args={
            "organization_id": organization_id,
            "project_id": project_id,
            "version_id": version_id,
            "limit": limit,
            "offset": offset,
        },
    )


@mcp.tool()
async def get_thread_comments(
    organization_id: _AhId,
    project_id: _AhId,
    version_id: _AhId,
    thread_id: _AhId,
    limit: Annotated[int, Field(ge=0)] | None = 200,
    offset: Annotated[int, Field(ge=0)] | None = 0,
) -> list[Comment]:
    """Get comments for a specific thread within a project version.
    This can return large objects, prefer pagination to avoid truncation by MCP."""

    async def _run() -> list[Comment]:
        _build_pagination_params(limit, offset)
        _assert_org_allowed(organization_id)
        _assert_project_allowed(project_id)
        comments = await _with_api_client(
            lambda client: VersionsApi(
                client
            ).get_version_comments_organizations_organization_id_projects_project_id_versions_version_id_comments_get(  # noqa: E501
                organization_id=organization_id,
                project_id=project_id,
                version_id=version_id,
                thread_id=thread_id,
                limit=limit,
                offset=offset,
            )
        )
        return _comment_ta.validate_python(comments)

    return await _run_tool(
        _run,
        tool_name="get_thread_comments",
        safe_args={
            "organization_id": organization_id,
            "project_id": project_id,
            "version_id": version_id,
            "thread_id": thread_id,
            "limit": limit,
            "offset": offset,
        },
    )


@mcp.tool()
async def get_project_issues(
    organization_id: _AhId,
    project_id: _AhId,
    limit: Annotated[int, Field(ge=0)] | None = 200,
    offset: Annotated[int, Field(ge=0)] | None = 0,
) -> list[IssueForList]:
    """Get all issues for an AuditHub project."""

    async def _run() -> list[IssueForList]:
        _build_pagination_params(limit, offset)
        _assert_org_allowed(organization_id)
        _assert_project_allowed(project_id)
        issues = await _with_api_client(
            lambda client: IssuesApi(
                client
            ).get_issues_organizations_organization_id_projects_project_id_issues_get(  # noqa: E501
                organization_id=organization_id,
                project_id=project_id,
            )
        )
        return _slice_paginated(_issue_list_ta.validate_python(issues), limit, offset)

    return await _run_tool(
        _run,
        tool_name="get_project_issues",
        safe_args={
            "organization_id": organization_id,
            "project_id": project_id,
            "limit": limit,
            "offset": offset,
        },
    )


@mcp.tool()
async def get_project_issue(
    organization_id: _AhId, project_id: _AhId, issue_id: _AhId
) -> IssueDetails:
    """Get a specific issue from an AuditHub project."""

    async def _run() -> IssueDetails:
        _assert_org_allowed(organization_id)
        _assert_project_allowed(project_id)
        issue = await _with_api_client(
            lambda client: IssuesApi(
                client
            ).get_issue_organizations_organization_id_projects_project_id_issues_issue_id_get(  # noqa: E501
                organization_id=organization_id,
                project_id=project_id,
                issue_id=issue_id,
            )
        )
        return IssueDetails.model_validate(issue)

    return await _run_tool(
        _run,
        tool_name="get_project_issue",
        safe_args={
            "organization_id": organization_id,
            "project_id": project_id,
            "issue_id": issue_id,
        },
    )


@mcp.tool()
async def get_project_comments(
    organization_id: _AhId,
    project_id: _AhId,
    limit: Annotated[int, Field(ge=0)] | None = 200,
    offset: Annotated[int, Field(ge=0)] | None = 0,
) -> list[Comment]:
    """Get all comments for an AuditHub project across all versions. Use this only to
    aggregate comments at the project level, if you are looking for a specific thread
    id use get_thread_comments instead.

    This can return large objects, prefer pagination to avoid truncation by MCP."""

    async def _run() -> list[Comment]:
        _build_pagination_params(limit, offset)
        _assert_org_allowed(organization_id)
        _assert_project_allowed(project_id)
        comments = await _with_api_client(
            lambda client: ProjectsApi(
                client
            ).get_project_comments_organizations_organization_id_projects_project_id_comments_get(  # noqa: E501
                organization_id=organization_id,
                project_id=project_id,
                limit=200 if limit is None else limit,
                offset=0 if offset is None else offset,
            )
        )
        return _comment_ta.validate_python(comments)

    return await _run_tool(
        _run,
        tool_name="get_project_comments",
        safe_args={
            "organization_id": organization_id,
            "project_id": project_id,
            "limit": limit,
            "offset": offset,
        },
    )


async def create_project(
    organization_id: _AhId,
    name: NonBlankText,
    src_path: Annotated[
        ProjectPath, Field(description="Source directory relative to the project root.")
    ] = ".",
    input_info: Annotated[
        ProjectSource | None,
        Field(description="Git repository (including GitHub) or ZIP archive source."),
    ] = None,
    archive: Annotated[
        NonBlankText | InlineZipArchive | None,
        Field(
            description="ZIP upload as a server-local file path or an object with content_base64."
        ),
    ] = None,
    temp_version_id: Annotated[
        TempVersionId | None,
        Field(description="Reuse a source staged in this organization with matching input_info."),
    ] = None,
    version_name: Annotated[
        NonBlankText | None,
        Field(description="Initial version name. AuditHub defaults to 'initial'."),
    ] = None,
    commit_hash: str | None = None,
    is_deployed: bool | None = None,
    project_root: ProjectPath = ".",
    env_vars: list[EnvVar] | None = None,
    dependencies: ProjectDependency | None = None,
    build_system: Literal["hardhat", "hardhat-ignition", "foundry"] | None = None,
    contents: list[Literal["circom", "solidity", "picus", "llzk"]] | None = None,
    include_path: ProjectPath | None = None,
    specs_path: ProjectPath | None = None,
    hints_path: ProjectPath | None = None,
    deployment_script_path: ProjectPath | None = None,
) -> IdAndMessageResponse:
    """Create a configured AuditHub project with an optional initial version and return its ID."""

    async def _run() -> IdAndMessageResponse:
        _assert_project_creation_enabled()
        _assert_org_writable(organization_id)
        source = input_info or ProjectArchiveSource()
        if archive is not None and (source.url is not None or temp_version_id is not None):
            raise RuntimeError("A ZIP upload cannot be combined with a URL or a staged version.")
        if temp_version_id is not None and (commit_hash is not None or is_deployed is not None):
            raise RuntimeError("Set commit_hash and is_deployed when staging the source.")
        needs_staging = temp_version_id is None and (archive is not None or source.url is not None)
        if (
            temp_version_id is None
            and not needs_staging
            and any(value is not None for value in (version_name, commit_hash, is_deployed))
        ):
            raise RuntimeError("Initial version settings require a source or a staged version.")

        fields = {
            "name": name,
            "project_root": project_root,
            "src_path": src_path,
            "input_info": InputInfo(actual_instance=source),
            "env_vars": env_vars,
            "dependencies": dependencies,
            "build_system": build_system,
            "contents": contents,
            "include_path": include_path,
            "specs_path": specs_path,
            "hints_path": hints_path,
            "deployment_script_path": deployment_script_path,
        }
        project = ProjectInfo.model_validate({k: v for k, v in fields.items() if v is not None})

        async def _create(client: AuthenticatedApiClient) -> IdAndMessageResponse:
            staged_id = temp_version_id
            if needs_staging:
                staged_id = await versions.stage_project_sources(
                    client,
                    organization_id=organization_id,
                    source=source,
                    archive=archive,
                    version_name=version_name,
                    commit_hash=commit_hash,
                    is_deployed=is_deployed,
                )
            try:
                created = await ProjectsApi(
                    client
                ).post_project_organizations_organization_id_projects_post(
                    organization_id=organization_id,
                    project_info=project,
                    temp_version_id=staged_id,
                    version_name=version_name,
                )
                return IdAndMessageResponse.model_validate(created)
            except Exception as exc:
                if not needs_staging:
                    raise
                raise RuntimeError(
                    f"{_safe_exception_message(exc)} Sources were staged as "
                    f"temp_version_id={staged_id}. "
                    "Check whether the project was created before retrying with that ID."
                ) from None

        return await _with_api_client(_create)

    return await _run_tool(
        _run, tool_name="create_project", safe_args={"organization_id": organization_id}
    )


async def run_scout_task(
    organization_id: _AhId,
    project_id: _AhId,
    version_id: _AhId,
    budget: Annotated[
        NonBlankText, Field(description="AuditHub budget class for this Scout review.")
    ],
    name: NonBlankText | None = None,
    input_limit: Annotated[
        list[SourcePath] | None,
        Field(description="Source files to review, relative to the version root."),
    ] = None,
) -> TaskCreation:
    """Start a Scout source review on an approved project version and return its task ID."""

    async def _submit(client: AuthenticatedApiClient) -> TaskCreation:
        request = client.param_serialize(
            method="POST",
            resource_path=(
                "/organizations/{organization_id}/projects/{project_id}"
                "/versions/{version_id}/tools/agent"
            ),
            path_params={
                "organization_id": organization_id,
                "project_id": project_id,
                "version_id": version_id,
            },
            header_params={"Accept": "application/json", "Content-Type": "application/json"},
            body={
                "budget": budget,
                "name": name,
                "parameters": {"input_limit": input_limit, "generate_pocs": False},
            },
            auth_settings=["OpenIdConnect"],
        )
        response = await client.call_api(*request)
        await response.read()
        created = client.response_deserialize(
            response_data=response, response_types_map={"200": "TaskCreation"}
        )
        return TaskCreation.model_validate(created.data)

    async def _run() -> TaskCreation:
        _assert_task_runs_enabled()
        _assert_org_writable(organization_id)
        _assert_project_allowed(project_id)
        return await _with_api_client(_submit)

    return await _run_tool(
        _run,
        tool_name="run_scout_task",
        safe_args={
            "organization_id": organization_id,
            "project_id": project_id,
            "version_id": version_id,
        },
    )


def _build_sdk_orca_spec(reference: OrCaSpecReference) -> SdkOrCaSpecReference:
    """Convert a local OrCa spec reference to the generated SDK union wrapper."""
    sdk_reference: _SdkOrCaSpecActual
    if isinstance(reference, OrCaVersionSpecReference):
        sdk_reference = VSpecFromVersion(relative_path=reference.relative_path)
    elif isinstance(reference, OrCaStandardLibrarySpecReference):
        sdk_reference = VSpecFromStandardLibrary(
            category=reference.category,
            name=reference.name,
            library_version=reference.library_version,
        )
    elif isinstance(reference, OrCaOrganizationLibrarySpecReference):
        sdk_reference = VSpecFromOrganizationLibrary(id=reference.id)
    elif isinstance(reference, OrCaAdHocSpecReference):
        sdk_reference = VSpecAdHoc(
            filename=reference.filename,
            contents=reference.contents,
            encoding=reference.encoding,
        )
    else:
        raise TypeError("Unsupported OrCa spec reference type.")
    return SdkOrCaSpecReference(actual_instance=sdk_reference)


def _build_sdk_orca_hint(reference: OrCaHintReference) -> SdkOrCaHintReference:
    """Convert a local OrCa hint reference to the generated SDK union wrapper."""
    sdk_reference: _SdkOrCaHintActual
    if isinstance(reference, OrCaVersionHintReference):
        sdk_reference = HintFromVersion(relative_path=reference.relative_path)
    elif isinstance(reference, OrCaStandardLibraryHintReference):
        sdk_reference = HintFromStandardLibrary(
            category=reference.category,
            name=reference.name,
            library_version=reference.library_version,
        )
    elif isinstance(reference, OrCaOrganizationLibraryHintReference):
        sdk_reference = HintFromOrganizationLibrary(id=reference.id)
    elif isinstance(reference, OrCaAdHocHintReference):
        sdk_reference = HintAdHoc(
            filename=reference.filename,
            contents=reference.contents,
            encoding=reference.encoding,
        )
    else:
        raise TypeError("Unsupported OrCa hint reference type.")
    return SdkOrCaHintReference(actual_instance=sdk_reference)


def _build_sdk_orca_parameters(parameters: OrCaParametersInput) -> OrCaParameters:
    """Convert local OrCa parameters to generated SDK parameters."""
    fuzzing_blacklist = (
        None
        if parameters.fuzzing_blacklist is None
        else [
            FuzzingBlacklistEntry(contract=entry.contract, function=entry.function)
            for entry in parameters.fuzzing_blacklist
        ]
    )
    return OrCaParameters(
        disable_user_proxies=parameters.disable_user_proxies,
        fuzz_pure=parameters.fuzz_pure,
        fuzz_targets=parameters.fuzz_targets,
        fuzzing_blacklist=fuzzing_blacklist,
        language=parameters.language,
        timeout=parameters.timeout,
        fork_network=parameters.fork_network,
        fork_block_number=parameters.fork_block_number,
    )


def _build_sdk_orca_input(task_input: OrCaTaskInput) -> OrCaInput:
    """Convert local OrCa task input to the generated SDK input model."""
    hints_override = (
        None
        if task_input.hints_override is None
        else [_build_sdk_orca_hint(reference) for reference in task_input.hints_override]
    )
    return OrCaInput(
        specs_override=[_build_sdk_orca_spec(reference) for reference in task_input.specs_override],
        hints_override=hints_override,
        deployment_script_path_override=task_input.deployment_script_path_override,
        on_chain=task_input.on_chain,
        deployment_info_file=task_input.deployment_info_file,
        auxiliary_deployment_script=task_input.auxiliary_deployment_script,
        name=task_input.name,
        parameters=_build_sdk_orca_parameters(task_input.parameters),
    )


async def run_orca_task(
    organization_id: _AhId,
    project_id: _AhId,
    version_id: _AhId,
    task_input: OrCaTaskInput,
) -> TaskCreation:
    """Run an OrCa task for a specific AuditHub project version."""

    async def _run() -> TaskCreation:
        _assert_task_runs_enabled()
        _assert_org_allowed(organization_id)
        _assert_project_allowed(project_id)
        created_task = await _with_api_client(
            lambda client: ToolsApi(
                client
            ).post_tool_orca_organizations_organization_id_projects_project_id_versions_version_id_tools_orca_post(  # noqa: E501
                organization_id=organization_id,
                project_id=project_id,
                version_id=version_id,
                or_ca_input=_build_sdk_orca_input(task_input),
            )
        )
        return _orca_task_creation_ta.validate_python(created_task)

    return await _run_tool(
        _run,
        tool_name=_RUN_ORCA_TASK_TOOL_NAME,
        safe_args={
            "organization_id": organization_id,
            "project_id": project_id,
            "version_id": version_id,
        },
    )


async def run_defi_vanguard_task(
    organization_id: _AhId,
    project_id: _AhId,
    version_id: _AhId,
    detectors: list[DefiVanguardV2DetectorSelectionInput],
    name: str | None = None,
    input_limit: list[str] | None = None,
    cross_version_triage: bool = False,
    solc: str | None = None,
    ignore_build_system: bool = False,
) -> TaskCreation:
    """Run a DeFi Vanguard task for a specific AuditHub project version."""

    async def _run() -> TaskCreation:
        _assert_task_runs_enabled()
        _assert_org_allowed(organization_id)
        _assert_project_allowed(project_id)
        task_input = DefiVanguardV2TaskInput(
            organization_id=organization_id,
            project_id=project_id,
            version_id=version_id,
            detectors=detectors,
            name=name,
            input_limit=input_limit,
            cross_version_triage=cross_version_triage,
            solc=solc,
            ignore_build_system=ignore_build_system,
        )
        sdk_input = await vanguard.build_vanguard_v2_input(
            organization_id,
            task_input,
            fetch_configuration=lambda: _with_api_client(
                lambda client: ConfigurationApi(client).get_configuration_configuration_get()
            ),
            fetch_custom_detectors=lambda org_id: _with_api_client(
                lambda client: CustomDetectorsOrgLibApi(
                    client
                ).get_custom_detectors_organizations_organization_id_custom_detectors_get(  # noqa: E501
                    organization_id=org_id
                )
            ),
            fetch_custom_detectors_library=lambda: _with_api_client(
                lambda client: CustomDetectorsStdLibApi(
                    client
                ).get_custom_detectors_library_custom_detectors_library_get()
            ),
        )
        created_task = await _with_api_client(
            lambda client: ToolsApi(
                client
            ).post_tool_vanguard_v2_organizations_organization_id_projects_project_id_versions_version_id_tools_vanguard_v2_post(  # noqa: E501
                organization_id=organization_id,
                project_id=project_id,
                version_id=version_id,
                defi_vanguard_v2_input=sdk_input,
            )
        )
        return _orca_task_creation_ta.validate_python(created_task)

    return await _run_tool(
        _run,
        tool_name=_RUN_DEFI_VANGUARD_TASK_TOOL_NAME,
        safe_args={
            "organization_id": organization_id,
            "project_id": project_id,
            "version_id": version_id,
        },
    )


async def _resolve_draft_issue_types(
    client: AuthenticatedApiClient,
    organization_id: _AhId,
    references: list[IssueTypeReference],
) -> list[int]:
    """Resolve names to organization type IDs, creating missing types once per call."""
    types_by_name: dict[str, int] = {}
    if any(isinstance(reference, str) for reference in references):
        existing_types = await IssueTypesApi(
            client
        ).get_organization_issue_types_organizations_organization_id_issue_types_get(
            organization_id=organization_id
        )
        types_by_name = {
            issue_type.caption: issue_type.id
            for issue_type in _issue_types_ta.validate_python(existing_types)
        }

    resolved: list[int] = []
    for reference in references:
        if isinstance(reference, int):
            resolved.append(reference)
            continue
        if reference not in types_by_name:
            result = await IssueTypesApi(
                client
            ).post_issue_type_organizations_organization_id_issue_types_post(
                organization_id=organization_id,
                issue_type_info=IssueTypeInfo(caption=reference),
            )
            types_by_name[reference] = IdAndMessageResponse.model_validate(result).id
        resolved.append(types_by_name[reference])
    return resolved


async def create_draft_issue(
    organization_id: _AhId,
    project_id: _AhId,
    issue_input: DraftIssueInput,
) -> IdAndMessageResponse:
    """Create an internal draft issue. Cannot share, publish, or change issue status.

    Use classification IDs from AuditHub configuration. Issue types also accept
    names; missing names are created in the organization before the draft.
    Creation is not idempotent; check project issues before retrying an ambiguous
    failure. Newly created types remain if subsequent draft creation fails.
    """

    async def _run() -> IdAndMessageResponse:
        if not _draft_issue_creation_enabled:
            raise RuntimeError(
                "Draft issue creation is disabled. Enable --enable-draft-issue-creation "
                "or capabilities.draft_issue_creation."
            )
        _assert_org_allowed(organization_id)
        _assert_project_allowed(project_id)
        # This endpoint creates auditor-only drafts. Never call a workflow,
        # visibility, update, or GitHub export endpoint from this tool.
        payload = IssueInfoBaseComplete.model_validate({**issue_input.model_dump(), "type": []})

        async def _create(client: AuthenticatedApiClient) -> IdAndMessageResponse:
            payload.type = await _resolve_draft_issue_types(
                client, organization_id, issue_input.type
            )
            result = await IssuesApi(
                client
            ).post_issue_organizations_organization_id_projects_project_id_issues_post(
                organization_id=organization_id,
                project_id=project_id,
                issue_info_base_complete=payload,
            )
            return IdAndMessageResponse.model_validate(result)

        return await _with_api_client(_create)

    return await _run_tool(
        _run,
        tool_name="create_draft_issue",
        safe_args={"organization_id": organization_id, "project_id": project_id},
    )


async def create_version_from_url(
    organization_id: _AhId,
    project_id: _AhId,
    version_input: VersionFromUrlInput,
) -> VersionCreation:
    """Create an AuditHub project version from a git repository or archive URL."""

    async def _run() -> VersionCreation:
        _assert_version_creation_enabled()
        _assert_org_allowed(organization_id)
        _assert_project_allowed(project_id)
        created_version = await _with_api_client(
            lambda client: VersionsApi(
                client
            ).post_version_with_url_organizations_organization_id_projects_project_id_versions_url_post(  # noqa: E501
                organization_id=organization_id,
                project_id=project_id,
                name=version_input.name,
                input_type=version_input.input_type,
                url=version_input.url,
                commit_hash=version_input.commit_hash,
                is_deployed=version_input.is_deployed,
                revision=version_input.revision,
                includes_submodules=version_input.includes_submodules,
            )
        )
        return _version_creation_ta.validate_python(created_version)

    return await _run_tool(
        _run,
        tool_name=_CREATE_VERSION_FROM_URL_TOOL_NAME,
        safe_args={"organization_id": organization_id, "project_id": project_id},
    )


async def create_version_from_file(
    organization_id: _AhId,
    project_id: _AhId,
    version_input: VersionFromFileInput,
) -> VersionCreation:
    """Create an AuditHub project version by uploading a .zip file of the project source code."""

    async def _run() -> VersionCreation:
        _assert_version_creation_enabled()
        _assert_org_allowed(organization_id)
        _assert_project_allowed(project_id)
        created_version = await _with_api_client(
            lambda client: _create_version_from_archive_with_client(
                client,
                organization_id=organization_id,
                project_id=project_id,
                version_input=version_input,
            )
        )
        return _version_creation_ta.validate_python(created_version)

    return await _run_tool(
        _run,
        tool_name=_CREATE_VERSION_FROM_FILE_TOOL_NAME,
        safe_args={"organization_id": organization_id, "project_id": project_id},
    )


async def _create_version_from_archive_with_client(
    client: AuthenticatedApiClient,
    *,
    organization_id: int,
    project_id: int,
    version_input: VersionFromFileInput,
) -> VersionCreation:
    """Create a version by sending the .zip archive as multipart upload data."""
    response_data = await versions.upload_version_archive(
        client,
        organization_id=organization_id,
        project_id=project_id,
        archive=version_input.archive,
        name=version_input.name,
        commit_hash=version_input.commit_hash,
        is_deployed=version_input.is_deployed,
    )
    created_version = client.response_deserialize(
        response_data=response_data,
        response_types_map={"200": "IdAndMessageResponse"},
    ).data
    return _version_creation_ta.validate_python(created_version.model_dump())


def _read_custom_detector_contents(file_path: str) -> str:
    """Read a custom detector file from disk as UTF-8 text."""
    detector_path = Path(file_path)
    try:
        return detector_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise RuntimeError(f"Failed to read custom detector file {detector_path}: {exc}") from None


def _resolve_custom_detector_contents(
    contents: str | None,
    file_path: str | None,
) -> str:
    """Return custom detector source text from inline contents or a local file."""
    if contents is not None:
        return contents
    if file_path is None:
        raise RuntimeError("contents or file_path is required")
    return _read_custom_detector_contents(file_path)


async def _get_custom_detector_with_client(
    client: AuthenticatedApiClient,
    *,
    organization_id: int,
    custom_detector_id: int,
) -> CustomDetector:
    """Fetch a custom detector by ID from an organization."""
    return await CustomDetectorsOrgLibApi(
        client
    ).get_custom_detector_organizations_organization_id_custom_detectors_custom_detector_id_get(
        organization_id=organization_id,
        custom_detector_id=custom_detector_id,
    )


async def _upload_custom_detector_with_client(
    client: AuthenticatedApiClient,
    *,
    organization_id: int,
    contents: str | None,
    file_path: str | None,
    filename: str | None,
    update: int | None,
) -> CustomDetectorUploadResult:
    """Create or update an organization-level custom detector."""
    detector_contents = _resolve_custom_detector_contents(contents, file_path)
    if update is None:
        if filename is None:
            raise RuntimeError("filename is required when creating a custom detector")
        created_detector = await CustomDetectorsOrgLibApi(
            client
        ).post_custom_detector_organizations_organization_id_custom_detectors_post(
            organization_id=organization_id,
            custom_detector=CustomDetector(
                filename=filename,
                contents=detector_contents,
                encoding="plain",
            ),
        )
        return CustomDetectorUploadResult(
            id=created_detector.id,
            filename=filename,
            message=created_detector.message,
        )

    resolved_filename = filename
    if resolved_filename is None:
        existing_detector = await _get_custom_detector_with_client(
            client,
            organization_id=organization_id,
            custom_detector_id=update,
        )
        resolved_filename = existing_detector.filename

    updated_detector = await CustomDetectorsOrgLibApi(
        client
    ).put_custom_detector_organizations_organization_id_custom_detectors_custom_detector_id_put(
        organization_id=organization_id,
        custom_detector_id=update,
        custom_detector=CustomDetector(
            filename=resolved_filename,
            contents=detector_contents,
            encoding="plain",
        ),
    )
    return CustomDetectorUploadResult(
        id=update,
        filename=resolved_filename,
        message=updated_detector.message,
    )


@mcp.tool()
async def upload_custom_detector(
    organization_id: _AhId,
    contents: Annotated[
        str | None,
        Field(
            min_length=1,
            description=("Inline custom detector source text. Preferred for remote MCP clients."),
        ),
    ] = None,
    file_path: Annotated[
        str | None,
        Field(
            min_length=1,
            description=(
                "Absolute path to a local custom detector file for same-machine workflows. "
                "MUST follow the format documented in docs://vanguard/custom-detectors"
            ),
        ),
    ] = None,
    filename: Annotated[
        str | None,
        Field(
            min_length=1,
            description=(
                "Filename of this detector (not unique). Required when creating a new detector."
            ),
        ),
    ] = None,
    update: Annotated[
        _PositiveId | None,
        Field(description="Custom detector ID to update instead of creating a new detector."),
    ] = None,
) -> CustomDetectorUploadResult:
    """Upload or update an organization-level custom detector."""

    async def _run() -> CustomDetectorUploadResult:
        _assert_edit_custom_detectors_enabled()
        _assert_org_allowed(organization_id)
        if update is None and filename is None:
            raise RuntimeError("filename is required when update is not provided")
        uploaded_detector = await _with_api_client(
            lambda client: _upload_custom_detector_with_client(
                client,
                organization_id=organization_id,
                contents=contents,
                file_path=file_path,
                filename=filename,
                update=update,
            )
        )
        return uploaded_detector

    return await _run_tool(
        _run,
        tool_name="upload_custom_detector",
        safe_args={"organization_id": organization_id, "update": update},
    )


_RUN_ORCA_TASK_TOOL_NAME = "run_orca_task"
_RUN_DEFI_VANGUARD_TASK_TOOL_NAME = "run_defi_vanguard_task"
_CREATE_VERSION_FROM_FILE_TOOL_NAME = "create_version_from_file"
_CREATE_VERSION_FROM_URL_TOOL_NAME = "create_version_from_url"
_UPLOAD_CUSTOM_DETECTOR_TOOL_NAME = "upload_custom_detector"

_DRAFT_ISSUE_CREATION_TOOLS = (RegisteredTool("create_draft_issue", create_draft_issue),)
_PROJECT_CREATION_TOOLS = (RegisteredTool("create_project", create_project),)

_TASK_RUN_TOOLS = (
    RegisteredTool("run_scout_task", run_scout_task),
    RegisteredTool(_RUN_ORCA_TASK_TOOL_NAME, run_orca_task),
    RegisteredTool(_RUN_DEFI_VANGUARD_TASK_TOOL_NAME, run_defi_vanguard_task),
)
_VERSION_CREATION_TOOLS = (
    RegisteredTool(_CREATE_VERSION_FROM_FILE_TOOL_NAME, create_version_from_file),
    RegisteredTool(_CREATE_VERSION_FROM_URL_TOOL_NAME, create_version_from_url),
)
_CUSTOM_DETECTOR_UPLOAD_TOOLS = (
    RegisteredTool(_UPLOAD_CUSTOM_DETECTOR_TOOL_NAME, upload_custom_detector),
)


def main() -> None:
    """Entry point for the ``audithub-mcp`` console script."""
    global _allowed_org_ids, _writable_org_ids, _allowed_project_ids, _context

    parser = _build_arg_parser()
    args, _ = parser.parse_known_args()
    if args.shutdown_secret_file is not None and not args.local_http_server:
        parser.error("--shutdown-secret-file requires --local-http-server")
    try:
        if args.list_tools:
            _set_project_creation_enabled(True)
            _set_draft_issue_creation_enabled(True)
            _set_task_runs_enabled(True)
            _set_version_creation_enabled(True)
            _set_edit_custom_detectors_enabled(True)
            asyncio.run(_list_tools())
            return
        settings = _apply_cli_args_to_config(_load_settings_from_cli_args(args), args)
        validate_startup_config(settings)
    except RuntimeError as exc:
        sys.exit(str(exc))

    _allowed_org_ids = settings.allowed_org_ids
    _writable_org_ids = settings.writable_org_ids
    _allowed_project_ids = settings.allowed_project_ids
    _set_draft_issue_creation_enabled(settings.draft_issue_creation_enabled)
    _set_project_creation_enabled(settings.project_creation_enabled)
    _set_task_runs_enabled(settings.task_runs_enabled)
    _set_version_creation_enabled(settings.version_creation_enabled)
    _set_edit_custom_detectors_enabled(settings.edit_custom_detectors_enabled)
    _context = settings.context
    if args.local_http_server:
        if not args.local_http_port:
            parser.error("Port is required when server is run in http server mode")
        _run_local_http_server(
            port=args.local_http_port,
            shutdown_secret_file=args.shutdown_secret_file,
            parser=parser,
        )
    else:
        if json_logging_enabled():
            # Stdio reserves stdout for MCP protocol messages.
            configure_json_logging(sys.stderr)
        mcp.run()


if __name__ == "__main__":
    main()
