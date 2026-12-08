"""Task discovery and cross-task findings tests."""

from collections.abc import Awaitable, Callable, Iterator
from unittest.mock import AsyncMock, patch

import pytest
from audithub_sdk.api.tasks_api import TasksApi
from mcp.client import Client
from mcp.server.mcpserver.exceptions import ToolError

import audithub_mcp.server as server
from audithub_mcp.models import AllTaskFindingsResult, FIOData, Task

_TASK = {
    "id": 11,
    "created_by": "auditor",
    "tool_name": "analysis",
    "tool_version": "1.0",
    "version_id": 42,
    "status": "Finished",
    "created_at": "2026-03-26T12:00:00Z",
}
_FINDING = {
    "state_digest": 123,
    "analysis_result_id": "analysis-1",
    "is_filtered": False,
    "data": {"title": "Example"},
    "actions": [],
}


@pytest.fixture(autouse=True)
def allowed_ids() -> Iterator[None]:
    server._allowed_org_ids = frozenset({1})
    server._allowed_project_ids = frozenset({10})
    yield
    server._allowed_org_ids = frozenset()
    server._allowed_project_ids = frozenset()


async def _run_sdk_call[T](fn: Callable[[object], Awaitable[T]]) -> T:
    return await fn(object())


@pytest.mark.asyncio
async def test_get_tasks_fetches_every_page_and_sanitizes_artifacts() -> None:
    task_two = {**_TASK, "id": 12}
    task_with_artifact = {
        **_TASK,
        "artifacts": [
            {
                "id": "artifact-1",
                "name": "result.json",
                "step_code": "analysis",
                "mime_type": "application/json",
                "is_fio": False,
                "presigned_url": "https://example.com/private?token=secret",
            }
        ],
    }
    page_mock = AsyncMock(side_effect=[[task_with_artifact, task_two], []])
    with (
        patch.object(server, "_TASKS_PAGE_SIZE", 2),
        patch.object(server, "_with_api_client", side_effect=_run_sdk_call),
        patch.object(TasksApi, "get_tasks_organizations_organization_id_tasks_get", page_mock),
    ):
        tasks = await server.get_tasks(organization_id=1, project_id=10)
    assert [task.id for task in tasks] == [11, 12]
    assert tasks[0].artifacts is not None
    assert tasks[0].artifacts[0].presigned_url is None
    assert [call.kwargs["offset"] for call in page_mock.await_args_list] == [0, 2]
    assert all(call.kwargs["project_id"] == 10 for call in page_mock.await_args_list)


@pytest.mark.asyncio
@pytest.mark.asyncio
async def test_get_tasks_rejects_disallowed_ids_before_sdk() -> None:
    sdk_mock = AsyncMock()
    with (
        patch.object(server, "_with_api_client", sdk_mock),
        pytest.raises(ToolError),
    ):
        await server.get_tasks(organization_id=1, project_id=20)
    sdk_mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_all_task_findings_rejects_disallowed_org_before_sdk() -> None:
    sdk_mock = AsyncMock()
    with (
        patch.object(server, "_with_api_client", sdk_mock),
        pytest.raises(ToolError),
    ):
        await server.get_all_task_findings(2, 10)
    sdk_mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_all_task_findings_rejects_disallowed_project_before_sdk() -> None:
    sdk_mock = AsyncMock()
    with (
        patch.object(server, "_with_api_client", sdk_mock),
        pytest.raises(ToolError),
    ):
        await server.get_all_task_findings(1, 20)
    sdk_mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_all_task_findings_groups_results_by_task() -> None:
    task_mock = AsyncMock(
        return_value=[
            Task.model_validate(_TASK),
            Task.model_validate({**_TASK, "id": 12}),
        ]
    )
    findings_mock = AsyncMock(side_effect=[[_FINDING], []])
    with (
        patch.object(server, "_fetch_tasks", task_mock),
        patch.object(server, "_with_api_client", side_effect=_run_sdk_call),
        patch.object(
            TasksApi,
            "get_task_findings_organizations_organization_id_tasks_task_id_findings_get",
            findings_mock,
        ),
    ):
        result = await server.get_all_task_findings(1, 10)
    assert result.num_tasks == 2
    assert result.num_findings == 1
    assert result.num_findings_by_task_id == {11: 1, 12: 0}
    assert [call.kwargs["task_id"] for call in findings_mock.await_args_list] == [11, 12]
    assert [task.model_dump(mode="json") for task in result.tasks] == [
        {"task_id": 11, "findings": [_FINDING]},
        {"task_id": 12, "findings": []},
    ]


@pytest.mark.asyncio
async def test_get_all_task_findings_does_not_return_partial_results() -> None:
    with (
        patch.object(server, "_fetch_tasks", AsyncMock(return_value=[Task.model_validate(_TASK)])),
        patch.object(
            server, "_fetch_task_findings", AsyncMock(side_effect=RuntimeError("failure"))
        ),
        pytest.raises(ToolError),
    ):
        await server.get_all_task_findings(1, 10)


@pytest.mark.asyncio
async def test_get_all_task_findings_has_no_output_path_argument() -> None:
    async with Client(server.mcp) as client:
        tools = (await client.list_tools()).tools
    tool = next(tool for tool in tools if tool.name == "get_all_task_findings")
    assert set(tool.input_schema["properties"]) == {"organization_id", "project_id"}


@pytest.mark.asyncio
async def test_get_all_task_findings_returns_object_over_mcp() -> None:
    with (
        patch.object(server, "_fetch_tasks", AsyncMock(return_value=[Task.model_validate(_TASK)])),
        patch.object(
            server,
            "_fetch_task_findings",
            AsyncMock(return_value=[FIOData.model_validate(_FINDING)]),
        ),
    ):
        async with Client(server.mcp) as client:
            response = await client.call_tool(
                "get_all_task_findings", {"organization_id": 1, "project_id": 10}
            )
    assert not response.is_error
    result = AllTaskFindingsResult.model_validate(response.structured_content)
    assert result.tasks[0].task_id == 11
    assert result.tasks[0].findings[0].analysis_result_id == "analysis-1"
