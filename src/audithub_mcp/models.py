"""SDK-backed AuditHub models and MCP-specific response types."""

from pathlib import PurePosixPath
from typing import Annotated, Literal

from audithub_sdk.models.archive_input import ArchiveInput
from audithub_sdk.models.comment import Comment
from audithub_sdk.models.finding_reference import FindingReference
from audithub_sdk.models.fio_data import FIOData
from audithub_sdk.models.git_input import GitInput
from audithub_sdk.models.issue_details import IssueDetails
from audithub_sdk.models.issue_for_list import IssueForList
from audithub_sdk.models.my_organization import MyOrganization
from audithub_sdk.models.project import Project
from audithub_sdk.models.source_reference import SourceReference
from audithub_sdk.models.task import Task
from audithub_sdk.models.task_creation import TaskCreation
from audithub_sdk.models.thread import Thread
from audithub_sdk.models.version import Version
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

_PositiveId = Annotated[int, Field(strict=True, gt=0)]
NonBlankText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


def _validate_source_path(value: str) -> str:
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "\x00" in value:
        raise ValueError("Use a relative path within the project version.")
    return value


ProjectPath = Annotated[str, AfterValidator(_validate_source_path)]
SourcePath = Annotated[ProjectPath, Field(min_length=1)]


class ProjectGitSource(GitInput):
    """Git repository for the initial version. The revision may be a branch, tag, or commit."""

    model_config = ConfigDict(extra="forbid")

    input_type: Literal["git"] = "git"
    url: NonBlankText
    includes_submodules: bool = False


class ProjectArchiveSource(ArchiveInput):
    """ZIP source. Supply a URL here or upload a ZIP using the tool's archive argument."""

    model_config = ConfigDict(extra="forbid")

    input_type: Literal["archive"] = "archive"
    url: NonBlankText | None = None


ProjectSource = Annotated[
    ProjectGitSource | ProjectArchiveSource, Field(discriminator="input_type")
]
TempVersionId = Annotated[str, Field(pattern=r"^[1-9][0-9]*$")]


class InlineZipArchive(BaseModel):
    """ZIP uploaded by an MCP client that does not share the server's filesystem."""

    model_config = ConfigDict(extra="forbid")

    filename: NonBlankText = "sources.zip"
    content_base64: Annotated[str, Field(min_length=1, description="Base64-encoded ZIP bytes.")]


class OrganizationLookupItem(BaseModel):
    """Lookup entry for an allowlisted AuditHub organization."""

    model_config = ConfigDict(frozen=True)

    id: int
    name: str
    sort_key: str
    details: MyOrganization | None = None


class ProjectLookupItem(BaseModel):
    """Lookup entry for an allowlisted AuditHub project."""

    model_config = ConfigDict(frozen=True)

    id: int
    name: str
    sort_key: str
    details: Project | None = None


class VersionLookupItem(BaseModel):
    """Lookup entry for an allowlisted AuditHub version."""

    model_config = ConfigDict(frozen=True)

    id: int
    name: str
    sort_key: str
    latest: bool
    details: Version | None = None


class VersionFromUrlInput(BaseModel):
    """Input payload for creating an AuditHub project version from a source URL."""

    model_config = ConfigDict(frozen=True)

    name: Annotated[str, Field(min_length=1)]
    input_type: Literal["archive", "git"]
    url: Annotated[str, Field(min_length=1)]
    commit_hash: str | None = None
    is_deployed: bool | None = False
    revision: str | None = None
    includes_submodules: bool | None = None


class VersionFromFileInput(BaseModel):
    """Input payload for creating an AuditHub project version from a .zip archive."""

    model_config = ConfigDict(frozen=True)

    name: Annotated[str, Field(min_length=1)]
    archive: Annotated[str, Field(min_length=1)]
    commit_hash: str | None = None
    is_deployed: bool | None = False


class VersionCreation(BaseModel):
    """Response returned after an AuditHub version creation request."""

    model_config = ConfigDict(frozen=True)

    id: _PositiveId
    message: str


class CustomDetectorUploadInput(BaseModel):
    """Input payload for uploading an organization-level custom detector."""

    model_config = ConfigDict(frozen=True)

    contents: Annotated[
        str | None,
        Field(
            min_length=1,
            description="Inline custom detector source text. Preferred for remote MCP clients.",
        ),
    ] = None
    file_path: Annotated[
        str | None,
        Field(
            min_length=1,
            description="Absolute path to a local custom detector file for same-machine workflows.",
        ),
    ] = None
    filename: Annotated[str | None, Field(min_length=1)] = None
    update: Annotated[_PositiveId | None, Field(description="Custom detector ID to update.")] = None

    @model_validator(mode="after")
    def _validate_filename_requirement(self) -> "CustomDetectorUploadInput":
        if self.contents is None and self.file_path is None:
            raise ValueError("contents or file_path is required")
        if self.update is None and self.filename is None:
            raise ValueError("filename is required when update is not provided")
        return self


class CustomDetectorUploadResult(BaseModel):
    """Response returned after uploading or updating a custom detector."""

    model_config = ConfigDict(frozen=True)

    id: _PositiveId
    filename: Annotated[str, Field(min_length=1)]
    message: str


class TaskArtifact(BaseModel):
    """Sanitized metadata for an artifact produced by an AuditHub task."""

    model_config = ConfigDict(frozen=True)

    id: Annotated[str, Field(min_length=1)]
    name: str
    step_code: str
    mime_type: str
    is_fio: bool


class TaskArtifactContent(BaseModel):
    """Base64-encoded content for an AuditHub task artifact."""

    model_config = ConfigDict(frozen=True)

    artifact_id: Annotated[str, Field(min_length=1)]
    content_length: Annotated[int, Field(ge=0)]
    content_base64: str
    content_encoding: Literal["base64"] = "base64"
    content_type: str | None = None


class FindingsParseResult(BaseModel):
    """Summary returned after parsing a task log into findings JSON."""

    model_config = ConfigDict(frozen=True)

    num_findings: Annotated[int, Field(ge=0)]
    num_findings_by_log_file_path: dict[str, Annotated[int, Field(ge=0)]]


class TaskFindings(BaseModel):
    """Findings produced by one AuditHub task."""

    model_config = ConfigDict(frozen=True)

    task_id: _PositiveId
    findings: list[FIOData]


class AllTaskFindingsResult(BaseModel):
    """Findings and counts for every task in one project."""

    model_config = ConfigDict(frozen=True)

    tasks: list[TaskFindings]
    num_tasks: Annotated[int, Field(ge=0)]
    num_findings: Annotated[int, Field(ge=0)]
    num_findings_by_task_id: dict[int, Annotated[int, Field(ge=0)]]


class TaskLogsWriteResult(BaseModel):
    """Summary returned after writing task logs to a local file."""

    model_config = ConfigDict(frozen=True)

    num_logs: Annotated[int, Field(ge=0)]


class PaqlValidationResult(BaseModel):
    """Result returned after validating PAQL source code."""

    model_config = ConfigDict(frozen=True)

    success: bool
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class WaitForTaskCompletionResult(BaseModel):
    """Result returned after waiting for a task to complete or timing out."""

    model_config = ConfigDict(frozen=True)

    task: Annotated[Task, Field(description="Latest task snapshot observed by the waiter.")]
    is_completed: Annotated[
        bool,
        Field(
            description=(
                "True when the task finished before polling stopped. False when polling stopped "
                "because the timeout was reached while the task still had pending steps."
            ),
        ),
    ]


DefiVanguardV2DetectorSelectionInput = tuple[
    Literal["builtin", "stdlib", "orglib", "version"],
    str | int,
]


class DefiVanguardV2TaskInput(BaseModel):
    """Input payload for launching a DeFi Vanguard v2 task."""

    model_config = ConfigDict(frozen=True)

    organization_id: Annotated[
        _PositiveId,
        Field(description="AuditHub organization ID to run the Vanguard task against."),
    ]
    project_id: Annotated[
        _PositiveId,
        Field(description="AuditHub project ID to run the Vanguard task against."),
    ]
    version_id: Annotated[
        _PositiveId,
        Field(description="AuditHub version ID to run the Vanguard task against."),
    ]
    detectors: Annotated[
        list[DefiVanguardV2DetectorSelectionInput],
        Field(
            min_length=1,
            description=(
                "Detector selections for the task as two-item `(type, id)` tuples, "
                "corresponding to detector entries from the `get_defi_vanguard_detectors` tool."
            ),
        ),
    ]
    name: Annotated[
        str | None,
        Field(description="Optional display name for the Vanguard task."),
    ] = None
    input_limit: Annotated[
        list[str] | None,
        Field(description="Optional list of paths in the version to limit analysis to."),
    ] = None
    cross_version_triage: Annotated[
        bool,
        Field(
            description=(
                "When true, suppress findings previously discovered for this project "
                "across versions."
            )
        ),
    ] = False
    solc: Annotated[
        str | None,
        Field(
            description=(
                "Optional Solidity compiler version to use for compilation. "
                "Must be one of the builtin Vanguard solc versions from AuditHub "
                "configuration. `None` maps to `latest`."
            )
        ),
    ] = None
    ignore_build_system: Annotated[
        bool,
        Field(
            description="When true, compile without using the project's build system.",
        ),
    ] = False


class OrCaVersionSpecReference(BaseModel):
    """OrCa V spec reference to a file inside the project version archive."""

    model_config = ConfigDict(frozen=True)

    type: Literal["version"] = "version"
    relative_path: str


class OrCaStandardLibrarySpecReference(BaseModel):
    """OrCa V spec reference to AuditHub's standard library."""

    model_config = ConfigDict(frozen=True)

    type: Literal["stdlib"] = "stdlib"
    category: str
    name: str
    library_version: str | None = None


class OrCaOrganizationLibrarySpecReference(BaseModel):
    """OrCa V spec reference to an organization library entry."""

    model_config = ConfigDict(frozen=True)

    type: Literal["orglib"] = "orglib"
    id: _PositiveId


class OrCaAdHocSpecReference(BaseModel):
    """Inline OrCa V spec reference."""

    model_config = ConfigDict(frozen=True)

    type: Literal["adhoc"] = "adhoc"
    filename: str
    contents: str
    encoding: Literal["plain"] = "plain"


OrCaSpecReference = Annotated[
    OrCaVersionSpecReference
    | OrCaStandardLibrarySpecReference
    | OrCaOrganizationLibrarySpecReference
    | OrCaAdHocSpecReference,
    Field(discriminator="type"),
]


class OrCaVersionHintReference(BaseModel):
    """OrCa hint reference to a file inside the project version archive."""

    model_config = ConfigDict(frozen=True)

    type: Literal["version"] = "version"
    relative_path: str


class OrCaStandardLibraryHintReference(BaseModel):
    """OrCa hint reference to AuditHub's standard library."""

    model_config = ConfigDict(frozen=True)

    type: Literal["stdlib"] = "stdlib"
    category: str
    name: str
    library_version: str | None = None


class OrCaOrganizationLibraryHintReference(BaseModel):
    """OrCa hint reference to an organization library entry."""

    model_config = ConfigDict(frozen=True)

    type: Literal["orglib"] = "orglib"
    id: _PositiveId


class OrCaAdHocHintReference(BaseModel):
    """Inline OrCa hint reference."""

    model_config = ConfigDict(frozen=True)

    type: Literal["adhoc"] = "adhoc"
    filename: str
    contents: str
    encoding: Literal["plain"] = "plain"


OrCaHintReference = Annotated[
    OrCaVersionHintReference
    | OrCaStandardLibraryHintReference
    | OrCaOrganizationLibraryHintReference
    | OrCaAdHocHintReference,
    Field(discriminator="type"),
]


class OrCaFuzzingBlacklistEntry(BaseModel):
    """Function-level OrCa fuzzing blacklist entry."""

    model_config = ConfigDict(frozen=True)

    contract: str
    function: str


class OrCaParametersInput(BaseModel):
    """Parameters passed to an OrCa task."""

    model_config = ConfigDict(frozen=True)

    disable_user_proxies: bool | None = None
    fuzz_pure: bool | None = None
    fuzz_targets: list[str] | None = None
    fuzzing_blacklist: list[OrCaFuzzingBlacklistEntry] | None = None
    language: str | None = "solidity"
    timeout: Annotated[int, Field(strict=True, gt=0)] | None = 600
    fork_network: str | None = None
    fork_block_number: Annotated[int, Field(strict=True, ge=0)] | None = None


class OrCaTaskInput(BaseModel):
    """Input payload for launching an OrCa task."""

    model_config = ConfigDict(frozen=True)

    specs_override: Annotated[list[OrCaSpecReference], Field(min_length=1)]
    hints_override: list[OrCaHintReference] | None = None
    deployment_script_path_override: str | None = Field(
        default=None,
        description="Optional deployment script path for source-based OrCa runs.",
    )
    on_chain: bool | None = Field(
        default=False,
        description=(
            "Enable on-chain OrCa fuzzing. Prefer setting deployment_info_file to a "
            "path ending in .deployment.json; the server will normalize that to "
            "on_chain=True."
        ),
    )
    deployment_info_file: str | None = Field(
        default=None,
        description=(
            "Path to a .deployment.json file containing deployed_contract_information "
            "for on-chain fuzzing."
        ),
    )
    auxiliary_deployment_script: str | None = None
    name: str | None = None
    parameters: OrCaParametersInput = Field(default_factory=OrCaParametersInput)

    @model_validator(mode="before")
    @classmethod
    def _normalize_on_chain_mode(cls, data: object) -> object:
        """Normalize and validate the on-chain OrCa task settings."""
        if not isinstance(data, dict):
            return data
        deployment_info_file = data.get("deployment_info_file")
        on_chain = data.get("on_chain")
        if deployment_info_file is not None and not deployment_info_file.endswith(
            ".deployment.json"
        ):
            raise ValueError(
                "deployment_info_file must end with .deployment.json for on-chain fuzzing."
            )
        if deployment_info_file is not None and on_chain is not True:
            normalized = dict(data)
            normalized["on_chain"] = True
            return normalized
        if on_chain is True and deployment_info_file is None:
            raise ValueError(
                "on_chain=True requires deployment_info_file to point to a .deployment.json file."
            )
        return data


__all__ = [
    "Comment",
    "CustomDetectorUploadInput",
    "CustomDetectorUploadResult",
    "DefiVanguardV2DetectorSelectionInput",
    "DefiVanguardV2TaskInput",
    "FIOData",
    "IssueDetails",
    "IssueForList",
    "MyOrganization",
    "NonBlankText",
    "OrganizationLookupItem",
    "OrCaAdHocHintReference",
    "OrCaAdHocSpecReference",
    "OrCaFuzzingBlacklistEntry",
    "OrCaHintReference",
    "OrCaOrganizationLibraryHintReference",
    "OrCaOrganizationLibrarySpecReference",
    "OrCaParametersInput",
    "OrCaSpecReference",
    "OrCaStandardLibraryHintReference",
    "OrCaStandardLibrarySpecReference",
    "OrCaTaskInput",
    "OrCaVersionHintReference",
    "OrCaVersionSpecReference",
    "PaqlValidationResult",
    "Project",
    "ProjectLookupItem",
    "SourcePath",
    "Task",
    "TaskFindings",
    "TaskArtifact",
    "TaskArtifactContent",
    "TaskCreation",
    "FindingsParseResult",
    "AllTaskFindingsResult",
    "TaskLogsWriteResult",
    "Thread",
    "Version",
    "VersionLookupItem",
    "VersionCreation",
    "VersionFromFileInput",
    "VersionFromUrlInput",
]


IssueTypeReference = int | NonBlankText


class DraftIssueInput(BaseModel):
    """Issue content only; workflow and visibility controls are forbidden."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    title: Annotated[str, Field(min_length=1)]
    description: str
    raised_by: Annotated[list[str], Field(min_length=1)]
    affected_files: Annotated[list[SourceReference], Field(min_length=1)]
    likelihood: int
    impact: int
    severity: int
    type: list[IssueTypeReference] = Field(
        default_factory=list,
        description=(
            "Existing issue type IDs or names. Names are matched exactly after trimming "
            "surrounding whitespace; missing names are created in the organization first."
        ),
    )
    promoted_findings: list[FindingReference] = Field(default_factory=list)
    candidate_for_tool: list[int] = Field(default_factory=list)
    poc_author: list[str] = Field(default_factory=list)
    document_authors: list[str] = Field(default_factory=list)
