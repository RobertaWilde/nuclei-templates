#!/usr/bin/env python3
"""Plan and execute Nuclei templates with explicit cross-template dependencies.

Dependencies are declared inside a template's existing ``info.metadata`` map:

    info:
      metadata:
        dependencies:
          - id: service-detect

The scheduler runs a dependency before its dependent template. A dependent
template is only executed when every dependency ran and matched. Otherwise the
template is skipped and its verification status is ``unverified``.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

import yaml


MATCHED = "matched"
NOT_MATCHED = "not_matched"
ERROR = "error"
SKIPPED = "skipped"

VERIFIED = "verified"
UNVERIFIED = "unverified"

DEPENDENCY_MISSING = "dependency_missing"
DEPENDENCY_NOT_MATCHED = "dependency_not_matched"
DEPENDENCY_ERROR = "dependency_error"
DEPENDENCY_UNVERIFIED = "dependency_unverified"
DEPENDENCY_CYCLE = "dependency_cycle"


class TemplateDependencyError(ValueError):
    """Raised when template dependency declarations cannot be resolved."""


@dataclass(frozen=True)
class DependencyRef:
    raw: str
    by_id: bool

    @classmethod
    def from_value(cls, value: Any) -> "DependencyRef":
        if isinstance(value, str):
            return cls.from_string(value)
        if not isinstance(value, dict):
            raise TemplateDependencyError(
                f"dependency entries must be strings or mappings, got {type(value).__name__}"
            )

        for key in ("template", "path", "template-id", "template_id"):
            if value.get(key) is not None:
                return cls.from_string(str(value[key]))
        if value.get("id") is not None:
            return cls(str(value["id"]), by_id=True)

        raise TemplateDependencyError(
            "dependency mapping must contain one of: template, path, template-id, id"
        )

    @classmethod
    def from_string(cls, value: str) -> "DependencyRef":
        value = value.strip()
        if not value:
            raise TemplateDependencyError("dependency reference cannot be empty")
        by_id = not (
            value.endswith((".yaml", ".yml"))
            or "/" in value
            or "\\" in value
        )
        return cls(value, by_id=by_id)


@dataclass
class TemplateNode:
    path: Path
    relpath: str
    template_id: str
    dependencies: tuple[DependencyRef, ...]
    execution_order: Optional[int]
    discovery_index: int

    @property
    def path_key(self) -> str:
        return self.relpath


@dataclass(frozen=True)
class RunnerResult:
    status: str
    detail: Optional[str] = None

    @classmethod
    def matched(cls) -> "RunnerResult":
        return cls(MATCHED)

    @classmethod
    def not_matched(cls) -> "RunnerResult":
        return cls(NOT_MATCHED)

    @classmethod
    def error(cls, detail: str) -> "RunnerResult":
        return cls(ERROR, detail=detail)


@dataclass
class TemplateResult:
    template_id: str
    template: str
    status: str
    verification: str
    skip_reason: Optional[str] = None
    blocked_by: list[str] = field(default_factory=list)
    detail: Optional[str] = None
    execution_order: Optional[int] = None

    @property
    def matched(self) -> Optional[bool]:
        if self.status == MATCHED:
            return True
        if self.status == NOT_MATCHED:
            return False
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.template_id,
            "template": self.template,
            "status": self.status,
            "verification": self.verification,
            "verified": self.verification == VERIFIED,
            "matched": self.matched,
            "skip_reason": self.skip_reason,
            "blocked_by": self.blocked_by,
            "detail": self.detail,
            "execution_order": self.execution_order,
        }


@dataclass
class Schedule:
    ordered: list[TemplateNode]
    cyclic: list[TemplateNode]
    missing: dict[str, list[str]]


class TemplateLibrary:
    """A lazily-loaded index of templates and dependency references."""

    IGNORED_DIRECTORIES = {".git", ".github", "helpers"}
    DEPENDENCY_KEYS = ("dependencies", "depends-on", "depends_on", "requires")
    ORDER_KEYS = ("execution-order", "execution_order", "order")

    def __init__(self, root: Path):
        self.root = root.resolve()
        self._paths = self._discover_paths()
        self._path_index = {rel: self.root / rel for rel in self._paths}
        self._discovery_index = {rel: index for index, rel in enumerate(self._paths)}
        self._id_index = self._discover_ids()
        self._loaded: dict[str, Optional[TemplateNode]] = {}

    @classmethod
    def load(cls, root: str | Path) -> "TemplateLibrary":
        return cls(Path(root))

    def _discover_paths(self) -> list[str]:
        paths = []
        for path in self.root.rglob("*"):
            if not path.is_file() or path.suffix not in {".yaml", ".yml"}:
                continue
            if any(part in self.IGNORED_DIRECTORIES for part in path.parts):
                continue
            paths.append(path.relative_to(self.root).as_posix())
        return sorted(paths)

    def _discover_ids(self) -> dict[str, str]:
        ids: dict[str, str] = {}
        id_pattern = re.compile(r"^id:\s*(?P<id>[^\s#]+)", re.MULTILINE)
        for relpath in self._paths:
            path = self._path_index[relpath]
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            match = id_pattern.search(text)
            if not match:
                continue
            template_id = match.group("id").strip("'\"")
            if template_id in ids:
                raise TemplateDependencyError(
                    f"duplicate template id {template_id!r}: "
                    f"{ids[template_id]} and {relpath}"
                )
            ids[template_id] = relpath
        return ids

    def resolve(self, ref: DependencyRef | str) -> Optional[TemplateNode]:
        if isinstance(ref, str):
            ref = DependencyRef.from_string(ref)

        if ref.by_id:
            relpath = self._id_index.get(ref.raw)
        else:
            relpath = self._normalize_path(ref.raw)

        if relpath is None or relpath not in self._path_index:
            return None
        return self._load_node(relpath)

    def _normalize_path(self, raw: str) -> Optional[str]:
        path = Path(raw)
        if path.is_absolute():
            try:
                return path.resolve().relative_to(self.root).as_posix()
            except ValueError:
                return None
        normalized = (self.root / path).resolve()
        try:
            relpath = normalized.relative_to(self.root).as_posix()
        except ValueError:
            return None
        return relpath

    def _load_node(self, relpath: str) -> Optional[TemplateNode]:
        if relpath in self._loaded:
            return self._loaded[relpath]

        path = self._path_index[relpath]
        try:
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            raise TemplateDependencyError(f"failed to parse {relpath}: {exc}") from exc

        if not isinstance(document, dict) or not isinstance(document.get("id"), str):
            self._loaded[relpath] = None
            return None

        info = document.get("info")
        metadata = info.get("metadata", {}) if isinstance(info, dict) else {}
        if not isinstance(metadata, dict):
            metadata = {}

        dependencies = self._parse_dependencies(metadata)
        if not dependencies:
            dependencies = self._parse_dependencies(document)
        execution_order = self._parse_execution_order(metadata)
        node = TemplateNode(
            path=path,
            relpath=relpath,
            template_id=document["id"],
            dependencies=dependencies,
            execution_order=execution_order,
            discovery_index=self._discovery_index[relpath],
        )
        self._loaded[relpath] = node
        return node

    def _parse_dependencies(self, metadata: dict[str, Any]) -> tuple[DependencyRef, ...]:
        entries: list[Any] = []
        for key in self.DEPENDENCY_KEYS:
            value = metadata.get(key)
            if value is None:
                continue
            if isinstance(value, list):
                entries.extend(value)
            else:
                entries.append(value)

        dependencies = []
        seen = set()
        for entry in entries:
            dependency = DependencyRef.from_value(entry)
            key = (dependency.raw, dependency.by_id)
            if key not in seen:
                dependencies.append(dependency)
                seen.add(key)
        return tuple(dependencies)

    def _parse_execution_order(self, metadata: dict[str, Any]) -> Optional[int]:
        for key in self.ORDER_KEYS:
            value = metadata.get(key)
            if value is None or isinstance(value, bool):
                continue
            try:
                return int(value)
            except (TypeError, ValueError):
                raise TemplateDependencyError(
                    f"metadata.{key} must be an integer, got {value!r}"
                ) from None
        return None

    def build_schedule(self, seeds: Iterable[str], all_templates: bool = False) -> Schedule:
        if all_templates:
            seed_nodes = [
                node
                for relpath in self._paths
                if (node := self._load_node(relpath)) is not None
            ]
        else:
            seed_nodes = []
            for seed in seeds:
                node = self.resolve(seed)
                if node is None:
                    raise TemplateDependencyError(f"template not found: {seed}")
                seed_nodes.append(node)

        if not seed_nodes:
            raise TemplateDependencyError("at least one template or --all is required")

        visited: set[str] = set()
        missing: dict[str, list[str]] = {}
        pending = list(seed_nodes)
        while pending:
            node = pending.pop()
            if node.path_key in visited:
                continue
            visited.add(node.path_key)

            for dependency in node.dependencies:
                resolved = self.resolve(dependency)
                if resolved is None:
                    missing.setdefault(node.path_key, []).append(dependency.raw)
                elif resolved.path_key not in visited:
                    pending.append(resolved)

        nodes = {
            relpath: self._load_node(relpath)
            for relpath in visited
            if relpath in self._path_index
        }
        nodes = {key: value for key, value in nodes.items() if value is not None}

        dependency_edges: dict[str, set[str]] = {}
        dependents: dict[str, set[str]] = {key: set() for key in nodes}
        for key, node in nodes.items():
            dependency_edges[key] = set()
            for dependency in node.dependencies:
                resolved = self.resolve(dependency)
                if resolved is None:
                    continue
                dependency_edges[key].add(resolved.path_key)
                dependents.setdefault(resolved.path_key, set()).add(key)

        indegree = {
            key: sum(1 for parent in parents if parent in nodes)
            for key, parents in dependency_edges.items()
        }

        ready = {key for key, degree in indegree.items() if degree == 0}
        ordered: list[TemplateNode] = []
        while ready:
            key = min(ready, key=lambda item: self._sort_key(nodes[item]))
            ready.remove(key)
            ordered.append(nodes[key])
            for dependent in dependents.get(key, ()):
                if dependent not in indegree:
                    continue
                indegree[dependent] -= 1
                if indegree[dependent] == 0:
                    ready.add(dependent)

        ordered_keys = {node.path_key for node in ordered}
        cyclic = sorted(
            (nodes[key] for key in nodes if key not in ordered_keys),
            key=self._sort_key,
        )
        return Schedule(ordered=ordered, cyclic=cyclic, missing=missing)

    @staticmethod
    def _sort_key(node: TemplateNode) -> tuple[int, int, str]:
        order = node.execution_order if node.execution_order is not None else 2**31 - 1
        return order, node.discovery_index, node.relpath


Runner = Callable[[TemplateNode], RunnerResult | bool | str | dict[str, Any] | None]


def execute_schedule(schedule: Schedule, runner: Runner) -> list[TemplateResult]:
    results: dict[str, TemplateResult] = {}
    output: list[TemplateResult] = []

    for position, node in enumerate(schedule.ordered, start=1):
        result = _result_for_node(node, schedule, results, runner)
        result.execution_order = position
        results[node.path_key] = result
        output.append(result)

    for position, node in enumerate(schedule.cyclic, start=len(output) + 1):
        result = TemplateResult(
            template_id=node.template_id,
            template=node.relpath,
            status=SKIPPED,
            verification=UNVERIFIED,
            skip_reason=DEPENDENCY_CYCLE,
        )
        result.execution_order = position
        results[node.path_key] = result
        output.append(result)

    return output


def _result_for_node(
    node: TemplateNode,
    schedule: Schedule,
    results: dict[str, TemplateResult],
    runner: Runner,
) -> TemplateResult:
    missing = schedule.missing.get(node.path_key, [])
    if missing:
        return TemplateResult(
            template_id=node.template_id,
            template=node.relpath,
            status=SKIPPED,
            verification=UNVERIFIED,
            skip_reason=DEPENDENCY_MISSING,
            blocked_by=missing,
        )

    unresolved = []
    dependency_states: dict[str, TemplateResult] = {}
    for dependency in node.dependencies:
        resolved_key = _resolve_key(dependency, node, results, schedule)
        if resolved_key is None:
            unresolved.append(dependency.raw)
            continue
        dependency_states[dependency.raw] = results[resolved_key]

    if unresolved:
        return TemplateResult(
            template_id=node.template_id,
            template=node.relpath,
            status=SKIPPED,
            verification=UNVERIFIED,
            skip_reason=DEPENDENCY_MISSING,
            blocked_by=unresolved,
        )

    blocked = [
        raw
        for raw, dependency_result in dependency_states.items()
        if dependency_result.status != MATCHED
    ]
    if blocked:
        return TemplateResult(
            template_id=node.template_id,
            template=node.relpath,
            status=SKIPPED,
            verification=UNVERIFIED,
            skip_reason=_skip_reason_for(dependency_states, blocked),
            blocked_by=blocked,
        )

    try:
        raw_result = runner(node)
        result = _coerce_runner_result(raw_result)
    except Exception as exc:
        return TemplateResult(
            template_id=node.template_id,
            template=node.relpath,
            status=ERROR,
            verification=UNVERIFIED,
            detail=str(exc),
        )

    return TemplateResult(
        template_id=node.template_id,
        template=node.relpath,
        status=result.status,
        verification=VERIFIED if result.status in {MATCHED, NOT_MATCHED} else UNVERIFIED,
        detail=result.detail,
    )


def _resolve_key(
    dependency: DependencyRef,
    node: TemplateNode,
    results: dict[str, TemplateResult],
    schedule: Schedule,
) -> Optional[str]:
    for result in results.values():
        if result.template_id == dependency.raw or result.template == dependency.raw:
            return result.template

    dependency_node = _find_node_in_schedule(dependency, node, schedule)
    if dependency_node is None:
        return None
    return dependency_node.path_key


def _find_node_in_schedule(
    dependency: DependencyRef,
    node: TemplateNode,
    schedule: Schedule,
) -> Optional[TemplateNode]:
    for candidate in [*schedule.ordered, *schedule.cyclic]:
        if dependency.by_id:
            if candidate.template_id == dependency.raw:
                return candidate
        else:
            normalized = dependency.raw.replace("\\", "/")
            while normalized.startswith("./"):
                normalized = normalized[2:]
            if candidate.relpath == normalized:
                return candidate
            if candidate.relpath.endswith("/" + normalized):
                return candidate
    return None


def _skip_reason_for(
    dependency_states: dict[str, TemplateResult],
    blocked: list[str],
) -> str:
    states = [dependency_states[raw] for raw in blocked]
    for reason, status in (
        (DEPENDENCY_MISSING, None),
        (DEPENDENCY_CYCLE, None),
        (DEPENDENCY_ERROR, ERROR),
        (DEPENDENCY_NOT_MATCHED, NOT_MATCHED),
    ):
        if any(
            state.skip_reason == reason or (status is not None and state.status == status)
            for state in states
        ):
            return reason
    return DEPENDENCY_UNVERIFIED


def _coerce_runner_result(raw: Any) -> RunnerResult:
    if isinstance(raw, RunnerResult):
        return raw
    if isinstance(raw, bool):
        return RunnerResult.matched() if raw else RunnerResult.not_matched()
    if isinstance(raw, str):
        normalized = raw.strip().lower().replace("-", "_")
        if normalized in {MATCHED, "match", "success", "verified"}:
            return RunnerResult.matched()
        if normalized in {NOT_MATCHED, "no_match", "unmatched", "miss"}:
            return RunnerResult.not_matched()
        if normalized == ERROR:
            return RunnerResult.error("runner reported an error")
    if isinstance(raw, dict):
        status = str(raw.get("status", "")).strip().lower().replace("-", "_")
        if status in {MATCHED, "match", "success"}:
            return RunnerResult.matched()
        if status in {NOT_MATCHED, "no_match", "unmatched", "miss"}:
            return RunnerResult.not_matched()
        if status == ERROR:
            return RunnerResult.error(str(raw.get("detail") or raw.get("error") or ""))
    if raw is None:
        return RunnerResult.error("runner returned no result")
    raise TypeError(f"unsupported runner result: {raw!r}")


def report_to_dict(schedule: Schedule, results: list[TemplateResult]) -> dict[str, Any]:
    return {
        "execution_order": [result.template_id for result in results],
        "executed_order": [
            result.template_id
            for result in results
            if result.status in {MATCHED, NOT_MATCHED, ERROR}
        ],
        "results": [result.to_dict() for result in results],
        "missing_dependencies": [
            {"template": relpath, "missing": refs}
            for relpath, refs in sorted(schedule.missing.items())
        ],
        "cycles": [node.template_id for node in schedule.cyclic],
    }


class NucleiRunner:
    """Run one template with the Nuclei CLI and treat any finding as matched."""

    def __init__(
        self,
        binary: str,
        target: str,
        timeout: int,
        extra_args: Iterable[str] = (),
    ):
        self.binary = binary
        self.target = target
        self.timeout = timeout
        self.extra_args = list(extra_args)

    def __call__(self, node: TemplateNode) -> RunnerResult:
        command = [
            self.binary,
            "-t",
            str(node.path),
            "-u",
            self.target,
            "-jsonl",
            "-silent",
            "-duc",
            *self.extra_args,
        ]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except FileNotFoundError:
            return RunnerResult.error(f"executable not found: {self.binary}")
        except subprocess.TimeoutExpired:
            return RunnerResult.error(f"template timed out after {self.timeout}s")

        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip()
            return RunnerResult.error(
                f"nuclei exited with {completed.returncode}: {detail}"
            )

        for line in completed.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict) and (
                "template-id" in event or "matched-at" in event
            ):
                return RunnerResult.matched()
        return RunnerResult.not_matched()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Plan and execute templates with cross-template dependencies."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    for command in ("plan", "run"):
        subparser = subparsers.add_parser(command)
        subparser.add_argument("--root", default=".", help="template library root")
        subparser.add_argument(
            "--template",
            action="append",
            default=[],
            help="template id or path to schedule; repeat for multiple seeds",
        )
        subparser.add_argument(
            "--all",
            action="store_true",
            help="schedule every template in the library",
        )
        subparser.add_argument("--output", help="write JSON output to this file")

        if command == "run":
            subparser.add_argument("--target", required=True, help="scan target")
            subparser.add_argument(
                "--nuclei",
                default="nuclei",
                help="Nuclei executable (default: nuclei)",
            )
            subparser.add_argument(
                "--timeout",
                type=int,
                default=300,
                help="timeout per template in seconds",
            )
            subparser.add_argument(
                "--nuclei-arg",
                action="append",
                default=[],
                help="additional argument passed to Nuclei; repeat as needed",
            )

    return parser


def _write_json(payload: dict[str, Any], output: Optional[str]) -> None:
    rendered = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    if output:
        Path(output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


def main(argv: Optional[list[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        library = TemplateLibrary.load(args.root)
        schedule = library.build_schedule(args.template, all_templates=args.all)

        if args.command == "plan":
            _write_json(
                {
                    "execution_order": [
                        {
                            "order": position,
                            "id": node.template_id,
                            "template": node.relpath,
                        }
                        for position, node in enumerate(schedule.ordered, start=1)
                    ],
                    "missing_dependencies": [
                        {"template": relpath, "missing": refs}
                        for relpath, refs in sorted(schedule.missing.items())
                    ],
                    "cycles": [node.template_id for node in schedule.cyclic],
                },
                args.output,
            )
            return 0

        runner = NucleiRunner(
            binary=args.nuclei,
            target=args.target,
            timeout=args.timeout,
            extra_args=args.nuclei_arg,
        )
        results = execute_schedule(schedule, runner)
        _write_json(report_to_dict(schedule, results), args.output)
        return 0
    except TemplateDependencyError as exc:
        parser.error(str(exc))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
