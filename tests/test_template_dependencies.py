import sys
import tempfile
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import template_dependencies as dependencies  # noqa: E402


def write_template(
    root: Path,
    relpath: str,
    template_id: str,
    depends_on=(),
    execution_order=None,
):
    metadata = {}
    if depends_on:
        metadata["dependencies"] = [
            {"id": dependency} if isinstance(dependency, str) and "/" not in dependency and not dependency.endswith(".yaml") else dependency
            for dependency in depends_on
        ]
    if execution_order is not None:
        metadata["execution-order"] = execution_order

    document = {
        "id": template_id,
        "info": {
            "name": template_id,
            "author": "test",
            "severity": "info",
            "metadata": metadata,
        },
        "http": [
            {
                "method": "GET",
                "path": ["{{BaseURL}}/"],
                "matchers": [{"type": "status", "status": [200]}],
            }
        ],
    }
    path = root / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


class RecordingRunner:
    def __init__(self, outcomes):
        self.outcomes = outcomes
        self.calls = []

    def __call__(self, node):
        self.calls.append(node.template_id)
        return dependencies.RunnerResult(self.outcomes[node.template_id])


MANUAL_MATCH = dependencies.MATCHED
MANUAL_MISS = dependencies.NOT_MATCHED


def run_manual_stages(stage_dependencies, outcomes, stage_order):
    """Small, independent model of running the stages one round at a time."""
    executed = []
    states = {}
    for stage in stage_order:
        if all(states.get(parent) == MANUAL_MATCH for parent in stage_dependencies[stage]):
            executed.append(stage)
            states[stage] = outcomes[stage]
        else:
            states[stage] = "unverified"
    return executed, states


class DependencyChainAcceptanceTests(unittest.TestCase):
    def test_chain_one_all_matches_same_order_as_manual_rounds(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_template(root, "probe/discover.yaml", "discover")
            write_template(root, "probe/enrich.yaml", "enrich", ["discover"])
            write_template(root, "verify/confirm.yaml", "confirm", ["enrich"])

            library = dependencies.TemplateLibrary.load(root)
            schedule = library.build_schedule(["confirm"])
            runner = RecordingRunner(
                {"discover": dependencies.MATCHED, "enrich": dependencies.MATCHED, "confirm": dependencies.MATCHED}
            )
            results = dependencies.execute_schedule(schedule, runner)

            manual_order, manual_states = run_manual_stages(
                {"discover": [], "enrich": ["discover"], "confirm": ["enrich"]},
                {"discover": MANUAL_MATCH, "enrich": MANUAL_MATCH, "confirm": MANUAL_MATCH},
                ["discover", "enrich", "confirm"],
            )

            self.assertEqual(runner.calls, manual_order)
            self.assertEqual(
                [result.template_id for result in results],
                ["discover", "enrich", "confirm"],
            )
            self.assertTrue(all(result.status == dependencies.MATCHED for result in results))
            self.assertTrue(all(manual_states[stage] == MANUAL_MATCH for stage in manual_order))

    def test_chain_two_failed_probe_skips_validation_as_unverified(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_template(root, "probe/discover.yaml", "discover")
            write_template(root, "probe/check.yaml", "check", ["discover"])
            write_template(root, "verify/exploit.yaml", "exploit", ["check"])

            library = dependencies.TemplateLibrary.load(root)
            schedule = library.build_schedule(["exploit"])
            runner = RecordingRunner(
                {"discover": dependencies.MATCHED, "check": dependencies.NOT_MATCHED, "exploit": dependencies.MATCHED}
            )
            results = dependencies.execute_schedule(schedule, runner)

            manual_order, manual_states = run_manual_stages(
                {"discover": [], "check": ["discover"], "exploit": ["check"]},
                {"discover": MANUAL_MATCH, "check": MANUAL_MISS, "exploit": MANUAL_MATCH},
                ["discover", "check", "exploit"],
            )

            self.assertEqual(runner.calls, manual_order)
            self.assertEqual(runner.calls, ["discover", "check"])
            exploit = results[-1]
            self.assertEqual(exploit.status, dependencies.SKIPPED)
            self.assertEqual(exploit.verification, dependencies.UNVERIFIED)
            self.assertEqual(exploit.skip_reason, dependencies.DEPENDENCY_NOT_MATCHED)
            self.assertEqual(manual_states["exploit"], "unverified")

    def test_chain_three_missing_dependency_is_explicitly_unverified(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_template(root, "verify/confirm.yaml", "confirm", ["missing-discovery"])

            library = dependencies.TemplateLibrary.load(root)
            schedule = library.build_schedule(["confirm"])
            runner = RecordingRunner({"confirm": dependencies.MATCHED})
            results = dependencies.execute_schedule(schedule, runner)

            manual_order, manual_states = run_manual_stages(
                {"confirm": ["missing-discovery"]},
                {"confirm": MANUAL_MATCH},
                ["confirm"],
            )

            self.assertEqual(runner.calls, manual_order)
            self.assertEqual(runner.calls, [])
            self.assertEqual(manual_states["confirm"], "unverified")
            self.assertEqual(len(results), 1)
            result = results[0]
            self.assertEqual(result.status, dependencies.SKIPPED)
            self.assertEqual(result.verification, dependencies.UNVERIFIED)
            self.assertEqual(result.skip_reason, dependencies.DEPENDENCY_MISSING)
            self.assertEqual(result.blocked_by, ["missing-discovery"])


class CompatibilityAndSafetyTests(unittest.TestCase):
    def test_templates_without_metadata_keep_working(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            path = root / "legacy.yaml"
            path.write_text("id: legacy\ninfo:\n  name: legacy\n", encoding="utf-8")

            library = dependencies.TemplateLibrary.load(root)
            schedule = library.build_schedule(["legacy"])
            runner = RecordingRunner({"legacy": dependencies.MATCHED})
            results = dependencies.execute_schedule(schedule, runner)

            self.assertEqual(runner.calls, ["legacy"])
            self.assertEqual(results[0].status, dependencies.MATCHED)

    def test_cycles_are_not_executed(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_template(root, "a.yaml", "a", ["b"])
            write_template(root, "b.yaml", "b", ["a"])

            library = dependencies.TemplateLibrary.load(root)
            schedule = library.build_schedule(["a"])

            self.assertEqual(len(schedule.cyclic), 2)
            self.assertEqual([node.template_id for node in schedule.ordered], [])

    def test_both_id_and_path_dependencies_are_supported(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_template(root, "probe/detect.yaml", "detect")
            write_template(
                root, "verify/path.yaml", "path-dependent", [{"template": "probe/detect.yaml"}]
            )
            write_template(
                root, "verify/id.yaml", "id-dependent", [{"template": "detect"}]
            )

            library = dependencies.TemplateLibrary.load(root)
            self.assertEqual(library.resolve("detect").template_id, "detect")
            self.assertEqual(library.resolve("probe/detect.yaml").template_id, "detect")

            schedule = library.build_schedule(["path-dependent", "id-dependent"])
            self.assertEqual([node.template_id for node in schedule.ordered], ["detect", "id-dependent", "path-dependent"])


class LibraryDeclarationTests(unittest.TestCase):
    def test_three_library_dependency_chains_resolve_before_dependents(self):
        library = dependencies.TemplateLibrary.load(ROOT)
        seeds = [
            "CVE-2021-21402",
            "worksites-takeover",
            "dell-idrac9-default-login",
        ]
        schedule = library.build_schedule(seeds)
        order = [node.template_id for node in schedule.ordered]

        self.assertLess(order.index("jellyfin-detect"), order.index("CVE-2021-21402"))
        self.assertLess(order.index("detect-worksites"), order.index("worksites-takeover"))
        self.assertLess(order.index("dell-idrac9-detect"), order.index("dell-idrac9-default-login"))
        self.assertEqual(schedule.missing, {})


if __name__ == "__main__":
    unittest.main()
