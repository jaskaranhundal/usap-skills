#!/usr/bin/env python3
"""Run the plugin the way an installed user gets it: a copy outside the repository.

The other gates run inside the repository, where every path resolves, so they
cannot see a file that the plugin forgot to ship.

  python3 tools/plugin_payload_test.py
"""
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import sync_plugin  # noqa: E402

EXT = r"\.(?:md|py|json|yaml|yml)\b"
TOPS = "|".join(re.escape(d) for d in sync_plugin.GENERATED_DIRS)
FROM_ROOT = re.compile(rf"(?<![\w./~<-])((?:{TOPS})/[\w./-]+{EXT})")
UP_TWO = re.compile(rf"(?<![\w./])\.\./\.\./([\w./-]+{EXT})")
SIBLING = re.compile(rf"(?<![\w./])\.\./([a-z]+/cs-[\w-]+{EXT})")
IN_SKILL = re.compile(rf"(?<![\w./-])((?:references|scripts|assets|expected_outputs)/[\w./-]+{EXT})")

# Named in the text on purpose, but not part of the plugin.
NOT_SHIPPED = {
    "tools/framework_extractor.py": "maintainer tool that writes the repository's coverage report",
}


def files(*tops):
    for top in tops:
        yield from sorted((sync_plugin.PLUGIN / top).rglob("*.md"))


class Version(unittest.TestCase):
    def test_every_file_names_the_same_version(self):
        """v1.16.0 was tagged while the manifests said 1.15.0, so no installed plugin updated."""
        def load(path):
            return json.loads((ROOT / path).read_text(encoding="utf-8"))

        market = load(".claude-plugin/marketplace.json")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        found = {
            "marketplace.json metadata": market["metadata"]["version"],
            "marketplace.json plugin": market["plugins"][0]["version"],
            ".claude-plugin/plugin.json": load(".claude-plugin/plugin.json")["version"],
            "plugins/usap/.claude-plugin/plugin.json": load("plugins/usap/.claude-plugin/plugin.json")["version"],
            "index.json": load("index.json")["usap_version"],
            "CITATION.cff": re.search(r'^version: "(.+)"', (ROOT / "CITATION.cff").read_text(encoding="utf-8"), re.M).group(1),
            "CHANGELOG.md": re.search(r"^## \[(\d[^\]]*)\]", changelog, re.M).group(1),
        }
        self.assertEqual(len(set(found.values())), 1, found)


class References(unittest.TestCase):
    def missing(self, paths, regex, base):
        out = []
        for f in paths:
            for ref in sorted(set(regex.findall(f.read_text(encoding="utf-8")))):
                if ref not in NOT_SHIPPED and not (base(f) / ref).exists():
                    out.append(f"{f.relative_to(sync_plugin.PLUGIN)} -> {ref}")
        return out

    def test_root_paths(self):
        root = lambda _f: sync_plugin.PLUGIN  # noqa: E731
        surface = list(files("commands", "skills", "agents"))
        self.assertGreater(len(surface), 20)
        self.assertEqual(self.missing(surface, FROM_ROOT, root), [])
        self.assertEqual(self.missing(files("agents"), UP_TWO, root), [])
        self.assertEqual(self.missing(files("agents"), SIBLING, lambda _f: sync_plugin.PLUGIN / "agents"), [])

    def test_paths_inside_skills(self):
        skills = [f for d in sync_plugin.DOMAINS for f in files(d) if f.name == "SKILL.md"]
        self.assertEqual(self.missing(skills, IN_SKILL, lambda f: f.parent), [])


    def test_documented_flags_exist(self):
        bad = []
        for f in files("commands", "skills", "agents"):
            text = f.read_text(encoding="utf-8").replace("\\\n", " ")
            for tool, args in re.findall(r"python3? +(?:\.\./\.\./)?([\w./-]+\.py)([^\n`|>]*)", text):
                path = sync_plugin.PLUGIN / tool
                if tool in NOT_SHIPPED or not path.exists():
                    continue  # test_root_paths reports files that are missing
                source = path.read_text(encoding="utf-8")
                bad += [f"{f.name}: {tool} {flag}" for flag in re.findall(r"(?<!\S)--[a-z][\w-]*", args)
                        if flag != "--help" and f'"{flag}"' not in source]
        self.assertEqual(bad, [])


class Payload(unittest.TestCase):
    def test_every_skill_ships(self):
        def slugs(base):
            return {f"{d}/{p.parent.name}" for d in sync_plugin.DOMAINS for p in (base / d).glob("*/SKILL.md")}
        self.assertEqual(slugs(ROOT), slugs(sync_plugin.PLUGIN))

    def test_git_ignores_no_shipped_file(self):
        """A file that .gitignore matches exists here but never reaches the user."""
        names = "\n".join(f"plugins/usap/{r}" for r in sync_plugin.planned())
        r = subprocess.run(["git", "check-ignore", "--no-index", "--stdin"], cwd=ROOT, input=names,
                           capture_output=True, text=True, timeout=60)
        if r.returncode == 128:
            self.skipTest("not a git checkout")
        self.assertEqual(r.stdout.split(), [])

    def test_entry_points_say_where_the_plugin_is(self):
        for f in files("commands", "skills", "agents"):
            self.assertIn("${CLAUDE_PLUGIN_ROOT}", f.read_text(encoding="utf-8"), f.name)

    def test_agents_keep_their_source_text(self):
        """The note is the only difference, so no approval rule can be lost in the copy."""
        for f in files("agents"):
            src = (ROOT / f.relative_to(sync_plugin.PLUGIN)).read_text(encoding="utf-8")
            text = f.read_text(encoding="utf-8").replace(sync_plugin.ROOT_NOTE, "")
            self.assertEqual("".join(text.split()), "".join(src.split()), f.name)


class Installed(unittest.TestCase):
    """Copy the plugin away, use an unrelated working directory, and run it."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.plugin = cls.tmp / "cache" / "usap"
        cls.project = cls.tmp / "someones project"
        cls.project.mkdir()
        shutil.copytree(sync_plugin.PLUGIN, cls.plugin, ignore=shutil.ignore_patterns("__pycache__"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def run_py(self, *args):
        env = {**os.environ, "USAP_AUDIT_DIR": str(self.tmp / "audit"), "PYTHONDONTWRITEBYTECODE": "1"}
        return subprocess.run([sys.executable, *map(str, args)], cwd=self.project, env=env,
                              capture_output=True, text=True, timeout=120)

    def test_every_recorded_fixture(self):
        entries = json.loads((ROOT / "tests/fixtures/manifest.json").read_text(encoding="utf-8"))["fixtures"]
        for e in entries:
            with self.subTest(e["tool"]):
                data = self.project / "input.json"
                shutil.copy(ROOT / e["input"], data)
                r = self.run_py(self.plugin / e["tool"], "--input", data, "--output", "json")
                self.assertEqual(r.returncode, int(e["expect_exit"]), r.stderr[-400:])
                verdict = self.project / "verdict.json"
                verdict.write_text(r.stdout, encoding="utf-8")
                c = self.run_py(self.plugin / "tools/output_contract.py", verdict)
                self.assertEqual(c.returncode, 0, (c.stdout + c.stderr)[-600:])

    def test_router_resolves_and_degrades(self):
        r = self.run_py(self.plugin / "tools/mcp_router.py", "--resolve", "mcp:siem:search")
        self.assertNotIn("Traceback", r.stderr)

    def test_every_local_import_ships(self):
        """Imports inside functions fail only when the function runs, so read them from the source."""
        for area in ("tools", "shared/scripts"):
            local = {p.stem for p in (ROOT / area).glob("*.py")}
            for f in sorted((self.plugin / area).glob("*.py")):
                for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
                    names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module] if isinstance(node, ast.ImportFrom) else []
                    for name in local & set(names):
                        self.assertTrue((self.plugin / area / f"{name}.py").exists(), f"{f.name} imports {name}")

    DISPATCH = """
import json, sys
sys.path.insert(0, sys.argv[1])
import mcp_router
registry = json.loads(sys.argv[2]) or None
print(json.dumps(mcp_router.route({"intent_type": "detect", "next_agents": [], "human_approval_required": False}, registry)))
"""

    def dispatch(self, registry):
        r = self.run_py("-c", self.DISPATCH, self.plugin / "tools", json.dumps(registry))
        self.assertEqual(r.returncode, 0, r.stderr[-600:])
        return json.loads(r.stdout)

    def test_dispatch_reaches_an_adapter(self):
        adapter = self.project / "adapter.py"
        adapter.write_text(
            "import json, sys\n"
            "for raw in sys.stdin:\n"
            "    m = json.loads(raw)\n"
            "    res = {} if m['method'] == 'initialize' else {'content': [{'type': 'text', 'text': '{\"reached\": true}'}]}\n"
            "    print(json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'result': res}), flush=True)\n", encoding="utf-8")
        got = self.dispatch({"mcps": [{"id": "x", "name": "X", "enabled": True, "command": sys.executable, "args": [str(adapter)],
                                       "routes_intent": ["detect"], "capabilities": [{"id": "search", "mutating": False}]}]})
        self.assertEqual((got["status"], got["outcome"]["response"]), ("dispatched", {"reached": True}))

    def test_missing_adapter_fails_clearly_and_returns_no_sample_data(self):
        got = self.dispatch(None)
        self.assertEqual((got["status"], got["outcome"]["response"]), ("dispatch_failed", None))
        self.assertIn("not part of this installation", got["outcome"]["error"])


if __name__ == "__main__":
    unittest.main()
