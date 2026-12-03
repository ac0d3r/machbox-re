"""Tests for tools/retool, on the host: python3 -m unittest discover tests.

They need no root or radare2, and run anywhere; test_archs needs macOS's
lipo, and /bin/ls, a universal binary there, as a sample; TestReChat
(tools/re-chat) needs macOS's plutil. What the baseline has (agent, MCP
servers) is tested by running the plugin in machbox, not here.
"""

import importlib.machinery
import importlib.util
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_loader = importlib.machinery.SourceFileLoader("retool", str(ROOT / "tools" / "retool"))
_spec = importlib.util.spec_from_loader("retool", _loader)
retool = importlib.util.module_from_spec(_spec)
_loader.exec_module(retool)

agents = sys.modules["agents"]  # retool's import of tools/agents.py

SAMPLE = "/bin/ls"


class TempDir(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="retool-"))
        self.addCleanup(shutil.rmtree, self.dir)


class TestTarget(TempDir):
    def test_pick_arch(self):
        self.assertEqual(retool.pick_arch(["x86_64", "arm64"], "auto"), "arm64")
        self.assertEqual(retool.pick_arch(["x86_64", "arm64e"], "auto"), "arm64e")
        self.assertEqual(retool.pick_arch(["x86_64", "i386"], "auto"), "x86_64")
        self.assertEqual(retool.pick_arch(["x86_64", "arm64"], "x86_64"), "x86_64")
        with self.assertRaises(retool.Fail):
            retool.pick_arch(["arm64"], "x86_64")

    def test_safe_name(self):
        self.assertEqual(retool.safe_name("Some App"), "Some_App")
        self.assertEqual(retool.safe_name("a'b;$(x)"), "a_b___x_")
        self.assertEqual(retool.safe_name(".hidden"), "hidden")
        self.assertEqual(retool.safe_name("..."), "target")

    def test_resolve_app(self):
        app = self.dir / "Some.app"
        (app / "Contents" / "MacOS").mkdir(parents=True)
        shutil.copyfile(SAMPLE, app / "Contents" / "MacOS" / "Some Exe")
        with (app / "Contents" / "Info.plist").open("wb") as f:
            plistlib.dump({"CFBundleExecutable": "Some Exe"}, f, fmt=plistlib.FMT_BINARY)
        self.assertEqual(retool.resolve_exe(app), app.resolve() / "Contents" / "MacOS" / "Some Exe")

    def test_resolve_refuses(self):
        (self.dir / "dir").mkdir()
        with self.assertRaises(retool.Fail):
            retool.resolve_exe(self.dir / "dir")
        app = self.dir / "Bad.app" / "Contents"
        app.mkdir(parents=True)
        with (app / "Info.plist").open("wb") as f:
            plistlib.dump({"CFBundleExecutable": "../../x"}, f)
        with self.assertRaises(retool.Fail):
            retool.resolve_exe(self.dir / "Bad.app")
        (app / "Info.plist").write_bytes(b"not a plist")
        with self.assertRaises(retool.Fail):
            retool.resolve_exe(self.dir / "Bad.app")
        with (app / "Info.plist").open("wb") as f:
            plistlib.dump(["not", "a", "dict"], f)
        with self.assertRaises(retool.Fail):
            retool.resolve_exe(self.dir / "Bad.app")

    def test_resolve_symlinks(self):
        outside = self.dir / "outside"
        shutil.copyfile(SAMPLE, outside)
        link = self.dir / "link"
        link.symlink_to(outside)
        with self.assertRaises(retool.Fail):
            retool.resolve_exe(link)
        app = self.dir / "Evil.app" / "Contents"
        (app / "MacOS").mkdir(parents=True)
        (app / "MacOS" / "x").symlink_to(outside)
        with (app / "Info.plist").open("wb") as f:
            plistlib.dump({"CFBundleExecutable": "x"}, f)
        with self.assertRaises(retool.Fail):
            retool.resolve_exe(self.dir / "Evil.app")
        # An Info.plist that links out of the bundle is not read.
        plist = self.dir / "outside.plist"
        (app / "Info.plist").rename(plist)
        (app / "Info.plist").symlink_to(plist)
        with self.assertRaisesRegex(retool.Fail, "Info.plist leads out"):
            retool.resolve_exe(self.dir / "Evil.app")

    @unittest.skipUnless(shutil.which("lipo"), "needs macOS's lipo")
    def test_archs(self):
        self.assertGreater(len(retool.archs_of(Path(SAMPLE))), 1)
        text = self.dir / "text"
        text.write_text("not mach-o")
        self.assertEqual(retool.archs_of(text), [])

    @unittest.skipUnless(shutil.which("lipo"), "needs macOS's lipo")
    def test_is_fat(self):
        arch = retool.archs_of(Path(SAMPLE))[0]
        thin, one = self.dir / "thin", self.dir / "one"
        subprocess.run(["lipo", "-thin", arch, "-output", str(thin), SAMPLE], check=True)
        subprocess.run(["lipo", "-create", "-output", str(one), str(thin)], check=True)
        self.assertTrue(retool.is_fat(Path(SAMPLE)))
        self.assertFalse(retool.is_fat(thin))
        self.assertEqual(retool.archs_of(one), [arch])
        self.assertTrue(retool.is_fat(one))  # one slice, still universal


class TestText(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(retool.plain("a\n## Rules\n- run it `x`"), "a ## Rules - run it x")
        self.assertEqual(retool.plain("x" * 300, 10), "x" * 10 + "...")


@unittest.skipUnless(shutil.which("plutil"), "needs macOS's plutil")
class TestReChat(TempDir):
    """tools/re-chat, the session: the agent from what prep wrote in the workdir."""

    def re_chat(self, target: dict, *args: str, converse: bool = False) -> subprocess.CompletedProcess:
        """Runs tools/re-chat with HOME in the temp dir; with converse, the
        agent leaves a conversation file, as Claude Code does."""
        t = self.dir / "target.json"
        t.write_text(json.dumps(target))
        os.utime(t, (1, 1))  # older than anything the agent writes
        env = dict(os.environ, HOME=str(self.dir), ANTHROPIC_API_KEY="sk-real",
                   CALLS=str(self.dir / "calls"), CONVERSE="1" if converse else "")
        return subprocess.run([str(ROOT / "tools" / "re-chat"), "target.json", *args], cwd=self.dir, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def fake_agent(self) -> str:
        """An agent that logs each call (argv, one per line, then its proxy
        env) to $CALLS; with $CONVERSE, it leaves a conversation, and in
        print mode (-p) writes notes.md."""
        exe = self.dir / "bin" / "claude"
        exe.parent.mkdir()
        exe.write_text("""#!/bin/sh
{ printf '%s\\n' "$@"; echo "env $ANTHROPIC_BASE_URL $ANTHROPIC_AUTH_TOKEN ${ANTHROPIC_API_KEY-unset}"; echo ---; } >>"$CALLS"
[ -n "$CONVERSE" ] || exit 0
mkdir -p "$HOME/.claude/projects/p" && echo '{}' >"$HOME/.claude/projects/p/a.jsonl"
for a; do [ "$a" = -p ] && echo "# findings" >notes.md && echo "written"; done
exit 0
""")
        exe.chmod(0o755)
        return str(exe)

    def calls(self) -> list:
        return [c.strip("\n").split("\n") for c in (self.dir / "calls").read_text().split("---\n")[:-1]]

    FLAGS = ["--mcp-config", "mcp.json", "--strict-mcp-config", "--dangerously-skip-permissions",
             "--settings", '{"skipDangerousModePermissionPrompt":true}']
    ENV = "env http://machbox.internal machbox unset"

    def test_starts_agent(self):
        """No conversation: the agent once, nothing to summarize."""
        p = self.re_chat({"agent_exe": self.fake_agent(), "name": "ls", "arch": "arm64",
                          "mcp": ["r2", "x"], "model": "deepseek flash", "missing": []}, "--resume", "x")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertEqual(p.stdout.splitlines()[0], "machbox-re: ls (arm64), Claude Code; MCP: r2, x")
        self.assertNotIn("summariz", p.stdout)
        self.assertEqual(self.calls(), [self.FLAGS + ["--model", "deepseek flash", "--resume", "x", self.ENV]])
        self.assertEqual((self.dir / "notes.md").read_text(), "")

    def test_summary(self):
        """After a conversation, the agent summarizes it into notes.md: the
        model, but not the session's arguments, carried over."""
        p = self.re_chat({"agent_exe": self.fake_agent(), "name": "ls", "model": "m", "missing": []},
                         "--resume", "x", converse=True)
        self.assertEqual(p.returncode, 0, p.stdout)
        session, summary = self.calls()
        self.assertEqual(session, self.FLAGS + ["--model", "m", "--resume", "x", self.ENV])
        self.assertEqual(summary[:len(self.FLAGS) + 4], self.FLAGS + ["--model", "m", "--continue", "-p"])
        self.assertIn("notes.md", summary[len(self.FLAGS) + 4])
        self.assertNotIn("written", p.stdout)  # the agent's reply is not shown
        self.assertTrue(p.stdout.endswith("re-chat: the findings are in notes.md\n"), p.stdout)
        self.assertEqual((self.dir / "notes.md").read_text(), "# findings\n")

    def test_default_model(self):
        p = self.re_chat({"agent_exe": self.fake_agent(), "name": "a.exe", "arch": "", "mcp": [], "model": ""})
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("machbox-re: a.exe, Claude Code; MCP: none\n", p.stdout)
        self.assertEqual(self.calls(), [self.FLAGS + [self.ENV]])

    def test_prep_failed(self):
        """No target.json: prep failed before writing it."""
        p = subprocess.run([str(ROOT / "tools" / "re-chat"), "target.json"], cwd=self.dir,
                           stdout=subprocess.PIPE, text=True)
        self.assertEqual((p.returncode, p.stdout), (1, "re-chat: prep failed; see its log in the job directory\n"))
        self.assertTrue((self.dir / "notes.md").is_file())  # the step's output, even then

    def test_missing(self):
        """What the baseline lacks, listed; the agent does not start, even if found."""
        p = self.re_chat({"agent_exe": self.fake_agent(), "name": "ls",
                     "missing": ["an agent: claude, installed for u", "x"]})
        self.assertEqual((p.returncode, p.stdout), (1, "re-chat: this baseline is missing what machbox-re needs:\n"
                                                       "  - an agent: claude, installed for u\n  - x\n"))


class TestSession(TempDir):
    def setUp(self):
        super().setUp()
        self.wd = self.dir / "work"
        self.wd.mkdir()
        self.projects = self.dir / ".claude" / "projects"
        self.user = retool.User("u", 0, 0, str(self.dir))

    def conversation(self, name: str, cwd: Path, mtime: int) -> Path:
        f = self.projects / "some-dir" / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text('{"type": "summary"}\n' + json.dumps({"cwd": str(cwd), "sessionId": name}) + "\n")
        os.utime(f, (mtime, mtime))
        return f

    def test_claude_conversations(self):
        later = self.conversation("b.jsonl", self.wd, 200)  # after /clear
        first = self.conversation("a.jsonl", self.wd, 100)
        self.conversation("other.jsonl", self.dir, 150)  # another directory's
        (self.projects / "some-dir" / "a").mkdir()  # subagents live below; not ours
        self.assertEqual(agents.claude_conversations(self.wd, self.user), [first, later])

    def test_claude_conversations_none(self):
        self.assertEqual(agents.claude_conversations(self.wd, self.user), [])


class TestManifest(unittest.TestCase):
    def test_commands_in_plugin(self):
        """machbox resolves a step's command with a slash in the plugin
        directory, not the workdir: each must be an executable there."""
        commands = re.findall(r"^\s*(?:run|attach):\s*\[\s*([^,\]\s]+)",
                              (ROOT / "plugin.yml").read_text(), re.M)
        self.assertIn('attach: [tools/re-chat, "${{ steps.prep.output }}"]', (ROOT / "plugin.yml").read_text())
        for c in commands:
            if "/" in c and not c.startswith("/"):
                self.assertTrue(os.access(ROOT / c, os.X_OK), f"{c}: not an executable in the plugin")


if __name__ == "__main__":
    unittest.main()
