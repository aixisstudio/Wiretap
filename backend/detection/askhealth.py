"""Private chain ownership and inspection. No command is read from disk."""
import json
import os
import subprocess
import tempfile
from pathlib import Path

from procutils import spawn_kwargs

CHAIN = "WIRETAP_ASK"
JUMP = "-A OUTPUT -j " + CHAIN


def inspect(tool):
    lines = subprocess.run([tool, "-w", "3", "-S"], timeout=6, check=True,
                           capture_output=True, text=True, **spawn_kwargs()).stdout.splitlines()
    rules = [line for line in lines if line == "-N " + CHAIN or line.startswith("-A " + CHAIN + " ")]
    refs = [line for line in lines if line.endswith((" -j " + CHAIN, " -g " + CHAIN))]
    if refs and refs != [JUMP]:
        raise RuntimeError(f"{tool}: unexpected Ask references")
    return rules, bool(refs)


class Ownership:
    def __init__(self, path, plan):
        self.path = path.with_name("ask-hooks.json")
        self.tools = tuple(dict.fromkeys(cmd[0] for cmd in plan))
        self.expected = {}
        self.scope = [Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                      os.stat("/proc/self/ns/net").st_ino]

    def record(self, lan):
        for tool in self.tools:
            chain, attached = inspect(tool)
            if attached or not chain:
                raise RuntimeError(f"{tool}: unexpected pre-attach state")
            self.expected[tool] = chain
        with tempfile.NamedTemporaryFile(dir=self.path.parent, mode="w", delete=False) as out:
            tmp = Path(out.name)
            try:
                json.dump(dict(scope=self.scope, lan=bool(lan), expected=self.expected), out)
                out.flush()
                os.fsync(out.fileno())
                out.close()
                tmp.replace(self.path)
            finally:
                tmp.unlink(missing_ok=True)

    def remaining(self, plan, *, repair=False):
        result = []
        for tool in self.tools:
            chain, attached = inspect(tool)
            if not chain and not attached and not repair:
                continue
            if not chain or chain != self.expected.get(tool):
                raise RuntimeError(f"{tool}: Ask chain missing or changed, inspect locally")
            if repair and not attached:
                subprocess.run([tool, "-w", "3", "-A", "OUTPUT", "-j", CHAIN],
                               check=True, timeout=6, capture_output=True, **spawn_kwargs())
                if inspect(tool) != (chain, True):
                    raise RuntimeError(f"{tool}: Ask reattach failed")
                attached = True
            result.extend(cmd for cmd in plan if cmd[0] == tool and (attached or "OUTPUT" not in cmd))
        return sorted(result, key=lambda cmd: "OUTPUT" in cmd)

    def previous(self, generator):
        if not self.path.exists():
            return []
        saved = json.loads(self.path.read_text())
        if not isinstance(saved, dict) or saved.get("scope") != self.scope:
            if all(inspect(tool) == ([], False) for tool in self.tools):
                return []
            raise RuntimeError("Ask journal from another boot or namespace, inspect locally")
        self.expected = saved.get("expected")
        if (not isinstance(self.expected, dict) or set(self.expected) != set(self.tools)
                or type(saved.get("lan")) is not bool):
            raise RuntimeError("Invalid Ask ownership journal")
        return self.remaining(list(generator([], saved["lan"])))
