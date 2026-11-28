"""Run `allium serve` with a scripted worker model (the hosted tests start this in a subprocess).

    python -m tests.serve_scripted SPEC.json     # {"workspace", "port", "steps", "participants": [{...}]}
"""

import json
import sys
from pathlib import Path

from allium.authz import Participant
from allium.hosting import serve
from allium.profile import Profile

from .scripted_llm import ScriptedLLM


def _step(step):
    if step.get("raise"):                        # simulate the model provider failing mid-turn
        def fail(messages):
            raise RuntimeError(step["raise"])
        return fail
    return step


def main() -> None:
    spec = json.loads(Path(sys.argv[1]).read_text())
    participants = [Participant(f"co:{p['address']}", tuple(p["may_grant"]), p.get("scope", "once"), 600, p["name"])
                    for p in spec["participants"]]
    session = serve(Path(spec["workspace"]), ScriptedLLM([_step(x) for x in spec["steps"]]), Profile(timeout=60), participants,
                    port=spec["port"], on_ready=lambda info: print(json.dumps(info), flush=True))
    print(json.dumps({"stopped": session.id, "state": session.state}), flush=True)


if __name__ == "__main__":
    main()
