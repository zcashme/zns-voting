"""Removes one rule at a time in a scratch copy of the workspace and checks that a test fails.

Each script beside this one lists the rules of one part and calls `run`.
"""
import pathlib, re, shutil, subprocess, sys, tempfile

WORKSPACE = pathlib.Path(__file__).resolve().parents[2]


def cargo_test(*arguments):
    return ["cargo", "test", "--quiet", "--offline", "--no-fail-fast", *arguments]


def tests(*names):
    """One stage: these test files."""
    return cargo_test(*[argument for name in names for argument in ("--test", name)])


def run(crate, changes, stages, stages_for=None, timeout=1800):
    """`crate` is the crate's folder in the workspace, "." for the root crate.

    `changes` maps a name to edits: (file in the crate, text to find once, text to put there).
    `stages` are cargo commands, cheapest first. A change is noticed by the first that fails.
    `stages_for` gives some changes their own stages.
    """
    chosen = sys.argv[1:]
    missed = []
    with tempfile.TemporaryDirectory(prefix="zns-mutations-") as scratch:
        copy = pathlib.Path(scratch) / "workspace"
        shutil.copytree(WORKSPACE, copy, ignore=shutil.ignore_patterns(".lake", "target", ".git"))
        crate_copy = copy / crate

        last_output = [""]

        def failing_tests(command):
            try:
                result = subprocess.run(command, cwd=crate_copy, capture_output=True,
                                        text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return ["the_tests_did_not_finish"]
            output = result.stdout + result.stderr
            last_output[0] = output
            if "could not compile" in output:
                sys.exit(f"does not compile:\n{output[-3000:]}")
            if result.returncode == 0:
                return []
            return sorted(set(re.findall(r"^    ([\w:]+)$", output, re.M))) or ["a_test_failed"]

        every_stage = stages + [stage for own in (stages_for or {}).values() for stage in own]
        for command in every_stage:
            failing = failing_tests(command)
            if failing:
                sys.exit(f"these fail before any change, so this run would prove nothing: {failing}\n"
                         f"{last_output[0][-2000:]}")

        for name, edits in changes.items():
            if chosen and name not in chosen:
                continue
            originals = {}
            for file, old, new in edits:
                path = crate_copy / file
                text = path.read_text()
                originals.setdefault(path, text)
                if text.count(old) != 1:
                    sys.exit(f"{name}: found {text.count(old)} times in {file}:\n{old}")
                path.write_text(text.replace(old, new))
            noticed_by = []
            for command in (stages_for or {}).get(name, stages):
                noticed_by = failing_tests(command)
                if noticed_by:
                    break
            for path, text in originals.items():
                path.write_text(text)
            print(f"{'noticed' if noticed_by else 'MISSED '}  {name}  <-  {', '.join(noticed_by)}", flush=True)
            if not noticed_by:
                missed.append(name)
    if missed:
        sys.exit(f"{len(missed)} changes were missed")
