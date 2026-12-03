"""Applies one named mutation from a mutation file to a source tree.

Mutation files hold blocks:

    @mutation NAME
    @file PATH            (relative to the tree)
    @count N              (optional; occurrences that must match, default 1)
    @args ARG...          (optional; extra dst arguments for this mutation)
    @search
    exact lines to find
    @replace
    lines to put in their place
    @end

usage: mutate.py list FILE
       mutate.py args FILE NAME
       mutate.py apply FILE NAME TREE
"""

import sys


def parse(path):
    mutations = []
    current = None
    section = None
    with open(path) as handle:
        for line in handle:
            stripped = line.rstrip("\n")
            if stripped.startswith("@mutation "):
                current = {"name": stripped.split(None, 1)[1].strip(), "count": 1,
                           "args": "", "search": [], "replace": []}
                section = None
            elif current is None:
                if stripped and not stripped.startswith("#"):
                    raise SystemExit("%s: text outside a mutation: %r" % (path, stripped))
            elif stripped.startswith("@file "):
                current["file"] = stripped.split(None, 1)[1].strip()
            elif stripped.startswith("@args "):
                current["args"] = stripped.split(None, 1)[1].strip()
            elif stripped.startswith("@count "):
                current["count"] = int(stripped.split(None, 1)[1])
            elif stripped == "@search":
                section = "search"
            elif stripped == "@replace":
                section = "replace"
            elif stripped == "@end":
                if "file" not in current or not current["search"]:
                    raise SystemExit("%s: mutation %s lacks @file or @search" % (path, current["name"]))
                mutations.append(current)
                current = None
                section = None
            elif section is not None:
                current[section].append(stripped)
            else:
                raise SystemExit("%s: unexpected line in %s: %r" % (path, current["name"], stripped))
    if current is not None:
        raise SystemExit("%s: mutation %s lacks @end" % (path, current["name"]))
    return mutations


def apply(mutation, tree):
    target = tree + "/" + mutation["file"]
    with open(target) as handle:
        text = handle.read()
    search = "\n".join(mutation["search"]) + "\n"
    replace = "\n".join(mutation["replace"]) + "\n" if mutation["replace"] else ""
    found = text.count(search)
    if found != mutation["count"]:
        raise SystemExit("stale: %s expects %d match(es) in %s, found %d" % (
            mutation["name"], mutation["count"], mutation["file"], found))
    with open(target, "w") as handle:
        handle.write(text.replace(search, replace))


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "list":
        for mutation in parse(sys.argv[2]):
            print(mutation["name"])
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "args":
        for mutation in parse(sys.argv[2]):
            if mutation["name"] == sys.argv[3]:
                print(mutation["args"])
                return 0
        raise SystemExit("no mutation named %s" % sys.argv[3])
    if len(sys.argv) == 5 and sys.argv[1] == "apply":
        for mutation in parse(sys.argv[2]):
            if mutation["name"] == sys.argv[3]:
                apply(mutation, sys.argv[4])
                return 0
        raise SystemExit("no mutation named %s" % sys.argv[3])
    raise SystemExit(__doc__)


if __name__ == "__main__":
    sys.exit(main())
