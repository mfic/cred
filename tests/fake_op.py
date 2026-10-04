"""A stand-in for the 1Password CLI, enough of it for cred's key commands.

Items live in the JSON file named by FAKE_OP_DB. Every argv is appended to
FAKE_OP_ARGV_LOG, one JSON array per line, so a test can assert that the key
never appeared on a command line. FAKE_OP_FAIL, when set, is printed to stderr
and the call fails -- which is what a locked app or a missing sign-in looks
like from the outside.

Only the two commands cred uses are understood:

    op read [--no-newline] <op://vault/item/field>
    op item create --vault <v> --category <c> --title <t> --format json -
"""
import json
import os
import sys
import uuid


def load():
    path = os.environ["FAKE_OP_DB"]
    if not os.path.isfile(path):
        return {"items": []}
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def save(db):
    with open(os.environ["FAKE_OP_DB"], "w", encoding="utf-8") as fh:
        json.dump(db, fh, indent=2)


def fail(message):
    sys.stderr.write(f"[ERROR] 2026/10/04 12:00:00 {message}\n")
    return 1


def flag(args, name):
    if name in args:
        i = args.index(name)
        value = args[i + 1]
        del args[i:i + 2]
        return value
    return None


def cmd_read(args):
    args = [a for a in args if a not in ("--no-newline", "-n")]
    if len(args) != 1 or not args[0].startswith("op://"):
        return fail("expected one secret reference")
    parts = args[0][len("op://"):].split("/")
    if len(parts) != 3:
        return fail(f"invalid secret reference '{args[0]}'")
    vault, item, field = parts
    for it in load()["items"]:
        if vault not in (it["vault"]["id"], it["vault"]["name"]):
            continue
        if item not in (it["id"], it["title"]):
            continue
        for f in it["fields"]:
            if field in (f["id"], f["label"]):
                sys.stdout.write(f.get("value", ""))
                return 0
        return fail(f"'{field}' isn't a field in the '{item}' item")
    return fail(f"'{item}' isn't an item in the '{vault}' vault")


def cmd_item_create(args):
    vault = flag(args, "--vault") or "Private"
    category = flag(args, "--category")
    title = flag(args, "--title")
    fmt = flag(args, "--format")
    if args != ["-"]:
        return fail(f"expected a template on stdin, got {args!r}")
    template = json.loads(sys.stdin.read())
    db = load()
    vault_id = "v" + uuid.uuid5(uuid.NAMESPACE_DNS, vault).hex[:25]
    item = {
        "id": "i" + uuid.uuid4().hex[:25],
        "title": title or template.get("title") or "Untitled",
        "category": (category or template.get("category") or "PASSWORD").upper(),
        "vault": {"id": vault_id, "name": vault},
        "fields": [],
    }
    for f in template.get("fields", []):
        f = dict(f)
        f["reference"] = f"op://{vault}/{item['title']}/{f['label']}"
        item["fields"].append(f)
    db["items"].append(item)
    save(db)
    shown = json.loads(json.dumps(item))
    for f in shown["fields"]:
        if f.get("type") == "CONCEALED":
            f.pop("value", None)       # the real op conceals without --reveal
    sys.stdout.write(json.dumps(shown) if fmt == "json" else item["id"] + "\n")
    return 0


def main(argv):
    log = os.environ.get("FAKE_OP_ARGV_LOG")
    if log:
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(argv) + "\n")
    if os.environ.get("FAKE_OP_FAIL"):
        return fail(os.environ["FAKE_OP_FAIL"])
    if argv[:1] == ["--version"]:
        sys.stdout.write("2.34.1\n")
        return 0
    if argv[:1] == ["read"]:
        return cmd_read(argv[1:])
    if argv[:2] == ["item", "create"]:
        return cmd_item_create(argv[2:])
    return fail(f"fake op does not understand {argv!r}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
