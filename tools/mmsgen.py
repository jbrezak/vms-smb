#!/usr/bin/env python3
"""Generate an MMS description from a VMS Tools build model."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


COMPONENT = re.compile(r"^[A-Za-z0-9$_-]{1,39}$")
QUALIFIER = re.compile(
    r"^/[A-Za-z0-9$_-]+(?:=(?:[A-Za-z0-9$_-]+|\[(?:-|\.)[A-Za-z0-9$_.-]*\]|"
    r"\([A-Za-z0-9$_-]+(?:=[A-Za-z0-9$_-]+)?"
    r"(?:,[A-Za-z0-9$_-]+(?:=[A-Za-z0-9$_-]+)?)*\)))?$"
)


LINK_OPTION = re.compile(r"^(?:[A-Za-z0-9_$:\[\].\-]+(?:/[A-Za-z_]+(?:=[A-Za-z0-9_$:\[\].,()\-]+)?)*|[A-Za-z0-9_$]+=[A-Za-z0-9_$.]+)$")
KINDS = {"executable": ".EXE", "olb": ".OLB", "mlb": ".MLB"}


def component(value):
    if not isinstance(value, str) or not COMPONENT.fullmatch(value):
        raise ValueError(f"Invalid ODS-2 name: {value!r}")
    return value.upper()


def flat(value):
    """The repository is split into directories, the VAX tree is flat:
    src/** -> src/, src/acp/* (but smacp.h) -> probe/, tools/* -> tools/."""
    if not isinstance(value, str) or "/" not in value:
        return value
    b = value.rsplit("/", 1)[-1]
    if value == "src/acp/smacp.h": return "src/" + b
    if value.startswith("src/acp/") or value.startswith("tools/smbprobe/"): return "probe/" + b
    if value.startswith("src/") or (value.startswith("tests/") and not value.startswith("tests/functional/vms/")): return "src/" + b
    if value.startswith("tests/functional/vms/") or value.startswith("tools/"): return "tools/" + b
    return value


def source_spec(value, parents=0):
    if not isinstance(value, str) or "\\" in value:
        raise ValueError(f"Invalid input path: {value!r}")
    value = flat(value)
    parts = value.split("/")
    filename = parts.pop()
    if filename.count(".") != 1:
        raise ValueError(f"Invalid input file name: {filename!r}")
    stem, extension = filename.split(".")
    filename = f"{component(stem)}.{component(extension)}"
    directories = [component(part) for part in parts]
    if any(set(part) == {"-"} for part in directories):
        raise ValueError(f"Parent-directory components are not supported: {value}")
    if parents:
        directory = ".".join(["-"] * parents + directories)
        return f"[{directory}]{filename}"
    return f"[.{'.'.join(directories)}]{filename}" if directories else filename


def string_list(value, label):
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() or "\n" in item or "\r" in item
        for item in value
    ):
        raise ValueError(f"{label} must be an array of nonempty single-line strings")
    return value


def check_keys(value, allowed, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    extra = set(value) - set(allowed)
    if extra:
        raise ValueError(f"Unsupported {label} field: {sorted(extra)[0]}")


def check_release(rel, by_name):
    """The release section: what is packaged and what is published. MMS generation ignores it; the release tools
    read it. Only its shape is checked here; paths are checked by the tools that use them."""
    check_keys(rel, ("product", "versionSource", "bundles", "scripts", "publish"), "release")

    def paths(value, label):
        for item in string_list(value, label):
            if item.startswith("/") or ".." in item.split("/") or "\\" in item:
                raise ValueError(f"{label}: not a repository-relative path: {item!r}")

    def entries(value, label, keys):
        if not isinstance(value, list):
            raise ValueError(f"{label} must be an array")
        for item in value:
            check_keys(item, keys, label)
            paths([item.get("path")], f"{label}.path")
            string_list([item.get("role", "x")], f"{label}.role")

    bundle_names = set()
    for b in rel.get("bundles", []):
        check_keys(b, ("name", "format", "product", "pdf", "manifest", "kitInputs", "procedures", "images", "packager"), "release.bundle")
        string_list([b.get("name"), b.get("format")], "release.bundle")
        bundle_names.add(b["name"])
        paths([b[k] for k in ("pdf", "manifest", "packager") if k in b], "release.bundle")
        paths(b.get("kitInputs", []), "release.bundle.kitInputs")
        paths(b.get("procedures", []), "release.bundle.procedures")
        for image in b.get("images", []):
            check_keys(image, ("target", "as"), "release.bundle.image")
            if image.get("target", "").upper() not in by_name:
                raise ValueError(f"release bundle {b['name']}: unknown target {image.get('target')!r}")
            if by_name[image["target"].upper()].get("type", "executable").lower() != "executable":
                raise ValueError(f"release bundle {b['name']}: {image['target']} is not an executable")
            component(image["as"].rsplit(".", 1)[0])
    entries(rel.get("scripts", []), "release.scripts", ("path", "role"))
    pub = rel.get("publish", {})
    check_keys(pub, ("repo", "targets", "bundles", "docs", "tools", "scrub", "forbid", "producer"), "release.publish")
    check_keys(pub.get("producer", {}), ("private", "public"), "release.publish.producer")
    for name in string_list(pub.get("targets", []), "release.publish.targets"):
        if name.upper() not in by_name:
            raise ValueError(f"release.publish.targets: unknown target {name!r}")
    for name in string_list(pub.get("bundles", []), "release.publish.bundles"):
        if name not in bundle_names:
            raise ValueError(f"release.publish.bundles: unknown bundle {name!r}")
    entries(pub.get("docs", []), "release.publish.docs", ("path", "role"))
    paths(pub.get("tools", []), "release.publish.tools")
    paths([pub["scrub"]] if "scrub" in pub else [], "release.publish.scrub")
    for pattern in string_list(pub.get("forbid", []), "release.publish.forbid"):
        re.compile(pattern)


def parse_model(model):
    check_keys(model, ("version", "targets", "release"), "build model")
    if type(model.get("version")) is not int or model["version"] != 1:
        raise ValueError("Build model version must be 1")
    targets = model.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("Build model requires at least one target")
    by_name = {}
    artifacts = set()
    for target in targets:
        check_keys(target, ("name", "type", "dependsOn", "remoteRoot", "sources",
                            "includeFiles", "cc", "macro", "link", "tests"), "target")
        name = target.get("name")
        if not isinstance(name, str):
            raise ValueError("Target name must be a string")
        kind = target.get("type", "executable")
        if not isinstance(kind, str) or kind.lower() not in KINDS:
            raise ValueError(f"Unsupported target type for {name}: {kind}")
        kind = kind.lower()
        suffix = KINDS[kind]
        stem = name[:-4] if name.upper().endswith(suffix) else name
        artifact = component(stem)
        if name.upper() in by_name or artifact in artifacts:
            raise ValueError(f"Duplicate build target: {name}")
        artifacts.add(artifact)
        by_name[name.upper()] = target
        root = target.get("remoteRoot", "")
        if root:
            if not isinstance(root, str) or not re.fullmatch(
                r"\[\.[A-Za-z0-9$_-]+(?:\.[A-Za-z0-9$_-]+)*\]", root
            ):
                raise ValueError(f"Invalid remoteRoot for {name}: {root!r}")
            for part in root[2:-1].split("."):
                component(part)
                if set(part) == {"-"}:
                    raise ValueError("remoteRoot cannot use a parent-directory component")
        elif "remoteRoot" in target:
            raise ValueError(f"Invalid remoteRoot for {name}: {root!r}")
        sources = string_list(target.get("sources"), f"{name}.sources")
        if not sources:
            raise ValueError(f"{name} requires at least one source")
        objects = set()
        for source in sources:
            source_spec(source)
            stem, ext = source.rsplit("/", 1)[-1].rsplit(".", 1)
            if ext.upper() not in ("C", "MAR"):
                raise ValueError(f"Unsupported source type: {source}")
            if kind == "mlb" and ext.upper() != "MAR":
                raise ValueError(f"A macro library is made from .MAR sources: {source}")
            if stem.upper() in objects:
                raise ValueError(f"Object name collision for {source}")
            objects.add(stem.upper())
        for include in string_list(target.get("includeFiles", []), f"{name}.includeFiles"):
            source_spec(include)
        string_list(target.get("dependsOn", []), f"{name}.dependsOn")
        for section in ("cc", "macro", "link"):
            settings = target.get(section, {})
            check_keys(settings, ("qualifiers", "libraries", "ignoreWarnings") if section == "link" else ("qualifiers", "libraries") if section == "macro" else ("qualifiers",),
                       f"{name}.{section}")
            if section == "link" and kind != "executable" and section in target:
                raise ValueError(f"{name}: link settings are not applicable to a library")
            if "ignoreWarnings" in settings and type(settings["ignoreWarnings"]) is not bool:
                raise ValueError(f"{name}.link.ignoreWarnings must be true or false")
            for library in string_list(settings.get("libraries", []), f"{name}.link.libraries"):
                if section == "macro" and not re.fullmatch(r"[A-Za-z0-9_$:\[\].\-]+", library):
                    raise ValueError(f"Unsupported macro library: {library}")   # MACRO src+LIB/LIBRARY: a plain file spec
                if section == "link" and not LINK_OPTION.fullmatch(library):                 # one linker option-file line: a file spec with optional /SELECTIVE, /SHARE, /INCLUDE=...
                    raise ValueError(f"Unsupported link library: {library}")
            for qualifier in string_list(settings.get("qualifiers", []), f"{name}.{section}.qualifiers"):
                if not QUALIFIER.fullmatch(qualifier):
                    raise ValueError(f"Unsupported qualifier: {qualifier}")
                if section in ("cc", "macro") and re.match(r"/(?:NO)?OBJECT(?:=|$)", qualifier, re.I):
                    raise ValueError(f"{name}: compiler object output is managed by the generator")
                if section == "link" and re.match(r"/(?:NO)?EXE(?:CUTABLE)?(?:=|$)", qualifier, re.I):
                    raise ValueError(f"{name}: linker executable output is managed by the generator")
        tests = target.get("tests", [])
        if not isinstance(tests, list):
            raise ValueError(f"{name}.tests must be an array")
        test_names = set()
        for test in tests:
            check_keys(test, ("name", "command", "expect", "timeoutMs"), f"{name}.test")
            for key in ("name", "command", "expect"):
                string_list([test.get(key)], f"{name}.test.{key}")
            if test["name"].upper() in test_names:
                raise ValueError(f"Duplicate test name: {test['name']}")
            test_names.add(test["name"].upper())
            timeout = test.get("timeoutMs", 30000)
            if type(timeout) is not int or timeout <= 0:
                raise ValueError(f"Invalid timeout for test {test['name']}")

    def order(target):
        result, visited, visiting = [], set(), set()

        def visit(item):
            key = item["name"].upper()
            if key in visiting:
                raise ValueError(f"Cyclic build dependency involving {item['name']}")
            if key in visited:
                return
            visiting.add(key)
            for dep in item.get("dependsOn", []):
                other = by_name.get(dep.upper())
                if other is None:
                    raise ValueError(f"Unknown build dependency {dep!r} for {item['name']}")
                if other.get("type", "executable").lower() not in ("olb", "mlb"):
                    raise ValueError(f"Dependency {dep} for {item['name']} must be an object or macro library")
                visit(other)
            visiting.remove(key)
            visited.add(key)
            result.append(item)

        visit(target)
        return result

    for target in targets:
        order(target)
    if "release" in model:
        check_release(model["release"], by_name)
    return by_name, order


def escape(value):
    # MMS V3 on the target (measured): "$$" is NOT an escape (it reaches DCL as two dollars, "SYS$$SYSTEM" is a wrong name) and a lone "$" is
    # literal, except before ( @ < * ? ^ ! which start an MMS macro or automatic variable.
    if re.search(r"\$[(@<*?^!]", value):
        raise ValueError(f"MMS would expand a $ in: {value}")
    return value


def artifact(target):
    kind = target.get("type", "executable").lower()
    suffix = KINDS[kind]
    name = target["name"].upper()
    if not name.endswith(suffix):
        name += suffix
    return target.get("remoteRoot", "").upper() + name


def object_name(target, source):
    stem = source.rsplit("/", 1)[-1].rsplit(".", 1)[0].upper()
    identity = (target["name"].upper() + ":" + source.upper()).encode("utf-8")
    digest = hashlib.sha256(identity).hexdigest()[:12].upper()
    return f"MMS_{stem[:22]}_{digest}.OBJ"


def generate(model, selected, description):
    by_name, order = parse_model(model)
    if selected.lower() == "all":
        targets = model["targets"]
    else:
        target = by_name.get(selected.upper())
        if target is None:
            raise ValueError(f"Unknown target: {selected}")
        targets = order(target)
    rules = []

    def rule(name, deps, actions):
        # Repeated single-colon rules merge dependencies, with only one action block.
        prefix = escape(name) + " : "
        lines = []
        current = prefix
        for dep in dict.fromkeys(deps):
            token = escape(dep)
            if len(prefix + token) > 250:
                raise ValueError(f"MMS dependency line exceeds 251 characters: {name}: {dep}")
            separator = "" if current == prefix else ", "
            if len(current + separator + token) > 250:
                lines.append(current)
                current = prefix + token
            else:
                current += separator + token
        lines.append(current)
        for action in actions:
            line = "\t" + escape(action)
            if len(line) > 251:
                raise ValueError(f"MMS action exceeds 251 characters: {action}")
            lines.append(line)
        rules.extend(lines + [""])

    outputs = [artifact(target) for target in targets]
    rule("ALL", outputs, [])
    for target in targets:
        root = target.get("remoteRoot", "").upper()
        depth = len(root[2:-1].split(".")) if root else 0
        parent = "[" + ".".join(["-"] * depth) + "]" if depth else ""
        kind = target.get("type", "executable").lower()
        output = artifact(target)
        if kind == "mlb":
            # a macro library: one MACRO-32 source, LIBRARY/MACRO/CREATE
            (src,) = target["sources"] if len(target["sources"]) == 1 else (None,)
            if src is None:
                raise ValueError(f"{target['name']}: a macro library has exactly one source")
            deps = [source_spec(src)] + [source_spec(item) for item in target.get("includeFiles", [])]
            rule(output, deps + [description], [f"LIBRARY/MACRO/CREATE {output} {source_spec(src)}"])
            continue
        mlbs = [artifact(dep) for dep in order(target)[:-1] if dep.get("type", "executable").lower() == "mlb"]
        objects = []
        for source in target["sources"]:
            obj = object_name(target, source)
            obj_spec = root + obj
            objects.append(obj_spec)
            macro = source.upper().endswith(".MAR")
            command = "MACRO" if macro else "CC"
            qualifiers = "".join(target.get("macro" if macro else "cc", {}).get("qualifiers", []))
            libs = "".join(f"+{lib}/LIBRARY" for lib in target.get("macro", {}).get("libraries", [])) if macro else ""
            actions = ([f"SET DEFAULT {root}"] if root else [])
            actions.append(f"{command}{qualifiers}/OBJECT={obj} {source_spec(source, depth)}{libs}")
            if root:
                actions.append(f"SET DEFAULT {parent}")
            deps = [source_spec(source)] + [source_spec(item) for item in target.get("includeFiles", [])]
            if macro:
                deps += mlbs
            rule(obj_spec, deps + [description], actions)
        dependencies = [artifact(dep) for dep in order(target)[:-1] if dep.get("type", "executable").lower() == "olb"]
        if kind == "olb":
            actions = [f"LIBRARY/CREATE/OBJECT {output}"]
            actions += [f"LIBRARY/REPLACE/OBJECT {output} {obj}" for obj in objects]
        else:
            options = output[:-4] + ".OPT"
            actions = [f"OPEN/WRITE MMSGEN_OPT {options}"]
            actions += [f'WRITE MMSGEN_OPT "{item}"' for item in objects]
            actions += [f'WRITE MMSGEN_OPT "{item}/LIBRARY"' for item in reversed(dependencies)]
            actions += [f'WRITE MMSGEN_OPT "{item}"' for item in target.get("link", {}).get("libraries", [])]
            link = f"LINK{''.join(target.get('link', {}).get('qualifiers', []))}/EXE={output} {options}/OPTIONS"
            actions += ["CLOSE MMSGEN_OPT"]
            if target.get("link", {}).get("ignoreWarnings"):
                # an image with no transfer address (a driver) links with %LINK-W-USRTFR, which MMS counts as a failure:
                # ignore the status, and prove the link by deleting the old image first and listing the new one after
                # (a "-" action prefix gave %DCL-W-NOCOMD on this MMS; a pipe returns the status of its last command)
                actions += [f"PIPE DELETE/NOLOG {output};* | COPY SYS$INPUT NL:",
                            f"PIPE {link} | COPY SYS$INPUT NL:",
                            f"DIRECTORY/NOHEADING/NOTRAILING {output}"]
            else:
                actions += [link]
        rule(output, objects + dependencies + mlbs + [description], actions)
    return "! Generated by mmsgen.py from vms.build.json\n\n" + "\n".join(rules)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="vms.build.json", help="Path to the build model")
    parser.add_argument("--target", default="all", help="Target name (default: all)")
    args = parser.parse_args()
    try:
        model = json.loads(Path(args.model).read_text(encoding="utf-8"))
        selected = args.target
        name = component(selected.rsplit(".", 1)[0] if selected.upper().endswith((".EXE", ".OLB")) else selected)
        output = Path(f"{name.lower()}.mms")
        content = generate(model, selected, output.name.upper())
        output.write_text(content, encoding="utf-8")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"Wrote {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
