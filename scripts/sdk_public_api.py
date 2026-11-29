#!/usr/bin/env python3
"""List the public API of the `microclaw` library from rustdoc JSON.

Usage: sdk_public_api.py <microclaw.json> [--count]

The JSON comes from `cargo rustdoc -p microclaw --lib --features full,test-support
-- -Z unstable-options --output-format json` (see scripts/sdk_public_api.sh). The script
walks everything reachable from the crate root through `pub` items and `pub use`, and prints
Markdown grouped by area. With `--count` it prints only the number of public items.
"""

import json
import sys

AREAS = [
    ("client.rs", "MicroClaw and agents", "runtime; engine-backed methods need `standard`"),
    ("builder.rs", "Building a runtime", "standard"),
    ("options.rs", "Runtime options", "standard"),
    ("tool.rs", "Custom tools", "standard"),
    ("tool_gate.rs", "Tool gate", "standard"),
    ("error.rs", "Errors", "runtime"),
    ("types.rs", "Data types", "runtime"),
    ("runtime/mod.rs", "Runtime, runs and Workers", "runtime"),
    ("runtime/remote.rs", "Runtime, runs and Workers", "runtime"),
    ("runtime/websocket.rs", "WebSocket Worker transport", "remote-worker"),
    ("protocol/run_protocol.rs", "Run protocol (`microclaw::protocol::run_protocol`, re-exported at the root)", "minimal"),
    ("protocol/runtime_event.rs", "Runtime events (`microclaw::protocol::runtime_event`, re-exported at the root)", "minimal"),
    ("testing.rs", "Testing (`microclaw::testing`)", "test-support"),
]


def kind_of(item):
    return next(iter(item["inner"]))


def is_public(item):
    return item.get("visibility") == "public"


def render_args(args):
    if not args:
        return ""
    if "angle_bracketed" in args:
        parts = []
        for arg in args["angle_bracketed"].get("args", []):
            if "type" in arg:
                parts.append(render_type(arg["type"]))
            elif "lifetime" in arg:
                parts.append(arg["lifetime"])
            elif "const" in arg:
                parts.append(str(arg["const"].get("expr", "_")))
        for constraint in args["angle_bracketed"].get("constraints", []):
            binding = constraint.get("binding", {})
            if "equality" in binding and "type" in binding["equality"]:
                parts.append(f"{constraint['name']} = {render_type(binding['equality']['type'])}")
        return f"<{', '.join(parts)}>" if parts else ""
    if "parenthesized" in args:
        inputs = ", ".join(render_type(t) for t in args["parenthesized"].get("inputs", []))
        output = args["parenthesized"].get("output")
        return f"({inputs})" + (f" -> {render_type(output)}" if output else "")
    return ""


def render_bound(bound):
    if "trait_bound" in bound:
        trait = bound["trait_bound"]["trait"]
        return trait["path"].split("::")[-1] + render_args(trait.get("args"))
    if "outlives" in bound:
        return bound["outlives"]
    return "?"


def render_type(ty):
    if ty is None:
        return "()"
    if "resolved_path" in ty:
        path = ty["resolved_path"]
        return path["path"].split("::")[-1] + render_args(path.get("args"))
    if "generic" in ty:
        return ty["generic"]
    if "primitive" in ty:
        return ty["primitive"]
    if "borrowed_ref" in ty:
        ref = ty["borrowed_ref"]
        lifetime = f"{ref['lifetime']} " if ref.get("lifetime") else ""
        mutable = "mut " if ref.get("is_mutable") else ""
        return f"&{lifetime}{mutable}{render_type(ref['type'])}"
    if "tuple" in ty:
        return "(" + ", ".join(render_type(t) for t in ty["tuple"]) + ")"
    if "slice" in ty:
        return f"[{render_type(ty['slice'])}]"
    if "array" in ty:
        return f"[{render_type(ty['array']['type'])}; {ty['array']['len']}]"
    if "impl_trait" in ty:
        return "impl " + " + ".join(render_bound(b) for b in ty["impl_trait"])
    if "dyn_trait" in ty:
        traits = [
            t["trait"]["path"].split("::")[-1] + render_args(t["trait"].get("args"))
            for t in ty["dyn_trait"]["traits"]
        ]
        return "dyn " + " + ".join(traits)
    if "qualified_path" in ty:
        qualified = ty["qualified_path"]
        return f"{render_type(qualified['self_type'])}::{qualified['name']}"
    if "raw_pointer" in ty:
        pointer = ty["raw_pointer"]
        return ("*mut " if pointer.get("is_mutable") else "*const ") + render_type(pointer["type"])
    if "function_pointer" in ty:
        return "fn(..)"
    return "_"


def render_fn(name, function):
    sig = function["sig"]
    params = []
    for param_name, param_type in sig["inputs"]:
        rendered = render_type(param_type)
        if param_name == "self":
            params.append({"Self": "self", "&Self": "&self", "&mut Self": "&mut self"}.get(rendered, f"self: {rendered}"))
        else:
            params.append(f"{param_name}: {rendered}")
    header = function.get("header", {})
    prefix = ("const " if header.get("is_const") else "") + ("async " if header.get("is_async") else "")
    generics = [p["name"] for p in function.get("generics", {}).get("params", []) if not p["name"].startswith("impl ")]
    generic_text = f"<{', '.join(generics)}>" if generics else ""
    output = f" -> {render_type(sig['output'])}" if sig.get("output") else ""
    return f"{prefix}fn {name}{generic_text}({', '.join(params)}){output}"


class Api:
    def __init__(self, doc):
        self.index = doc["index"]
        self.root = str(doc["root"])
        self.entries = {}  # item id -> (public path, item)
        self.external = []  # re-exports of other crates
        self.modules = []
        self.walk(self.root, "microclaw", set())

    def item(self, item_id):
        return self.index.get(str(item_id))

    def walk(self, module_id, path, seen):
        module = self.item(module_id)
        if module is None or str(module_id) in seen:
            return
        seen = seen | {str(module_id)}
        for child_id in module["inner"]["module"]["items"]:
            child = self.item(child_id)
            if child is None or not is_public(child):
                continue
            kind = kind_of(child)
            if kind == "use":
                use = child["inner"]["use"]
                target = self.item(use["id"]) if use.get("id") is not None else None
                if target is None:
                    self.external.append((f"{path}::{use['name']}", use["source"]))
                elif use.get("is_glob") and kind_of(target) == "module":
                    self.walk(use["id"], path, seen)
                elif kind_of(target) == "module":
                    self.walk(use["id"], f"{path}::{use['name']}", seen)
                else:
                    self.record(use["id"], f"{path}::{use['name']}", target)
            elif kind == "module":
                self.modules.append(f"{path}::{child['name']}")
                self.walk(child_id, f"{path}::{child['name']}", seen)
            else:
                self.record(child_id, f"{path}::{child['name']}", child)

    def record(self, item_id, path, item):
        key = str(item_id)
        known = self.entries.get(key)
        # Prefer the shortest path (the crate-root re-export).
        if known is None or path.count("::") < known[0].count("::"):
            self.entries[key] = (path, item)

    def members(self, item):
        """Yield (text, counts_as_item) for the public members of an item."""
        kind = kind_of(item)
        inner = item["inner"][kind]
        lines = []
        if kind == "struct":
            struct_kind = inner["kind"]
            if isinstance(struct_kind, dict) and "plain" in struct_kind:
                for field_id in struct_kind["plain"]["fields"]:
                    field = self.item(field_id)
                    if field and is_public(field):
                        lines.append(f"field `{field['name']}: {render_type(field['inner']['struct_field'])}`")
        elif kind == "enum":
            for variant_id in inner["variants"]:
                variant = self.item(variant_id)
                if variant is None:
                    continue
                variant_kind = variant["inner"]["variant"]["kind"]
                if isinstance(variant_kind, dict) and "struct" in variant_kind:
                    fields = []
                    for field_id in variant_kind["struct"]["fields"]:
                        field = self.item(field_id)
                        if field:
                            fields.append(f"{field['name']}: {render_type(field['inner']['struct_field'])}")
                    lines.append(f"variant `{variant['name']} {{ {', '.join(fields)} }}`")
                elif isinstance(variant_kind, dict) and "tuple" in variant_kind:
                    fields = []
                    for field_id in variant_kind["tuple"]:
                        field = self.item(field_id) if field_id is not None else None
                        fields.append(render_type(field["inner"]["struct_field"]) if field else "_")
                    lines.append(f"variant `{variant['name']}({', '.join(fields)})`")
                else:
                    lines.append(f"variant `{variant['name']}`")
        elif kind == "trait":
            for member_id in inner["items"]:
                member = self.item(member_id)
                if member is None:
                    continue
                member_kind = kind_of(member)
                if member_kind == "function":
                    lines.append(f"`{render_fn(member['name'], member['inner']['function'])}`")
                else:
                    lines.append(f"{member_kind.replace('_', ' ')} `{member['name']}`")
        traits = []
        impls = [
            self.item(impl_id)
            for impl_id in (inner.get("impls", []) if kind in ("struct", "enum", "union") else [])
        ]

        def source_order(impl):
            span = impl.get("span") or {}
            return (span.get("filename", ""), tuple(span.get("begin", (0, 0))))

        # Source order, so the listing does not depend on rustdoc's internal ordering.
        for impl in sorted((impl for impl in impls if impl is not None), key=source_order):
            body = impl["inner"]["impl"]
            if body.get("is_synthetic") or body.get("blanket_impl") is not None:
                continue
            if body.get("trait") is None:
                for member_id in body["items"]:
                    member = self.item(member_id)
                    if member is None or not is_public(member):
                        continue
                    member_kind = kind_of(member)
                    if member_kind == "function":
                        lines.append(f"`{render_fn(member['name'], member['inner']['function'])}`")
                    elif member_kind == "assoc_const":
                        lines.append(f"const `{member['name']}`")
            else:
                trait = body["trait"]
                traits.append(trait["path"].split("::")[-1] + render_args(trait.get("args")))
        return lines, sorted(set(traits))

    def count(self):
        total = len(self.entries) + len(self.external)
        for _path, item in self.entries.values():
            total += len(self.members(item)[0])
        return total


def area_of(item):
    filename = (item.get("span") or {}).get("filename", "")
    for suffix, title, feature in AREAS:
        if filename.endswith("src/" + suffix):
            return title, feature
    return f"Other (`{filename}`)", "?"


def describe(path, item):
    kind = kind_of(item)
    inner = item["inner"][kind]
    attrs = item.get("attrs", [])
    non_exhaustive = any(
        attr == "non_exhaustive" or (isinstance(attr, str) and "non_exhaustive" in attr) for attr in attrs
    )
    suffix = " — `#[non_exhaustive]`" if non_exhaustive else ""
    if kind == "function":
        return f"`{render_fn(path.split('::')[-1], inner)}`{suffix}"
    if kind == "constant":
        return f"const `{path.split('::')[-1]}: {render_type(inner['type'])}`"
    if kind == "type_alias":
        return f"type `{path.split('::')[-1]}` = `{render_type(inner['type'])}`"
    return f"{kind.replace('_', ' ')} `{path.split('::')[-1]}`{suffix}"


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    doc = json.load(open(args[0]))
    api = Api(doc)
    if "--count" in sys.argv:
        print(api.count())
        return

    grouped = {}
    for path, item in api.entries.values():
        grouped.setdefault(area_of(item), []).append((path, item))

    print("# `microclaw` 1.0 public API")
    print()
    print("<!-- Generated by scripts/sdk_public_api.sh. Do not edit by hand. -->")
    print()
    print(
        "This is the complete list of public items of the `microclaw` library with the features "
        "`full` and `test-support`: the surface that 1.0 commits to under semantic versioning. "
        "Items reachable only with `server-internals` or `cli` are not part of it."
    )
    print()
    print(
        f"**{api.count()} public items**: {len(api.entries)} types, traits, functions and "
        "constants, plus their public fields, variants and methods."
    )
    print()
    print(
        "Every item is available at the crate root (`microclaw::Name`) unless its section names "
        "a module. The *Feature* line gives the smallest feature that provides the section. "
        "Trait implementations are listed by name; derived and hand-written ones are both part "
        "of the API. Signatures are abbreviated: paths are shortened to their last segment and "
        "`where` clauses are omitted (see docs.rs for the exact declarations)."
    )
    print()
    order = []
    for _suffix, title, feature in AREAS:
        if (title, feature) not in order:
            order.append((title, feature))
    for key in sorted(grouped, key=lambda k: order.index(k) if k in order else len(order)):
        title, feature = key
        print(f"## {title}")
        print()
        print(f"Feature: `{feature}`" if " " not in feature else f"Feature: {feature}")
        print()
        for path, item in sorted(grouped[key], key=lambda entry: (kind_of(entry[1]), entry[0])):
            print(f"- {describe(path, item)}")
            members, traits = api.members(item)
            for member in members:
                print(f"  - {member}")
            if traits:
                print(f"  - implements: {', '.join(traits)}")
        print()
    if api.external:
        print("## Re-exports of other crates")
        print()
        for path, source in sorted(api.external):
            print(f"- `{path}` (from `{source}`)")
        print()
    print("## Public modules")
    print()
    for module in sorted(set(api.modules)):
        print(f"- `{module}`")


if __name__ == "__main__":
    main()
