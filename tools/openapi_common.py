"""Small deterministic OpenAPI 3.1 builders shared by the draft generators."""
from pathlib import Path

ROUTER_SOURCE = Path(__file__).resolve().parents[1] / "core/src/api/routes.rs"


def ref(name):
    return {"$ref": f"#/components/schemas/{name}"}


def resp(name):
    return {"$ref": f"#/components/responses/{name}"}


def param(name):
    return {"$ref": f"#/components/parameters/{name}"}


def scalar(type_, **kw):
    return {"type": type_, **kw}


def string(**kw):
    return scalar("string", **kw)


def enum(*values):
    return string(enum=list(values))


def integer(minimum=0, maximum=None):
    result = {"type": "integer", "format": "int64", "minimum": minimum}
    if maximum is not None:
        result["maximum"] = maximum
    return result


def obj(props, required=None, **kw):
    return {
        "type": "object", "additionalProperties": False, "properties": props,
        "required": list(props) if required is None else required, **kw,
    }


def arr(items, min_=0, max_=None, unique=False):
    result = {"type": "array", "items": items, "minItems": min_}
    if max_ is not None:
        result["maxItems"] = max_
    if unique:
        result["uniqueItems"] = True
    return result


def nullable(schema):
    return {"anyOf": [schema, {"type": "null"}]}


def json_response(description, schema):
    return {"description": description, "content": {"application/json": {"schema": schema}}}


def error(description, text=False):
    result = json_response(description, ref("Error"))
    if text:
        result["content"]["text/plain"] = {"schema": string()}
    return result


def query(name, schema, required=False, description=None):
    result = {"name": name, "in": "query", "required": required, "schema": schema}
    if description:
        result["description"] = description
    return result


def schema_closure(source, names):
    """Return exactly the named schema components and their local dependencies."""
    result = {}

    def references(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "$ref":
                    yield value
                else:
                    yield from references(value)
        elif isinstance(node, list):
            for item in node:
                yield from references(item)

    def visit(name):
        if name in result:
            return
        result[name] = source[name]
        for child in references(source[name]):
            prefix = "#/components/schemas/"
            if not child.startswith(prefix):
                raise ValueError(f"unexpected shared schema reference: {child}")
            visit(child[len(prefix):])

    for name in names:
        visit(name)
    return result


def resolve_reference(ref, document):
    if not ref.startswith("#/"):
        raise ValueError(f"external reference: {ref}")
    target = document
    for part in ref[2:].split("/"):
        target = target[part.replace("~1", "/").replace("~0", "~")]
    return target


def local_refs(value, document):
    if isinstance(value, dict):
        if "$ref" in value:
            resolve_reference(value["$ref"], document)
        for item in value.values():
            local_refs(item, document)
    elif isinstance(value, list):
        for item in value:
            local_refs(item, document)


def rust_struct_fields(path, name):
    import re
    source = path.read_text()
    match = re.search(rf"\bstruct {name}\s*\{{(.*?)\n\}}", source, re.S)
    if match is None:
        raise ValueError(f"DTO missing: {path}:{name}")
    return set(re.findall(r"^\s*(?:pub(?:\([^)]*\))?\s+)?([a-z][a-z0-9_]*):",
                          match.group(1), re.M))


def registered_router_paths(path):
    """Read the ordinary router's chained GET/POST/PUT/DELETE expressions."""
    import re
    source = path.read_text().split("pub fn router(app: App)", 1)[1]
    found = set()
    for route in re.split(r"\.route\(\s*", source)[1:]:
        url, rest = route.split('"', 2)[1:]
        expression = re.split(r"\n\s*\.(?:merge|with_state)\(", rest, maxsplit=1)[0]
        for method in re.findall(r"\b(get|post|put|delete)\(", expression):
            found.add((url, method))
    return found
