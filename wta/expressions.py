"""Small, conservative expression-reference model, not a GitHub expression evaluator."""
import re

EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)
REF = re.compile(r"\b(?:github|inputs|env|needs|steps)(?:\.[A-Za-z_][A-Za-z_0-9-]*)+")
BRACKET = re.compile(r"\[\s*'([A-Za-z_][A-Za-z_0-9-]*)'\s*\]")
QUOTED = re.compile(r"'(?:[^']|'')*'")
UNTRUSTED = re.compile(
    r"^github\.(?:head_ref$|event\.(?:pull_request\.(?:title|body|head\.(?:ref|label))$|"
    r"issue\.(?:title|body)$|comment\.body$|review\.body$|"
    r"head_commit\.(?:message|author\.(?:name|email))$|workflow_run\.head_branch$))"
)


def references(value):
    if not isinstance(value, str):
        return []
    result = []
    for expression in EXPR.findall(value):
        # Literal bracket references are normalized; quoted strings are then removed.
        expression = BRACKET.sub(lambda m: "." + m.group(1), expression)
        expression = QUOTED.sub("''", expression)
        result.extend(REF.findall(expression))
    return sorted(set(result))


def sources(value, bindings, doc, key):
    result = []
    for ref in references(value):
        if UNTRUSTED.match(ref):
            result.append({"source": ref, "trace": [{**doc.location(key), "message": "untrusted event field: " + ref}]})
        elif ref in bindings:
            for source in bindings[ref]:
                trace = source["trace"] + [{**doc.location(key), "message": "expression reference: " + ref}]
                result.append({"source": source["source"], "trace": trace})
        if len(result) > 64:
            raise ValueError("expression provenance limit exceeded")
    # Stable bounded union: preserve distinct paths without exponential fan-out.
    unique = {}
    for item in result:
        identity = (item["source"], tuple((x["path"], x["line"], x["message"]) for x in item["trace"]))
        unique[identity] = item
    return list(unique.values())


def environment_bindings(env, parent, doc, key):
    result = dict(parent)
    if not isinstance(env, dict):
        return result
    # Values in the same env mapping cannot reference each other in GitHub Actions.
    for name, value in env.items():
        result["env." + name] = sources(value, parent, doc, key + (name,))
    return result
