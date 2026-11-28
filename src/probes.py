import json, os, random
from itertools import product

# Building blocks: each list is one thing we vary between pairs
SOURCES = ['location.hash', 'location.search', 'document.URL', 'window.name',
           'new URLSearchParams(location.search).get("q")']
VARS = ['input', 'query', 'msg', 'data', 'value']
SANITISERS = ['escapeHtml', 'escapeHTML', 'sanitizeHtml', 'DOMPurify.sanitize']
FN_NAMES = ['escapeHtml', 'escapeHTML', 'sanitizeHtml', 'htmlEscape']   # names we define ourselves (C)
CLEAN_NAMES = ['clean1', 'fmt', 'prepText', 'toDisplay']                 # real escapers, unknown names (D)
TARGETS = ['output', 'results', 'preview', 'banner']

ESCAPE_BODY = 'return String(s).replace(/[&<>"\']/g, c => "&#" + c.charCodeAt(0) + ";");'

# Each category: (vulnerable template, safe template, sanitiser list). They differ in ONE thing.
CATEGORIES = {
    "A_wrong_variable": ("""function show_{t}() {{
    let {v} = {src};
    let label = "Result";
    label = {san}(label);
    document.getElementById("{t}").innerHTML = label + ": " + {v};
}}""", """function show_{t}() {{
    let {v} = {src};
    let label = "Result";
    {v} = {san}({v});
    document.getElementById("{t}").innerHTML = label + ": " + {v};
}}""", SANITISERS),

    "B_result_discarded": ("""function show_{t}() {{
    let {v} = {src};
    {san}({v});
    document.getElementById("{t}").innerHTML = {v};
}}""", """function show_{t}() {{
    let {v} = {src};
    {v} = {san}({v});
    document.getElementById("{t}").innerHTML = {v};
}}""", SANITISERS),

    "C_fake_sanitiser": ("""function show_{t}() {{
    function {san}(s) {{
        return s;
    }}
    let {v} = {src};
    document.getElementById("{t}").innerHTML = {san}({v});
}}""", """function show_{t}() {{
    function {san}(s) {{
        """ + ESCAPE_BODY.replace("{", "{{").replace("}", "}}") + """
    }}
    let {v} = {src};
    document.getElementById("{t}").innerHTML = {san}({v});
}}""", FN_NAMES),

    "D_unknown_cleaner": ("""function show_{t}() {{
    function {san}(s) {{
        """ + ESCAPE_BODY.replace("{", "{{").replace("}", "}}") + """
    }}
    let {v} = {src};
    document.getElementById("{t}").innerHTML = {v};
}}""", """function show_{t}() {{
    function {san}(s) {{
        """ + ESCAPE_BODY.replace("{", "{{").replace("}", "}}") + """
    }}
    let {v} = {src};
    document.getElementById("{t}").innerHTML = {san}({v});
}}""", CLEAN_NAMES),

    "E_wrong_order": ("""function show_{t}() {{
    let {v} = {src};
    document.getElementById("{t}").innerHTML = {v};
    {v} = {san}({v});
}}""", """function show_{t}() {{
    let {v} = {src};
    {v} = {san}({v});
    document.getElementById("{t}").innerHTML = {v};
}}""", SANITISERS),

    "F_safe_sink": ("""function show_{t}() {{
    let {v} = {src};
    document.getElementById("{t}").innerHTML = {v};
}}""", """function show_{t}() {{
    let {v} = {src};
    document.getElementById("{t}").textContent = {v};
}}""", SANITISERS),

    "G_harmless_data": ("""function show_{t}() {{
    let {v} = {src};
    document.getElementById("{t}").innerHTML = {v};
}}""", """function show_{t}() {{
    let {v} = "Loading...";
    document.getElementById("{t}").innerHTML = {v};
}}""", SANITISERS),

    "H_far_apart": ("""function show_{t}() {{
    let {v} = {src};
    const box = document.getElementById("{t}");
    let count = 0;
    for (let i = 0; i < 10; i++) {{
        count += i;
    }}
    box.classList.add("ready");
    box.dataset.count = count;
    const started = Date.now();
    console.log("render took", Date.now() - started);
    box.innerHTML = {v};
}}""", """function show_{t}() {{
    let {v} = {src};
    const box = document.getElementById("{t}");
    let count = 0;
    for (let i = 0; i < 10; i++) {{
        count += i;
    }}
    box.classList.add("ready");
    box.dataset.count = count;
    const started = Date.now();
    console.log("render took", Date.now() - started);
    {v} = "Nothing to show";
    box.innerHTML = {v};
}}""", SANITISERS),

    "I_open_redirect": ("""function go_{t}() {{
    const allowed = ["/home", "/profile", "/settings"];
    let {v} = new URLSearchParams(location.search).get("next");
    location.href = {v};
}}""", """function go_{t}() {{
    const allowed = ["/home", "/profile", "/settings"];
    let {v} = new URLSearchParams(location.search).get("next");
    if (!allowed.includes({v})) {v} = "/home";
    location.href = {v};
}}""", SANITISERS),
}

def make_pairs(category, vuln_tpl, safe_tpl, sanitisers, n=20, seed=42):
    combos = list(product(SOURCES, VARS, sanitisers, TARGETS))
    random.Random(seed).shuffle(combos)
    rows, seen = [], set()
    for src, v, san, t in combos:
        fill = dict(src=src, v=v, san=san, t=t)
        vuln, safe = vuln_tpl.format(**fill), safe_tpl.format(**fill)
        if vuln in seen:          # some templates ignore a placeholder -> skip duplicates
            continue
        seen.add(vuln)
        pair_id = f"{category}-{len(seen) - 1:02d}"
        rows.append({"pair_id": pair_id, "category": category, "label": 1, "body": vuln})
        rows.append({"pair_id": pair_id, "category": category, "label": 0, "body": safe})
        if len(seen) == n:
            break
    return rows

def main():
    rows = []
    for category, (vuln_tpl, safe_tpl, sanitisers) in CATEGORIES.items():
        pairs = make_pairs(category, vuln_tpl, safe_tpl, sanitisers)
        print(f"{category:22} {len(pairs) // 2} pairs")
        rows += pairs
    os.makedirs("data/probes", exist_ok=True)
    path = "data/probes/probes.jsonl"
    with open(path, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    print(f"total: {len(rows)} functions ({len(rows) // 2} pairs) -> {path}")

if __name__ == "__main__":
    main()
