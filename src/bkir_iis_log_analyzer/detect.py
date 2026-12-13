import pandas as pd

ATTACK_PATTERNS = {
    "scanner": r"nessus|tenable|sqlmap|nikto|acunetix|nuclei|burp",
    "sql_injection": r"sleep(?:\(|%28)|benchmark(?:\(|%28)|waitfor(?:\s|%20|\+)+delay|union(?:\s|%20|\+)+(?:all(?:\s|%20|\+)+)?select",
    "path_traversal": r"\.\./|\.\.\\|%2e%2e|win\.ini|etc/passwd|web-inf",
    "xss": r"<script|%3cscript|javascript:|onerror=",
    "deserialization": r'o:\d+:"|illuminate\\|gethostbyname',
    "quote_probe": r'["\'`]--',
}
STEM_PATTERNS = {
    "path_equivalence": r"::\$data|~\d|%c0%a[ef]|%u00[25][ecf]|%25(?:2e|2f|5c)|%5c|\\|\.;|\.\s*$",
}
ADMIN_PATHS = r"^/(?:portal/portaladmin|arcgis/admin|arcgis/manager)"
NORMAL_METHODS = {"GET", "POST", "HEAD", "OPTIONS", "PUT", "DELETE"}
TEXT_COLS = ["cs-uri-stem", "cs-uri-query", "cs(User-Agent)", "cs(Referer)"]
ANY_ATTACK = "|".join(f"(?:{p})" for p in ATTACK_PATTERNS.values())


def classify(df: pd.DataFrame):
    cols = [c for c in TEXT_COLS if c in df]
    df["attack"] = ""

    cand = pd.Series(False, index=df.index)
    for c in cols:
        cand |= df[c].str.contains(ANY_ATTACK, case=False, regex=True, na=False)

    sub = df.loc[cand, cols]
    labels = pd.Series("", index=sub.index)
    for name, pattern in ATTACK_PATTERNS.items():
        hit = sub.apply(lambda s: s.str.contains(pattern, case=False, regex=True, na=False)).any(axis=1)
        labels[(labels == "") & hit] = name
    df.loc[cand, "attack"] = labels

    stem = df["cs-uri-stem"]
    for name, pattern in STEM_PATTERNS.items():
        hit = stem.str.contains(pattern, case=False, regex=True, na=False)
        df.loc[(df["attack"] == "") & hit, "attack"] = name

    df.loc[(df["attack"] == "") & ~df["cs-method"].isin(NORMAL_METHODS), "attack"] = "odd_method"
    df["is_admin"] = stem.str.contains(ADMIN_PATHS, case=False, regex=True, na=False)
    df["is_hack"] = df["attack"] != ""
