import logging
import re
import warnings
from pathlib import Path

import pandas as pd
import csv


def read_log(path: Path) -> pd.DataFrame:
    with open(path, encoding="utf-8", errors="replace") as f:
        cols = next(line.split()[1:] for line in f if line.startswith("#Fields:"))

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        df = pd.read_csv(path, sep=" ", comment="#", header=None, names=cols,
                         on_bad_lines="warn", encoding_errors="replace",
                         quoting=csv.QUOTE_NONE)

    bad = {int(n) for w in caught for n in re.findall(r"Skipping line (\d+)", str(w.message))}
    if bad:
        with open(path, encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                if i in bad:
                    logging.warning(f"{path} regel {i} overgeslagen: {line.strip()}")

    logging.info(f"{path}: {len(df)} regels, {len(bad)} overgeslagen")
    return df


def read_logs(input_path: Path) -> pd.DataFrame:
    files = [input_path] if input_path.is_file() else sorted(input_path.rglob("*.log"))
    logging.info(f"{len(files)} logbestand(en) gevonden in {input_path}")
    return pd.concat((read_log(f).assign(source=f.parent.name) for f in files), ignore_index=True)
