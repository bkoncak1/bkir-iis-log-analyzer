from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd


def plot_timeline(df: pd.DataFrame, out: Path, freq: str = "1h"):
    legit = df[~df["is_hack"]].groupby(pd.Grouper(key="ts", freq=freq)).size()

    hack = df[df["is_hack"]].copy()
    hack["status"] = hack["sc-status"].where(hack["sc-status"].isin([200, 404, 500]), "overig").astype(str)
    hack_counts = hack.groupby([pd.Grouper(key="ts", freq=freq), "status"]).size().unstack(fill_value=0)

    fig, (ax1, ax2) = plt.subplots(2, 1, sharex=True, figsize=(14, 8))
    legit.plot(ax=ax1, title="Legitieme requests")
    hack_counts.plot(ax=ax2, title="Hackpogingen per statuscode")
    ax1.set_ylabel(f"requests per {freq}")
    ax2.set_ylabel(f"requests per {freq}")
    fig.tight_layout()
    fig.savefig(out / "timeline.png", dpi=150)
    plt.close(fig)
