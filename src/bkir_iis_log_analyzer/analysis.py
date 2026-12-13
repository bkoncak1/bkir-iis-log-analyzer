import logging
from pathlib import Path

import pandas as pd
from bkir_iis_log_analyzer.detect import classify
from bkir_iis_log_analyzer.plot import plot_timeline

LABELS = [
    ("/portal/portaladmin", "portaladmin"),
    ("/portal/sharing/rest", "portal_sharing_rest"),
    ("/arcgis/rest", "arcgis_rest"),
    ("/arcgis/manager", "arcgis_manager"),
    ("/arcgis/admin", "arcgis_admin"),
]


def add_labels(df: pd.DataFrame):
    df["ts"] = pd.to_datetime(df["date"] + " " + df["time"], format="%Y-%m-%d %H:%M:%S")
    classify(df)
    df["sc-bytes"] = pd.to_numeric(df["sc-bytes"], errors="coerce")
    cols = ["ts", "c-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "sc-status",
            "sc-bytes", "cs(User-Agent)", "attack"]

    ua = df.groupby("cs(User-Agent)").agg(
        requests=("is_hack", "size"),
        hacks=("is_hack", "sum"),
        bytes_out=("sc-bytes", "sum"),
        first_seen=("ts", "min"),
        last_seen=("ts", "max"),
    )
    ua["hack_ratio"] = (ua["hacks"] / ua["requests"]).round(4)
    suspect_uas = ua[(ua["hacks"] >= 5) & (ua["hack_ratio"] >= 0.01)].index
    suspect = df["cs(User-Agent)"].isin(suspect_uas) & (df["sc-status"] == 200)
    stem = df["cs-uri-stem"].str.lower()
    df["label"] = "other"
    for prefix, label in LABELS:
        mask = (df["label"] == "other") & stem.str.startswith(prefix)
        df.loc[mask, "label"] = label
    df.loc[stem == "/", "label"] = "root"

    parts = stem.str.split("/", n=4, expand=True)
    for i in range(1, 4):
        df[f"seg{i}"] = parts[i] if i in parts.columns else None


def stats(grouped) -> pd.DataFrame:
    return grouped.agg(
        requests=("time-taken", "count"),
        mean_ms=("time-taken", "mean"),
        median_ms=("time-taken", "median"),
        max_ms=("time-taken", "max"),
        errors_5xx=("is_5xx", "sum"),
    ).round(1)


def analyze(df: pd.DataFrame, out: Path):
    out.mkdir(parents=True, exist_ok=True)
    df["sc-status"] = pd.to_numeric(df["sc-status"])
    df["time-taken"] = pd.to_numeric(df["time-taken"])
    df["is_5xx"] = df["sc-status"] >= 500
    df["hour"] = df["time"].str[:2]
    add_labels(df)
    errors = df[df["is_5xx"]]

    exports = {
        "status_count": df.groupby("sc-status").size(),
        "top_urls": df.groupby("cs-uri-stem").size().nlargest(50),
        "top_ips": df.groupby("c-ip").size().nlargest(50),
        "hits_per_hour": df.groupby(["date", "hour"]).size(),
        "errors_per_url": errors.groupby("cs-uri-stem").size().nlargest(50),
        "slow_urls": (df.groupby("cs-uri-stem")["time-taken"]
                      .agg(["count", "mean", "median", "max"])
                      .sort_values("mean", ascending=False)),
        "per_label": stats(df.groupby("label")).sort_values("requests", ascending=False),
        "per_segment": stats(df.groupby(["seg1", "seg2", "seg3"], dropna=False))
        .sort_values("requests", ascending=False),
        "hack_per_type": df[df["is_hack"]].groupby(["attack", "sc-status"]).size(),
        "hack_requests": df.loc[df["is_hack"], ["ts", "c-ip", "cs-method", "cs-uri-stem", "cs-uri-query",
                                                "sc-status", "cs(User-Agent)", "cs(Referer)", "attack"]],
        "admin_access": (df[df["is_admin"]]
                         .groupby(["date", "c-ip", "cs(User-Agent)", "cs-uri-stem", "sc-status"])
                         .size().sort_values(ascending=False)),
        "ua_overview": ua.sort_values("hacks", ascending=False),
        "suspect_success": df.loc[suspect, cols].sort_values("sc-bytes", ascending=False),
        "large_responses": df.nlargest(200, "sc-bytes")[cols],
    }

    exports["summary"] = pd.Series({
        "total_requests": len(df),
        "unique_ips": df["c-ip"].nunique(),
        "error_pct_4xx_5xx": round((df["sc-status"] >= 400).mean() * 100, 2),
        "count_5xx": len(errors),
        "avg_time_ms": round(df["time-taken"].mean(), 1),
    })

    for name, data in exports.items():
        data.to_csv(out / f"{name}.csv")
        logging.info(f"Geschreven: {out / name}.csv")
        plot_timeline(df, out)
        logging.info(f"Geschreven: {out / 'timeline.png'}")
