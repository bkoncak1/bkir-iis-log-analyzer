import argparse
import logging
import logging.handlers
from pathlib import Path

from bkir_iis_log_analyzer.reader import read_logs
from bkir_iis_log_analyzer.analysis import analyze


def init_logging(log_dir: Path, log_name: str):
    log_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(name)s | %(levelname)s | %(asctime)s | %(message)s",
                        datefmt="%H:%M:%S")
    fh = logging.handlers.RotatingFileHandler(log_dir / f"log_{log_name}.txt", maxBytes=1_000_000, backupCount=5)
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logging.getLogger().addHandler(fh)


def main():
    p = argparse.ArgumentParser(description="IIS log analyzer")
    p.add_argument("input", type=Path, help="logbestand of folder met .log bestanden")
    p.add_argument("-o", "--out", type=Path, default=Path("data/output"))
    p.add_argument("--log-dir", type=Path, default=Path("log"))
    args = p.parse_args()

    init_logging(args.log_dir, "iis-logs")
    logging.info("Script started")
    analyze(read_logs(args.input), args.out)
    logging.info("Script finished")
