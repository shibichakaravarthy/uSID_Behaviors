import json
import logging
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[3] / "data"

TELEMETRY_FILE = DATA_DIR / "telemetry.json"
SCORES_FILE = DATA_DIR / "link_scores.json"   # was "scores.json" — fixed to match path_computation.py

log = logging.getLogger(__name__)

# Normalization ceilings: values at or above these map to 1.0 (worst).
# Sentinel values (9999 / 100) exceed these, so unreachable nodes always score 1.0.
MAX_RTT_MS    = 200.0   # ms — 200 ms one-way is already poor for a data-centre path
MAX_JITTER_MS = 50.0    # ms
MAX_LOSS_PCT  = 100.0   # %
MAX_UTIL_PCT  = 100.0   # %


class LinkScorer:

    def __init__(self):
        self.delay_weight  = 0.4
        self.jitter_weight = 0.2
        self.loss_weight   = 0.3
        self.util_weight   = 0.1

    def load_telemetry(self):
        with open(TELEMETRY_FILE) as f:
            return json.load(f)

    def calculate_score(self, rtt, jitter, loss, utilization):
        """
        Normalize each metric to [0, 1] before weighting so that
        RTT (ms) and loss (%) are dimensionally comparable.
        Score of 0 = perfect; score of 1 = completely unreachable / saturated.
        """
        rtt_n  = min(rtt,         MAX_RTT_MS)    / MAX_RTT_MS
        jit_n  = min(jitter,      MAX_JITTER_MS) / MAX_JITTER_MS
        loss_n = min(loss,        MAX_LOSS_PCT)   / MAX_LOSS_PCT
        util_n = min(utilization, MAX_UTIL_PCT)   / MAX_UTIL_PCT

        score = (
            self.delay_weight  * rtt_n  +
            self.jitter_weight * jit_n  +
            self.loss_weight   * loss_n +
            self.util_weight   * util_n
        )
        return round(score, 4)

    def build_scores(self):
        telemetry = self.load_telemetry()
        scores = {}
        for entry in telemetry:
            node  = entry["node"]
            score = self.calculate_score(
                entry["rtt_ms"],
                entry["jitter_ms"],
                entry["loss_pct"],
                entry["utilization_pct"],
            )
            scores[node] = {
                "score":           score,
                "rtt_ms":          entry["rtt_ms"],
                "jitter_ms":       entry["jitter_ms"],
                "loss_pct":        entry["loss_pct"],
                "utilization_pct": entry["utilization_pct"],
            }
        return scores

    def save_scores(self, scores):
        with open(SCORES_FILE, "w") as f:
            json.dump(scores, f, indent=2)
        log.info("Saved scores for %d nodes to %s", len(scores), SCORES_FILE)


def run():
    scorer = LinkScorer()
    scores = scorer.build_scores()
    scorer.save_scores(scores)


if __name__ == "__main__":
    run()
