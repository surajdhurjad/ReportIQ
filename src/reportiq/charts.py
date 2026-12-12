"""Chart generation (matplotlib, headless)."""
from __future__ import annotations

import io

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from .models import SEVERITY_COLORS, SEVERITY_ORDER  # noqa: E402


def severity_chart_png(counts: dict[str, int]) -> bytes:
    """Return a PNG bar chart of findings per severity."""
    fig, ax = plt.subplots(figsize=(6, 2.8), dpi=200)
    values = [counts.get(s, 0) for s in SEVERITY_ORDER]
    bars = ax.bar(SEVERITY_ORDER, values, color=[SEVERITY_COLORS[s] for s in SEVERITY_ORDER], width=0.6)
    for bar, value in zip(bars, values, strict=True):
        ax.text(
            bar.get_x() + bar.get_width() / 2, value + 0.05, str(value),
            ha="center", va="bottom", fontsize=10, fontweight="bold",
        )
    ax.set_ylim(0, max(values + [1]) + 1)
    ax.set_ylabel("Findings")
    ax.yaxis.get_major_locator().set_params(integer=True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.set_title("Findings by Severity", fontsize=11, fontweight="bold")
    fig.tight_layout()
    buffer = io.BytesIO()
    fig.savefig(buffer, format="png", facecolor="white")
    plt.close(fig)
    return buffer.getvalue()
