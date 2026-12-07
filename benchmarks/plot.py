from pathlib import Path

import matplotlib

matplotlib.use("Agg")

from matplotlib import pyplot as plt
from matplotlib.ticker import FixedLocator, FuncFormatter, MaxNLocator, NullLocator

ASSETS = Path(__file__).resolve().parents[1] / "assets"
INK = "#16243b"
MUTED = "#495972"
GRID = "#dce3ed"
PORT = "#2259bd"
PEER = "#63758d"
BACKGROUND = "#f8fafc"
METRICS = ("Wall time (s)", "CPU time (s)", "Peak RSS (MiB)")


def chart(filename, title, subtitle, rows, note, log_memory=False):
    figure, axes = plt.subplots(
        1, 3, figsize=(10, 2.45 + 0.39 * len(rows)), dpi=160, facecolor=BACKGROUND
    )
    figure.subplots_adjust(left=0.158, right=0.973, top=0.64, bottom=0.24, wspace=0.25)
    figure.text(0.035, 0.89, title, color=INK, fontsize=22, fontweight="bold")
    figure.text(0.035, 0.79, subtitle, color=MUTED, fontsize=11.5)
    figure.text(0.035, 0.063, note, color=MUTED, fontsize=10)

    positions = list(range(len(rows)))
    labels = [name for name, _ in rows]
    colors = [PORT if name == "port" else PEER for name in labels]
    for index, (axis, metric) in enumerate(zip(axes, METRICS)):
        values = [numbers[index] for _, numbers in rows]
        numbers = list(map(float, values))
        axis.set_facecolor(BACKGROUND)
        axis.set_title(metric, loc="left", color=INK, fontsize=12, fontweight="bold", pad=10)
        axis.set_ylim(len(rows) - 0.54, -0.54)
        axis.set_axisbelow(True)
        axis.grid(axis="x", color=GRID, linewidth=0.8)
        axis.set_yticks(positions, labels=labels if index == 0 else [])
        axis.tick_params(axis="both", length=0, pad=6, labelsize=10, colors=MUTED)
        for label in axis.get_yticklabels():
            label.set_color(INK)
            if label.get_text() == "port":
                label.set_weight("bold")
        for spine in axis.spines.values():
            spine.set_visible(False)

        if log_memory and index == 2:
            axis.set_xscale("log")
            axis.set_xlim(2, 1300)
            axis.xaxis.set_major_locator(FixedLocator([2, 5, 10, 30, 100, 300]))
            axis.xaxis.set_minor_locator(NullLocator())
            axis.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:g}"))
            axis.scatter(numbers, positions, color=colors, s=56, linewidths=0)
        else:
            axis.set_xlim(0, max(numbers) * 1.33)
            axis.xaxis.set_major_locator(MaxNLocator(nbins=4, min_n_ticks=3))
            axis.barh(positions, numbers, height=0.44, color=colors)

        for position, number, value in zip(positions, numbers, values):
            axis.annotate(
                value, (number, position), xytext=(5, 0), textcoords="offset points",
                va="center", color=INK, fontsize=11.5,
            )
    figure.savefig(ASSETS / filename, metadata={"Title": title})
    plt.close(figure)


def main():
    chart(
        "benchmark-loopback-current.png",
        "Current loopback comparison",
        "65,535 TCP ports  /  Apple M4  /  21 paired runs",
        [
            ("port", ("0.765", "0.746", "2.88")),
            ("RustScan", ("0.849", "0.831", "4.73")),
        ],
        "Median results. All 42 runs matched the reference open set.",
    )
    chart(
        "benchmark-loopback-four-way.png",
        "Four-scanner loopback comparison",
        "65,535 TCP ports  /  Apple M4  /  3 runs per scanner  /  port at 1c9fc7c",
        [
            ("port", ("0.803", "0.783", "2.88")),
            ("RustScan", ("0.928", "0.895", "4.58")),
            ("Nmap", ("0.893", "0.873", "13.27")),
            ("Naabu", ("4.326", "5.126", "354.94")),
        ],
        "Median results. All 12 runs matched the reference open set. Peak RSS uses a log scale.",
        log_memory=True,
    )
    chart(
        "benchmark-routed.png",
        "Routed TCP comparison",
        "65,535 TCP ports  /  512 sockets in flight  /  500 ms deadline  /  3 paired runs",
        [
            ("port", ("64.254", "3.790", "2.86")),
            ("RustScan", ("64.339", "3.536", "4.73")),
        ],
        "Median results. Open-port sets agreed in 2 of 3 pairs.",
    )


if __name__ == "__main__":
    main()
