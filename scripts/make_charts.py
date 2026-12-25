from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

root = Path(__file__).resolve().parent.parent
df = pd.read_csv(root / "data" / "RT_IOT2022.csv.gz")
counts = df["Attack_type"].value_counts().sort_values()
ax = counts.plot.barh(figsize=(10, 5), logx=True, color="#2563eb")
ax.set(title="Records per traffic type (log scale)", xlabel="Records", ylabel="")
ax.bar_label(ax.containers[0], padding=3)
ax.set_xlim(right=counts.max() * 4)
plt.tight_layout()
plt.savefig(root / "assets" / "attack_distribution.png", dpi=130)
